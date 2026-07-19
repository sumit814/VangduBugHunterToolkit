"""
HTTP Parameter Pollution (HPP) for authorization bypass.

Idea: many stacks resolve a duplicated parameter differently in the *authz*
layer than in the *data* layer. If the ownership check reads the FIRST ``id``
but the data fetch reads the LAST (or vice-versa, or an ``id[]`` array, or a
query value vs a body value), an attacker can slip their own value past the
check while pointing the actual lookup at a victim's object. We test this the
differential way:

  1. As USER (A), fetch the endpoint with A's *own* id value — a sanity
     baseline that proves the endpoint serves real data to the caller.
  2. Re-issue the request with the id parameter POLLUTED so it carries both A's
     own value and a victim's value, in several syntactic forms:
       ?id=<own>&id=<victim>          (own first)
       ?id=<victim>&id=<own>          (victim first)
       ?id[]=<own>&id[]=<victim>      (array syntax)
       ?id=<own>  + body id=<victim>  (query/body split)
       ?id=<own>&Id=<victim>          (case variants: Id, ID)
  3. Decide with the differential engine: fire a clean request for the victim's
     id as the OWNING identity (SECOND_USER or ADMIN = ground truth for what
     that record should contain) and compare it against A's polluted response.
     If A's polluted response matches the owner's — echoes the victim's value,
     or hits a success marker — the pollution defeated access control.

A second mode targets *vertical* escalation: on admin-ish endpoints we add
duplicated role/admin parameters (``role=admin``, ``isAdmin=true`` …) as the
low-priv user and compare against the admin baseline.

``extra['pollution_form']`` records exactly which syntactic form won, so the
PoC is reproducible.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Optional
from urllib.parse import urlsplit, urlunsplit

from ..core.base import ScanContext, Technique
from ..core.differential import (
    Verdict,
    _looks_denied,
    _normalize,
    _similarity,
    reflects_identity,
)
from ..core.models import (
    Confidence,
    Endpoint,
    Finding,
    HttpExchange,
    Role,
    Severity,
)

# Parameter names that usually carry a direct object reference.
_ID_PARAMS = {
    "id", "uid", "userid", "user_id", "user", "account",
    "orderid", "docid", "file", "profileid", "customerid",
}

# Parameters attackers try to inject/duplicate to fake a privileged role.
_ROLE_PARAMS = {"role", "admin", "isadmin", "is_admin", "isAdmin", "usertype",
                "user_type", "level", "access", "group", "privilege"}
_ROLE_VALUES = ("admin", "administrator", "superuser", "1", "true")

# Substrings that mark an endpoint as an escalation target worth role-polluting.
_ADMIN_HINTS = (
    "admin", "manage", "delete", "remove", "upgrade", "promote", "grant",
    "revoke", "role", "user", "account", "config", "setting", "internal",
)

_REMEDIATION = (
    "Do not let the authorization decision and the data lookup read a "
    "parameter from different places or resolve duplicates differently. "
    "Reject requests that supply a parameter more than once, canonicalize "
    "input before use, and enforce the ownership/role check against the exact "
    "value the data layer will act on — server-side, never trusting a "
    "client-supplied role/id."
)


@dataclass
class _Form:
    """One concrete pollution attempt: query params (values may be lists to
    duplicate a key) plus optional form-body params."""
    label: str
    query: dict = field(default_factory=dict)
    body: Optional[dict] = None


class ParamPollutionTechnique(Technique):
    """Detect authz bypass via duplicated/polluted request parameters."""

    name = "param-pollution"
    description = (
        "HTTP Parameter Pollution: duplicate id/role parameters in several "
        "syntactic forms to desync the authorization and data layers."
    )
    category = "access-control"

    def run(self, ctx: ScanContext) -> Iterable[Finding]:
        user_client = ctx.sessions.client_for(Role.USER)
        if user_client is None:
            return  # no low-priv identity to test from

        second_client = (
            ctx.sessions.client_for(Role.SECOND_USER)
            if ctx.sessions.is_authenticated(Role.SECOND_USER)
            else None
        )
        admin_client = (
            ctx.sessions.client_for(Role.ADMIN)
            if ctx.sessions.is_authenticated(Role.ADMIN)
            else None
        )

        identities = ctx.shared.get("identities") or {}
        second_values = _identity_values(identities, Role.SECOND_USER)
        b_objects = [str(v).strip() for v in (ctx.shared.get("b_objects") or [])]
        victim_values = _dedup(second_values + b_objects)

        seen: set[str] = set()  # dedupe findings across forms/victims of one param

        for ep in ctx.endpoints:
            # ---- (A) horizontal: pollute an id param toward a victim -------
            for param in _id_params_of(ep):
                own_value = (ep.params.get(param) or "").strip()
                if not own_value:
                    continue

                base_ex = _send_clean(user_client, ep, {param: own_value},
                                      Role.USER.value)
                if base_ex is None or base_ex.error or base_ex.status == 0:
                    continue

                for victim in victim_values:
                    if not victim or victim == own_value:
                        continue
                    key = f"{ep.key()}|{param}|{victim}"
                    if key in seen:
                        continue
                    f = self._probe_pollution(
                        ctx, ep, param, own_value, victim, base_ex,
                        user_client, second_client, admin_client,
                    )
                    if f is not None:
                        seen.add(key)
                        yield f
                        break  # one solid finding per param is enough

            # ---- (B) vertical: pollute role params on admin-ish endpoints --
            key = f"{ep.key()}|role-pollution"
            if key not in seen and self._is_admin_ish(ep):
                f = self._probe_role_pollution(
                    ctx, ep, user_client, admin_client,
                )
                if f is not None:
                    seen.add(key)
                    yield f

    # ------------------------------------------------------------------
    def _probe_pollution(
        self,
        ctx: ScanContext,
        ep: Endpoint,
        param: str,
        own_value: str,
        victim: str,
        base_ex: HttpExchange,
        user_client,
        second_client,
        admin_client,
    ) -> Optional[Finding]:
        """Try every pollution form of `param` (own vs victim) as USER and see
        if any returns the victim's object. Ground truth = the owning session
        (SECOND_USER, else ADMIN) fetching `victim` cleanly."""
        # Ground truth: what the victim's record actually looks like.
        priv_client = second_client or admin_client
        priv_role = Role.SECOND_USER.value if second_client else Role.ADMIN.value
        priv_ex = None
        if priv_client is not None:
            priv_ex = _send_clean(priv_client, ep, {param: victim}, priv_role)
            if priv_ex is not None and (priv_ex.error or not priv_ex.status
                                        or _looks_denied(priv_ex)):
                priv_ex = None  # unusable oracle; fall back to reflect/markers

        for form in _pollution_forms(ep, param, own_value, victim):
            user_ex = _send_polluted(user_client, ep, form, Role.USER.value)
            if user_ex is None or user_ex.error or user_ex.status == 0:
                continue
            if user_ex.status != 200 or _looks_denied(user_ex):
                continue  # pollution didn't yield a served record — good

            # Did we actually get the VICTIM's object rather than our own?
            own_sim = _similarity(_normalize(base_ex.body),
                                  _normalize(user_ex.body))
            reflects_victim = (
                _reflects_meaningful(user_ex, victim)
                and not _reflects_meaningful(base_ex, victim)
            )
            markers_hit = [
                m for m in ctx.success_markers
                if m.lower() in (user_ex.body or "").lower()
            ]
            diff = ctx.diff(priv_ex, user_ex) if priv_ex is not None else None
            missing = diff is not None and diff.verdict == Verdict.MISSING_AC

            # If the server simply honoured our OWN value, the polluted body is
            # ~identical to the baseline and carries no victim signal — not a
            # bypass, keep trying other forms.
            if own_sim >= 0.98 and not (reflects_victim or markers_hit):
                continue
            if not (missing or reflects_victim or markers_hit):
                continue

            conf = Confidence.TENTATIVE
            if reflects_victim or missing:
                conf = Confidence.FIRM
            if missing and diff is not None:
                conf = max(conf, diff.confidence)
            if markers_hit:
                conf = Confidence.CERTAIN

            evidence = [e for e in (priv_ex, base_ex, user_ex) if e is not None]
            reason = (diff.reason if diff is not None
                      else "no owning session available; judged by reflection/markers")
            detail = (
                f"USER (low-priv) polluted the '{param}' parameter on "
                f"{ep.method} {ep.url} using the '{form.label}' form "
                f"(own={own_value}, victim={victim}) and received a served "
                f"record: status={user_ex.status}, {user_ex.length} bytes "
                f"(baseline own-record similarity {own_sim:.2f}). "
                f"Differential vs the owning session: {reason}."
            )
            if reflects_victim:
                detail += (f" The polluted response reflects the victim value "
                           f"'{victim}', which the caller's own record did not.")
            if markers_hit:
                detail += f" Success marker(s) present: {markers_hit}."
            return Finding(
                title=f"Parameter pollution authz bypass via '{param}' on "
                      f"{urlsplit(ep.url).path}",
                technique=self.name,
                severity=Severity.HIGH,
                confidence=conf,
                url=user_ex.url,
                detail=detail,
                remediation=_REMEDIATION,
                evidence=evidence,
                extra={
                    "param": param,
                    "own_value": own_value,
                    "victim_value": victim,
                    "pollution_form": form.label,
                    "verdict": diff.verdict.value if diff is not None else "reflection",
                    "similarity_to_own": round(own_sim, 3),
                    "priv_similarity": round(diff.similarity, 3) if diff is not None else None,
                    "success_markers_hit": markers_hit,
                    "poc": user_ex.as_curl(),
                },
            )
        return None

    # ------------------------------------------------------------------
    def _probe_role_pollution(
        self,
        ctx: ScanContext,
        ep: Endpoint,
        user_client,
        admin_client,
    ) -> Optional[Finding]:
        """As USER, inject/duplicate role-ish params on an admin-ish endpoint
        and see whether it grants privileged content. Ground truth = ADMIN's
        clean response to the same endpoint (or success markers)."""
        # Baseline: USER's clean request. If USER already sees it, there is no
        # gate to bypass — skip.
        base_ex = _send_clean(user_client, ep, {}, Role.USER.value)
        if base_ex is None or base_ex.error or base_ex.status == 0:
            return None
        if base_ex.status == 200 and not _looks_denied(base_ex):
            return None  # endpoint isn't privileged for USER; nothing to escalate

        priv_ex = None
        if admin_client is not None:
            priv_ex = _send_clean(admin_client, ep, {}, Role.ADMIN.value)
            if priv_ex is not None and (priv_ex.error or not priv_ex.status
                                        or _looks_denied(priv_ex)):
                priv_ex = None
        if priv_ex is None and not ctx.success_markers:
            return None  # no oracle to prove escalation

        for form in _role_pollution_forms(ep):
            user_ex = _send_polluted(user_client, ep, form, Role.USER.value)
            if user_ex is None or user_ex.error or user_ex.status == 0:
                continue
            if user_ex.status != 200 or _looks_denied(user_ex):
                continue

            markers_hit = [
                m for m in ctx.success_markers
                if m.lower() in (user_ex.body or "").lower()
            ]
            diff = ctx.diff(priv_ex, user_ex) if priv_ex is not None else None
            missing = diff is not None and diff.verdict == Verdict.MISSING_AC
            if not (missing or markers_hit):
                continue

            conf = Confidence.FIRM if missing else Confidence.TENTATIVE
            if missing and diff is not None:
                conf = max(conf, diff.confidence)
            if markers_hit:
                conf = Confidence.CERTAIN

            evidence = [e for e in (priv_ex, base_ex, user_ex) if e is not None]
            reason = (diff.reason if diff is not None
                      else "no admin session available; judged by success markers")
            detail = (
                f"USER (low-priv) was denied {ep.method} {ep.url} on a clean "
                f"request (status={base_ex.status}) but reached privileged "
                f"content after polluting role parameters via the "
                f"'{form.label}' form: status={user_ex.status}, "
                f"{user_ex.length} bytes. Differential vs ADMIN baseline: "
                f"{reason}."
            )
            if markers_hit:
                detail += f" Success marker(s) present: {markers_hit}."
            return Finding(
                title=f"Vertical escalation via role parameter pollution on "
                      f"{urlsplit(ep.url).path}",
                technique=self.name,
                severity=Severity.HIGH,
                confidence=conf,
                url=user_ex.url,
                detail=detail,
                remediation=_REMEDIATION,
                evidence=evidence,
                extra={
                    "pollution_form": form.label,
                    "injected": _form_summary(form),
                    "verdict": diff.verdict.value if diff is not None else "markers",
                    "priv_similarity": round(diff.similarity, 3) if diff is not None else None,
                    "success_markers_hit": markers_hit,
                    "poc": user_ex.as_curl(),
                },
            )
        return None

    # ------------------------------------------------------------------
    def _is_admin_ish(self, ep: Endpoint) -> bool:
        url_l = (ep.url or "").lower()
        if any(h in url_l for h in _ADMIN_HINTS):
            return True
        return any(p.lower() in _ROLE_PARAMS for p in ep.params)


# ----------------------------------------------------------------------
# Pollution-form builders
# ----------------------------------------------------------------------
def _pollution_forms(ep: Endpoint, param: str, own: str, victim: str) -> list[_Form]:
    """Every syntactic way we know to duplicate `param` (own vs victim)."""
    other = {k: v for k, v in ep.params.items() if k != param}
    forms: list[_Form] = [
        _Form("own-first-query", {**other, param: [own, victim]}),
        _Form("victim-first-query", {**other, param: [victim, own]}),
        _Form("array-syntax", {**other, f"{param}[]": [own, victim]}),
        _Form("query-body-split", {**other, param: own}, {param: victim}),
        _Form("body-query-split", {**other, param: victim}, {param: own}),
    ]
    for variant in _case_variants(param):
        forms.append(
            _Form(f"case-variant-{variant}",
                  {**other, param: own, variant: victim})
        )
    return forms


def _role_pollution_forms(ep: Endpoint) -> list[_Form]:
    """Inject/duplicate role-ish params to fake privilege."""
    base = dict(ep.params)
    forms: list[_Form] = []
    # Inject a brand-new role hint as a duplicate-friendly extra param.
    for name in ("role", "admin", "isAdmin", "is_admin", "usertype", "access"):
        for val in ("admin", "true"):
            forms.append(_Form(f"inject-{name}={val}", {**base, name: val}))
    # Duplicate any EXISTING role param with an escalated value (both orders).
    for pname, pval in ep.params.items():
        if pname.lower() not in _ROLE_PARAMS:
            continue
        for val in _ROLE_VALUES:
            if val == pval:
                continue
            other = {k: v for k, v in base.items() if k != pname}
            forms.append(_Form(f"dup-{pname}-orig-first",
                               {**other, pname: [pval, val]}))
            forms.append(_Form(f"dup-{pname}-priv-first",
                               {**other, pname: [val, pval]}))
    return forms


def _case_variants(param: str) -> list[str]:
    out: list[str] = []
    for c in (param.upper(), param.capitalize(), param.title()):
        if c != param and c not in out:
            out.append(c)
    return out


def _form_summary(form: _Form) -> dict:
    summary = {"query": form.query}
    if form.body:
        summary["body"] = form.body
    return summary


# ----------------------------------------------------------------------
# Request helpers (never raise — best-effort)
# ----------------------------------------------------------------------
def _send_clean(client, ep: Endpoint, overrides: dict,
                role: str) -> Optional[HttpExchange]:
    """Re-issue an endpoint with single-valued parameter overrides."""
    if client is None:
        return None
    method = (ep.method or "GET").upper()
    params = dict(ep.params)
    params.update(overrides)
    sp = urlsplit(ep.url)
    base = urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))
    try:
        if method == "GET":
            return client.request("GET", base, params=params, role=role)
        if ep.content_type and "json" in ep.content_type.lower():
            return client.request(method, base, json_body=params, role=role)
        return client.request(method, base, data=params, role=role)
    except Exception:
        return None  # best-effort: swallow and move on


def _send_polluted(client, ep: Endpoint, form: _Form,
                   role: str) -> Optional[HttpExchange]:
    """Issue a polluted request. Query values that are lists become duplicated
    keys (?id=a&id=b); body params are sent form-encoded so duplicates survive
    a lossy JSON re-serialization."""
    if client is None:
        return None
    method = (ep.method or "GET").upper()
    sp = urlsplit(ep.url)
    base = urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))
    try:
        return client.request(
            method, base,
            params=form.query or None,
            data=form.body or None,
            role=role,
        )
    except Exception:
        return None  # best-effort: swallow and move on


# ----------------------------------------------------------------------
# Shared analysis helpers
# ----------------------------------------------------------------------
def _id_params_of(ep: Endpoint) -> list[str]:
    """Id-like parameters present on an endpoint (interesting_params ∪ params)."""
    out: list[str] = []
    candidates = list(ep.interesting_params) + list(ep.params.keys())
    for name in candidates:
        if name and name.lower() in _ID_PARAMS and name in ep.params and name not in out:
            out.append(name)
    return out


def _identity_values(identities: dict, role: Role) -> list[str]:
    """Pull known id/username strings for a role out of ctx.shared['identities'].

    Tolerant of a few shapes: ``{role: "carlos"}``, ``{role: ["2", "carlos"]}``
    or ``{role: {"id": "2", "username": "carlos"}}``. Keys may be a Role value
    ("user2") or name ("SECOND_USER").
    """
    if not identities:
        return []
    entry = None
    for k in (role.value, role.name, role.name.lower()):
        if k in identities:
            entry = identities[k]
            break
    if entry is None:
        return []
    raw: list = []
    if isinstance(entry, dict):
        raw = list(entry.values())
    elif isinstance(entry, (list, tuple, set)):
        raw = list(entry)
    else:
        raw = [entry]
    out: list[str] = []
    for v in raw:
        if v is None:
            continue
        s = str(v).strip()
        if s and s not in out:
            out.append(s)
    return out


def _dedup(values: list[str]) -> list[str]:
    out: list[str] = []
    for v in values:
        if v and v not in out:
            out.append(v)
    return out


def _reflects_meaningful(ex: HttpExchange, value: str) -> bool:
    """True if the body echoes `value`, ignoring bare short digits that could
    appear incidentally."""
    if not value:
        return False
    if value.isdigit() and len(value) < 4:
        return False
    return reflects_identity(ex, value)
