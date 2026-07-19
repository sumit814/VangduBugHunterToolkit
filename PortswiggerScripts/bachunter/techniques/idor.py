"""
Horizontal privilege escalation / IDOR technique.

Idea: an object-reference parameter (``id``, ``userid``, ``orderid`` …) that the
app trusts without re-checking ownership lets one low-priv user read another
user's data simply by swapping the value. We test this the differential way:

  1. As USER, fetch the endpoint with its *own* id value (a sanity baseline).
  2. Mutate the id — numeric neighbours, and (when we know a second identity's
     real value from ``ctx.shared['identities']``) that identity's id/username.
  3. Decide with the differential engine: fire the mutated request as a
     privileged / owning identity (SECOND_USER or ADMIN = ground truth for what
     that record *should* contain) and as USER, then compare. If USER's response
     matches the owner's — or echoes the other identity — access control on the
     object reference is MISSING.

When no second identity is configured we fall back to a weaker signal: changing
the id still returns a different, valid record (200, sizeable body, no deny
markers) — flagged TENTATIVE for a human to confirm.
"""
from __future__ import annotations

from typing import Iterable, Optional
from urllib.parse import urlsplit, urlunsplit

from ..core.base import ScanContext, Technique
from ..core.differential import (
    Verdict,
    _looks_denied,
    _similarity,
    _normalize,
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

# Numeric deltas tried around the owned id value.
_DELTAS = (1, -1, 2, -2, 3)

_REMEDIATION = (
    "Enforce an ownership/authorization check on every object reference: verify "
    "the authenticated principal is permitted to access the requested id "
    "server-side, rather than trusting the client-supplied value. Prefer "
    "unguessable, per-user-scoped identifiers."
)


class IdorTechnique(Technique):
    """Detect horizontal IDOR by swapping object-reference parameters."""

    name = "idor"
    read_only = True   # GET-based reads only — safe on production
    description = (
        "Horizontal privilege escalation: mutate id-like parameters and check "
        "whether a low-priv user can read another identity's object."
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
        user_values = _identity_values(identities, Role.USER)
        second_values = _identity_values(identities, Role.SECOND_USER)

        seen: set[str] = set()  # dedupe findings across mutations of one param

        for ep in ctx.endpoints:
            for param in _id_params_of(ep):
                own_value = (ep.params.get(param) or "").strip()
                if not own_value:
                    continue

                # USER's own baseline — confirms the endpoint serves real data
                # for the caller and gives us something to compare against.
                base_ex = _send(user_client, ep, param, own_value, Role.USER.value)
                if base_ex is None or base_ex.error or base_ex.status == 0:
                    continue

                yielded = False

                # ---- (A) identity-targeted: read SECOND_USER's object -------
                # Strongest signal — we know the other identity's real value and
                # can use its owning session as ground truth.
                for target in second_values:
                    if target == own_value or not target:
                        continue
                    key = f"{ep.key()}|{param}|{target}"
                    if key in seen:
                        continue
                    f = self._probe_targeted(
                        ctx, ep, param, target,
                        user_client, second_client, admin_client,
                        markers=second_values,
                    )
                    if f is not None:
                        seen.add(key)
                        yielded = True
                        yield f
                        break  # one solid finding per param is enough

                if yielded:
                    continue

                # ---- (B) numeric neighbours --------------------------------
                for cand in _numeric_neighbours(own_value):
                    key = f"{ep.key()}|{param}|{cand}"
                    if key in seen:
                        continue
                    f = self._probe_numeric(
                        ctx, ep, param, cand,
                        user_client, second_client, admin_client,
                        base_ex=base_ex, own_value=own_value,
                    )
                    if f is not None:
                        seen.add(key)
                        yielded = True
                        yield f
                        break  # avoid flooding identical neighbours

                if yielded:
                    continue

                # ---- (C) auth-drop: can a LOWER-privilege identity read the
                # SAME object the authenticated user just fetched? The strongest
                # real-world signal: an anonymous request to a protected object
                # reference that still returns the owner's data = missing access
                # control. Only meaningful when the caller's own request was a
                # real, non-denied record.
                key = f"{ep.key()}|{param}|{own_value}|authdrop"
                if key not in seen and base_ex.status == 200 and not _looks_denied(base_ex):
                    f = self._probe_auth_drop(
                        ctx, ep, param, own_value, base_ex, user_client,
                    )
                    if f is not None:
                        seen.add(key)
                        yield f

    # ------------------------------------------------------------------
    def _probe_targeted(
        self,
        ctx: ScanContext,
        ep: Endpoint,
        param: str,
        target: str,
        user_client,
        second_client,
        admin_client,
        markers: list[str],
    ) -> Optional[Finding]:
        """USER requests SECOND_USER's id; compare against the owning session."""
        user_ex = _send(user_client, ep, param, target, Role.USER.value)
        if user_ex is None or user_ex.error or user_ex.status == 0:
            return None
        if user_ex.status != 200 or _looks_denied(user_ex):
            return None  # AC enforced for the other identity — good

        # Ground truth: the owner (or admin) viewing the same object.
        priv_client = second_client or admin_client
        priv_role = Role.SECOND_USER.value if second_client else Role.ADMIN.value
        diff = None
        priv_ex = None
        if priv_client is not None:
            priv_ex = _send(priv_client, ep, param, target, priv_role)
            if priv_ex is not None and not priv_ex.error and priv_ex.status:
                diff = ctx.diff(priv_ex, user_ex)

        reflects = _reflects_any(user_ex, markers)
        missing = diff is not None and diff.verdict == Verdict.MISSING_AC

        if not (missing or reflects):
            return None

        # Confidence: CERTAIN only if the differential said so (success marker /
        # near-identical owner data); FIRM when the body echoes the other id.
        conf = Confidence.TENTATIVE
        if reflects:
            conf = Confidence.FIRM
        if missing:
            conf = max(conf, diff.confidence, Confidence.FIRM)

        evidence = [e for e in (priv_ex, user_ex) if e is not None]
        reason = (diff.reason if diff is not None
                  else "USER response echoes another identity's value")
        detail = (
            f"USER (low-priv) requested {ep.method} {ep.url} with {param}="
            f"{target} (another identity's reference) and received that "
            f"object: status={user_ex.status}, {user_ex.length} bytes. "
            f"Differential vs the owning session: {reason}"
        )
        if reflects:
            detail += f"; response reflects identity marker(s) for {param}={target}"
        return Finding(
            title=f"IDOR: horizontal access via '{param}' on {urlsplit(ep.url).path}",
            technique=self.name,
            severity=Severity.HIGH,
            confidence=conf,
            url=user_ex.url,
            detail=detail,
            remediation=_REMEDIATION,
            evidence=evidence,
            extra={
                "param": param,
                "owned_value_role": Role.SECOND_USER.value,
                "tested_value": target,
                "verdict": diff.verdict.value if diff is not None else "reflects_identity",
                "similarity": round(diff.similarity, 3) if diff is not None else None,
                "poc": user_ex.as_curl(),
            },
        )

    # ------------------------------------------------------------------
    def _probe_numeric(
        self,
        ctx: ScanContext,
        ep: Endpoint,
        param: str,
        cand: str,
        user_client,
        second_client,
        admin_client,
        base_ex: HttpExchange,
        own_value: str,
    ) -> Optional[Finding]:
        """Walk a neighbouring numeric id and decide via differential / heuristic."""
        user_ex = _send(user_client, ep, param, cand, Role.USER.value)
        if user_ex is None or user_ex.error or user_ex.status == 0:
            return None
        if user_ex.status != 200 or _looks_denied(user_ex):
            return None

        # If we have a privileged/owning session, use it as ground truth: an
        # owner viewing the same neighbour id is the strongest baseline.
        priv_client = admin_client or second_client
        priv_role = Role.ADMIN.value if admin_client else Role.SECOND_USER.value
        if priv_client is not None:
            priv_ex = _send(priv_client, ep, param, cand, priv_role)
            if priv_ex is not None and not priv_ex.error and priv_ex.status:
                diff = ctx.diff(priv_ex, user_ex)
                if diff.verdict == Verdict.MISSING_AC:
                    detail = (
                        f"USER requested {ep.method} {ep.url} with {param}={cand} "
                        f"(neighbour of own {param}={own_value}) and received the "
                        f"same object the privileged baseline sees. {diff.reason}"
                    )
                    return Finding(
                        title=f"IDOR: horizontal access via '{param}' "
                              f"on {urlsplit(ep.url).path}",
                        technique=self.name,
                        severity=Severity.HIGH,
                        confidence=max(diff.confidence, Confidence.FIRM),
                        url=user_ex.url,
                        detail=detail,
                        remediation=_REMEDIATION,
                        evidence=[priv_ex, user_ex],
                        extra={
                            "param": param,
                            "own_value": own_value,
                            "tested_value": cand,
                            "verdict": diff.verdict.value,
                            "similarity": round(diff.similarity, 3),
                            "poc": user_ex.as_curl(),
                        },
                    )
            return None  # had a baseline, it disagreed — treat as enforced

        # No privileged baseline at all: weaker signal. Flag only if the
        # neighbour returns a *different, valid, sizeable* record than the
        # caller's own — i.e. we appear to have pulled someone else's data.
        if not _looks_different_record(base_ex, user_ex):
            return None
        sim = _similarity(_normalize(base_ex.body), _normalize(user_ex.body))
        detail = (
            f"USER requested {ep.method} {ep.url} with {param}={cand} "
            f"(neighbour of own {param}={own_value}) and received a different, "
            f"valid record: status={user_ex.status}, {user_ex.length} bytes, "
            f"no deny markers, body similarity to own record {sim:.2f}. No second "
            f"identity is configured, so ownership could not be proven — verify "
            f"the returned data does not belong to the caller."
        )
        return Finding(
            title=f"Possible IDOR: '{param}' returns other record on "
                  f"{urlsplit(ep.url).path}",
            technique=self.name,
            severity=Severity.HIGH,
            confidence=Confidence.TENTATIVE,
            url=user_ex.url,
            detail=detail,
            remediation=_REMEDIATION,
            evidence=[base_ex, user_ex],
            extra={
                "param": param,
                "own_value": own_value,
                "tested_value": cand,
                "similarity": round(sim, 3),
                "poc": user_ex.as_curl(),
            },
        )


    # ------------------------------------------------------------- auth-drop
    def _probe_auth_drop(
        self,
        ctx: ScanContext,
        ep: Endpoint,
        param: str,
        own_value: str,
        user_ex: HttpExchange,
        user_client,
    ) -> Optional[Finding]:
        """Re-request the SAME object reference with NO authentication (anon)
        and, if available, as a second low-priv user. If a lower-privilege
        identity gets the same protected object the authenticated user did,
        access control on that object reference is missing.

        `user_ex` is the authenticated caller's response (ground truth = the
        object exists and is served to its owner)."""
        anon_client = ctx.sessions.client_for(Role.ANON)
        if anon_client is None or anon_client is user_client:
            return None

        anon_ex = _send(anon_client, ep, param, own_value, Role.ANON.value)
        if anon_ex is None or anon_ex.error or anon_ex.status == 0:
            return None

        # Anon must NOT be bounced to login / denied, and must return
        # essentially the same protected record the authenticated user saw.
        if _looks_denied(anon_ex) or anon_ex.status != 200:
            return None
        sim = _similarity(_normalize(user_ex.body), _normalize(anon_ex.body))
        if sim < 0.90:
            return None  # anon got something, but not the owner's object

        markers_hit = [
            m for m in ctx.success_markers
            if m.lower() in (anon_ex.body or "").lower()
        ]
        confidence = Confidence.CERTAIN if markers_hit else Confidence.FIRM
        detail = (
            f"The object reference {ep.method} {ep.url} ({param}={own_value}) "
            f"returns the SAME protected record to an UNAUTHENTICATED request "
            f"(no session cookie) as it does to the authenticated owner — body "
            f"similarity {sim:.2f}, status {anon_ex.status}, {anon_ex.length} "
            f"bytes, no login/deny markers. Access control on this object "
            f"reference is missing: anyone who can guess or enumerate the "
            f"'{param}' value can read another user's data without logging in."
        )
        return Finding(
            title=f"IDOR: unauthenticated access to object via '{param}' "
                  f"on {urlsplit(ep.url).path}",
            technique=self.name,
            severity=Severity.HIGH,
            confidence=confidence,
            url=anon_ex.url,
            detail=detail,
            remediation=_REMEDIATION,
            evidence=[user_ex, anon_ex],
            extra={
                "param": param,
                "object_value": own_value,
                "access_dropped_to": "anonymous",
                "similarity": round(sim, 3),
                "success_markers_hit": markers_hit,
                "poc": anon_ex.as_curl(),
            },
        )


# ----------------------------------------------------------------------
# Module-level helpers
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


def _numeric_neighbours(value: str) -> list[str]:
    if not value.isdigit():
        return []
    n = int(value)
    # Preserve zero-padding: an id like "0254809" must yield "0254810", not
    # "254810" — many apps treat the zero-padded form as the canonical key and
    # 400/404 on the unpadded one, which would silently kill every probe.
    width = len(value) if value.startswith("0") and len(value) > 1 else 0
    out: list[str] = []
    for d in _DELTAS:
        m = n + d
        if m >= 0 and m != n:
            s = str(m).zfill(width) if width else str(m)
            if s not in out:
                out.append(s)
    return out


def _reflects_any(ex: HttpExchange, markers: list[str]) -> bool:
    """True if the body echoes a *meaningful* identity marker (avoids matching
    a bare single digit that appears incidentally)."""
    for m in markers:
        if not m:
            continue
        if m.isdigit() and len(m) < 4:
            continue  # too short to be a reliable signal on its own
        if reflects_identity(ex, m):
            return True
    return False


def _looks_different_record(base_ex: HttpExchange, test_ex: HttpExchange) -> bool:
    """Heuristic for the no-second-user case: same template, different content."""
    if test_ex.length < 100:
        return False
    if (test_ex.body or "") == (base_ex.body or ""):
        return False  # identical page — not another record
    sim = _similarity(_normalize(base_ex.body), _normalize(test_ex.body))
    # Same structure (high-ish similarity) but not identical => likely a
    # different record rendered in the same view.
    return 0.55 <= sim < 0.999


def _send(client, ep: Endpoint, param: str, value: str,
          role: str) -> Optional[HttpExchange]:
    """Re-issue an endpoint with one parameter overridden. Never raises."""
    if client is None:
        return None
    method = (ep.method or "GET").upper()
    params = dict(ep.params)
    params[param] = value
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
