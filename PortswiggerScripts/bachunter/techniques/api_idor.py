"""
REST / JSON IDOR technique.

The JSON cousin of :mod:`idor`. Modern apps expose their object references over
JSON APIs (``GET /api/orders/42``, ``{"userId": 42}`` bodies) rather than HTML
forms, and the same class of bug applies: an id-like field the server trusts
without re-checking ownership lets one user read another user's record. We test
it the differential way, but reason about the *parsed JSON record* instead of
raw HTML — whitespace, key ordering and volatile fields are ignored so two
equivalent records compare as near-identical.

  1. As USER(A), fetch the endpoint's baseline and parse the JSON. Collect the
     id-like fields carried in the REQUEST (query params / JSON body) — those
     are the values we mutate — and in the RESPONSE — those give us reflection
     markers and ground-truth values.
  2. Cross-account (strongest): when a SECOND_USER(B) session exists and we know
     B's real object ids (``ctx.shared['identities']['user2']`` /
     ``ctx.shared['b_objects']``), have A request B's id. Ground truth is B's own
     session viewing the same object. If A's JSON is near-identical to B's
     (``json_similarity >= 0.9``) or A's response echoes B's id
     (``json_reflects``), object-level access control is MISSING.
  3. Auth-drop: re-request the SAME object with NO session (anon). If the same
     JSON record comes back (not a denial), anyone can read it — missing AC.
  4. No-second-user fallback: mutate numeric / opaque ids (zero-padding
     preserved) and flag when a *different, valid* JSON record is returned —
     TENTATIVE, for a human to confirm ownership.
"""
from __future__ import annotations

import json
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit, urlunsplit

from ..core.base import ScanContext, Technique
from ..core.differential import (
    Verdict,
    _looks_denied,
    _similarity,
    _normalize,
)
from ..core.models import (
    Confidence,
    Endpoint,
    Finding,
    HttpExchange,
    Role,
    Severity,
)

# Substrings that mark a JSON key (or query param) as an object reference.
_ID_KEY_HINTS = (
    "id", "uid", "user", "account", "order", "doc", "file", "profile",
    "customer", "invoice", "ticket", "record", "ref", "number", "no",
)

# Numeric deltas tried around a known id value in the no-second-user case.
_DELTAS = (1, -1, 2, -2, 3)

_REMEDIATION = (
    "Enforce an ownership/authorization check on every object reference served "
    "by the API: verify the authenticated principal is permitted to access the "
    "requested id server-side, rather than trusting the client-supplied value. "
    "Prefer unguessable, per-user-scoped identifiers and return 403/404 for "
    "objects the caller does not own."
)


class ApiIdorTechnique(Technique):
    """Detect IDOR on JSON/REST endpoints by swapping id-like fields."""

    name = "api-idor"
    read_only = True   # id-swap reads on JSON APIs; any write is verb-guarded
    description = (
        "REST/JSON IDOR: mutate id-like fields in JSON request params/bodies and "
        "check whether a low-priv user can read another identity's record."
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

        identities = ctx.shared.get("identities") or {}
        second_values = _second_user_values(identities, ctx.shared)

        seen: set[str] = set()  # dedupe findings across mutations of one field

        for ep in ctx.endpoints:
            if not _is_json_endpoint(ep):
                continue

            for field, own_value in _id_fields_of(ep):
                own_value = (own_value or "").strip()
                if not own_value:
                    continue

                # USER's own baseline — confirms the endpoint serves a real JSON
                # record for the caller and gives us something to compare to.
                base_ex = _send(user_client, ep, field, own_value, Role.USER.value)
                if base_ex is None or base_ex.error or base_ex.status == 0:
                    continue
                if _json_of(base_ex) is None:
                    continue  # not actually JSON at runtime — skip

                yielded = False

                # ---- (A) cross-account: A reads B's object ------------------
                for target in second_values:
                    if target == own_value or not target:
                        continue
                    key = f"{ep.key()}|{field}|{target}"
                    if key in seen:
                        continue
                    f = self._probe_cross_account(
                        ctx, ep, field, target, user_client, second_client,
                    )
                    if f is not None:
                        seen.add(key)
                        yielded = True
                        yield f
                        break  # one solid finding per field is enough

                if yielded:
                    continue

                # ---- (B) auth-drop: same object with NO session ------------
                key = f"{ep.key()}|{field}|{own_value}|authdrop"
                if key not in seen and base_ex.status == 200 and not _looks_denied(base_ex):
                    f = self._probe_auth_drop(
                        ctx, ep, field, own_value, base_ex, user_client,
                    )
                    if f is not None:
                        seen.add(key)
                        yielded = True
                        yield f

                if yielded:
                    continue

                # ---- (C) numeric / opaque id mutation (no-second-user) ------
                for cand in _mutations(own_value):
                    key = f"{ep.key()}|{field}|{cand}"
                    if key in seen:
                        continue
                    f = self._probe_mutation(
                        ctx, ep, field, cand, user_client, second_client,
                        base_ex=base_ex, own_value=own_value,
                    )
                    if f is not None:
                        seen.add(key)
                        yield f
                        break  # avoid flooding identical neighbours

    # ------------------------------------------------------------------
    def _probe_cross_account(
        self,
        ctx: ScanContext,
        ep: Endpoint,
        field: str,
        target: str,
        user_client,
        second_client,
    ) -> Optional[Finding]:
        """USER requests SECOND_USER's id; ground truth is B's own session."""
        user_ex = _send(user_client, ep, field, target, Role.USER.value)
        if user_ex is None or user_ex.error or user_ex.status == 0:
            return None
        if user_ex.status != 200 or _looks_denied(user_ex):
            return None  # AC enforced for the other identity — good
        a_json = _json_of(user_ex)
        if a_json is None:
            return None

        # Ground truth: B viewing the same object over B's own session.
        diff = None
        priv_ex = None
        sim = 0.0
        if second_client is not None:
            priv_ex = _send(second_client, ep, field, target, Role.SECOND_USER.value)
            if priv_ex is not None and not priv_ex.error and priv_ex.status:
                diff = ctx.diff(priv_ex, user_ex)
                sim = _json_similarity(priv_ex, user_ex)

        reflects = _json_reflects(user_ex, target)
        near_owner = sim >= 0.90
        missing = diff is not None and diff.verdict == Verdict.MISSING_AC

        if not (near_owner or reflects or missing):
            return None

        # Confidence: CERTAIN on success-marker match or near-identical owner
        # JSON; FIRM when the record merely echoes B's id.
        conf = Confidence.TENTATIVE
        if reflects:
            conf = Confidence.FIRM
        if missing:
            conf = max(conf, diff.confidence, Confidence.FIRM)
        if near_owner:
            conf = Confidence.CERTAIN

        evidence = [e for e in (priv_ex, user_ex) if e is not None]
        reason = (
            f"A's JSON is near-identical to B's owning session (json_similarity="
            f"{sim:.2f})" if near_owner
            else (diff.reason if diff is not None
                  else "A's JSON record echoes B's object id")
        )
        detail = (
            f"USER (low-priv A) requested {ep.method} {ep.url} with {field}="
            f"{target} (SECOND_USER B's object reference) and received B's JSON "
            f"record: status={user_ex.status}, {user_ex.length} bytes. {reason}."
        )
        if reflects:
            detail += f" Response reflects B's id marker for {field}={target}."
        return Finding(
            title=f"API IDOR: cross-account access via '{field}' on "
                  f"{urlsplit(ep.url).path}",
            technique=self.name,
            severity=Severity.HIGH,
            confidence=conf,
            url=user_ex.url,
            detail=detail,
            remediation=_REMEDIATION,
            evidence=evidence,
            extra={
                "field": field,
                "owned_value_role": Role.SECOND_USER.value,
                "tested_value": target,
                "verdict": diff.verdict.value if diff is not None else "json_reflects",
                "json_similarity": round(sim, 3),
                "poc": user_ex.as_curl(),
            },
        )

    # ------------------------------------------------------------- auth-drop
    def _probe_auth_drop(
        self,
        ctx: ScanContext,
        ep: Endpoint,
        field: str,
        own_value: str,
        user_ex: HttpExchange,
        user_client,
    ) -> Optional[Finding]:
        """Re-request the SAME object reference with NO authentication (anon).
        If the anonymous caller gets back the same protected JSON record the
        authenticated user did, object-level access control is missing.

        `user_ex` is the authenticated caller's response (ground truth = the
        record exists and is served to its owner)."""
        anon_client = ctx.sessions.client_for(Role.ANON)
        if anon_client is None or anon_client is user_client:
            return None

        anon_ex = _send(anon_client, ep, field, own_value, Role.ANON.value)
        if anon_ex is None or anon_ex.error or anon_ex.status == 0:
            return None
        if _looks_denied(anon_ex) or anon_ex.status != 200:
            return None
        if _json_of(anon_ex) is None:
            return None  # anon got something, but not a JSON record

        sim = _json_similarity(user_ex, anon_ex)
        if sim < 0.90:
            return None  # anon got a different record — not the owner's object

        markers_hit = [
            m for m in ctx.success_markers
            if m.lower() in (anon_ex.body or "").lower()
        ]
        confidence = Confidence.CERTAIN if markers_hit else Confidence.FIRM
        detail = (
            f"The JSON object reference {ep.method} {ep.url} ({field}={own_value}) "
            f"returns the SAME protected record to an UNAUTHENTICATED request "
            f"(no session cookie) as it does to the authenticated owner — "
            f"json_similarity {sim:.2f}, status {anon_ex.status}, {anon_ex.length} "
            f"bytes, no login/deny markers. Object-level access control is "
            f"missing: anyone who can guess or enumerate the '{field}' value can "
            f"read another user's record without logging in."
        )
        return Finding(
            title=f"API IDOR: unauthenticated access to record via '{field}' "
                  f"on {urlsplit(ep.url).path}",
            technique=self.name,
            severity=Severity.HIGH,
            confidence=confidence,
            url=anon_ex.url,
            detail=detail,
            remediation=_REMEDIATION,
            evidence=[user_ex, anon_ex],
            extra={
                "field": field,
                "object_value": own_value,
                "access_dropped_to": "anonymous",
                "json_similarity": round(sim, 3),
                "success_markers_hit": markers_hit,
                "poc": anon_ex.as_curl(),
            },
        )

    # ------------------------------------------------------------- mutation
    def _probe_mutation(
        self,
        ctx: ScanContext,
        ep: Endpoint,
        field: str,
        cand: str,
        user_client,
        second_client,
        base_ex: HttpExchange,
        own_value: str,
    ) -> Optional[Finding]:
        """Walk a neighbouring / opaque id and decide via differential/heuristic."""
        user_ex = _send(user_client, ep, field, cand, Role.USER.value)
        if user_ex is None or user_ex.error or user_ex.status == 0:
            return None
        if user_ex.status != 200 or _looks_denied(user_ex):
            return None
        if _json_of(user_ex) is None:
            return None

        # If a SECOND_USER session exists, use it as ground truth: B viewing the
        # same mutated id is the strongest baseline.
        if second_client is not None:
            priv_ex = _send(second_client, ep, field, cand, Role.SECOND_USER.value)
            if priv_ex is not None and not priv_ex.error and priv_ex.status:
                diff = ctx.diff(priv_ex, user_ex)
                sim = _json_similarity(priv_ex, user_ex)
                if diff.verdict == Verdict.MISSING_AC or sim >= 0.90:
                    conf = Confidence.CERTAIN if sim >= 0.90 else max(
                        diff.confidence, Confidence.FIRM)
                    detail = (
                        f"USER requested {ep.method} {ep.url} with {field}={cand} "
                        f"(mutation of own {field}={own_value}) and received the "
                        f"same JSON record a second user's session sees "
                        f"(json_similarity={sim:.2f}). {diff.reason}"
                    )
                    return Finding(
                        title=f"API IDOR: horizontal access via '{field}' on "
                              f"{urlsplit(ep.url).path}",
                        technique=self.name,
                        severity=Severity.HIGH,
                        confidence=conf,
                        url=user_ex.url,
                        detail=detail,
                        remediation=_REMEDIATION,
                        evidence=[priv_ex, user_ex],
                        extra={
                            "field": field,
                            "own_value": own_value,
                            "tested_value": cand,
                            "verdict": diff.verdict.value,
                            "json_similarity": round(sim, 3),
                            "poc": user_ex.as_curl(),
                        },
                    )
            return None  # had a baseline, it disagreed — treat as enforced

        # No second identity: weaker signal. Flag only if the mutated id returns
        # a *different, valid* JSON record than the caller's own — i.e. we appear
        # to have pulled someone else's data.
        if not _looks_different_record(base_ex, user_ex):
            return None
        sim = _json_similarity(base_ex, user_ex)
        detail = (
            f"USER requested {ep.method} {ep.url} with {field}={cand} (mutation "
            f"of own {field}={own_value}) and received a different, valid JSON "
            f"record: status={user_ex.status}, {user_ex.length} bytes, no deny "
            f"markers, json_similarity to own record {sim:.2f}. No second "
            f"identity is configured, so ownership could not be proven — verify "
            f"the returned record does not belong to the caller."
        )
        return Finding(
            title=f"Possible API IDOR: '{field}' returns other record on "
                  f"{urlsplit(ep.url).path}",
            technique=self.name,
            severity=Severity.HIGH,
            confidence=Confidence.TENTATIVE,
            url=user_ex.url,
            detail=detail,
            remediation=_REMEDIATION,
            evidence=[base_ex, user_ex],
            extra={
                "field": field,
                "own_value": own_value,
                "tested_value": cand,
                "json_similarity": round(sim, 3),
                "poc": user_ex.as_curl(),
            },
        )


# ----------------------------------------------------------------------
# Module-level helpers
# ----------------------------------------------------------------------
def _is_json_endpoint(ep: Endpoint) -> bool:
    """Does this endpoint look like a JSON/REST target worth probing?"""
    if ep.content_type and "json" in ep.content_type.lower():
        return True
    url_l = (ep.url or "").lower()
    path = urlsplit(url_l).path
    if "/api/" in url_l or path.endswith(".json"):
        return True
    if ep.body and _parse_json(ep.body) is not None:
        return True
    return False


def _id_fields_of(ep: Endpoint) -> list[tuple[str, str]]:
    """Id-like (name, value) pairs carried in the request (query params + body).

    Preference order mirrors idor.py: interesting_params first, then params,
    then keys of a JSON request body. De-duplicated by field name.
    """
    out: list[tuple[str, str]] = []
    taken: set[str] = set()

    def _add(name: str, value: Any) -> None:
        if not name or name in taken:
            return
        if not _looks_id_key(name):
            return
        taken.add(name)
        out.append((name, "" if value is None else str(value)))

    for name in list(ep.interesting_params):
        if name in ep.params:
            _add(name, ep.params.get(name))
    for name, value in ep.params.items():
        _add(name, value)
    body_obj = _parse_json(ep.body) if ep.body else None
    if isinstance(body_obj, dict):
        for name, value in body_obj.items():
            if not isinstance(value, (dict, list)):
                _add(name, value)
    return out


def _looks_id_key(name: str) -> bool:
    n = (name or "").lower()
    if not n:
        return False
    return any(h in n for h in _ID_KEY_HINTS)


def _second_user_values(identities: dict, shared: dict) -> list[str]:
    """B's known object ids: ctx.shared['identities']['user2'] ∪ ['b_objects']."""
    out: list[str] = []

    def _push(raw: Any) -> None:
        if raw is None:
            return
        items = raw if isinstance(raw, (list, tuple, set)) else [raw]
        for v in items:
            if v is None:
                continue
            s = str(v).strip()
            if s and s not in out:
                out.append(s)

    if identities:
        for k in ("user2", "SECOND_USER", "second_user"):
            if k in identities:
                _push(identities[k])
                break
    _push(shared.get("b_objects"))
    return out


def _mutations(value: str) -> list[str]:
    """Numeric neighbours (zero-pad preserved) plus a couple of opaque nudges."""
    out: list[str] = []
    if value.isdigit():
        n = int(value)
        # Preserve zero-padding: an id like "0254809" must yield "0254810", not
        # "254810" — many APIs treat the padded form as the canonical key and
        # 400/404 on the unpadded one, silently killing every probe.
        width = len(value) if value.startswith("0") and len(value) > 1 else 0
        for d in _DELTAS:
            m = n + d
            if m >= 0 and m != n:
                s = str(m).zfill(width) if width else str(m)
                if s not in out:
                    out.append(s)
        return out
    # Opaque id: nudge a trailing numeric suffix if present (e.g. "order-41").
    for i in range(len(value) - 1, -1, -1):
        if not value[i].isdigit():
            break
    else:
        i = -1
    prefix, suffix = value[: i + 1], value[i + 1:]
    if suffix.isdigit() and suffix:
        base = int(suffix)
        width = len(suffix) if suffix.startswith("0") else 0
        for d in (1, -1):
            m = base + d
            if m >= 0:
                s = str(m).zfill(width) if width else str(m)
                cand = prefix + s
                if cand != value and cand not in out:
                    out.append(cand)
    return out


def _looks_different_record(base_ex: HttpExchange, test_ex: HttpExchange) -> bool:
    """Heuristic for the no-second-user case: same schema, different content."""
    if test_ex.length < 20:
        return False
    if (test_ex.body or "") == (base_ex.body or ""):
        return False  # identical response — not another record
    sim = _json_similarity(base_ex, test_ex)
    # Same structure (high-ish similarity) but not identical => likely a
    # different record rendered by the same endpoint.
    return 0.55 <= sim < 0.999


def _parse_json(text: Optional[str]) -> Any:
    """Best-effort json.loads; returns None on anything that isn't JSON."""
    if not text:
        return None
    s = text.strip()
    if not s or s[0] not in "{[":
        return None
    try:
        return json.loads(s)
    except Exception:
        return None


def _json_of(ex: HttpExchange) -> Any:
    """Parsed JSON body of an exchange, or None."""
    if ex is None or ex.error:
        return None
    return _parse_json(ex.body)


def _canonical(obj: Any) -> str:
    """Stable, normalized serialization of a JSON value for comparison."""
    try:
        dumped = json.dumps(obj, sort_keys=True, separators=(",", ":"),
                            default=str)
    except Exception:
        dumped = str(obj)
    return _normalize(dumped)


def _json_similarity(a: HttpExchange, b: HttpExchange) -> float:
    """Similarity of two responses as JSON records (key-order/whitespace
    agnostic). Falls back to normalized-text similarity if either isn't JSON."""
    ja, jb = _json_of(a), _json_of(b)
    if ja is not None and jb is not None:
        return _similarity(_canonical(ja), _canonical(jb))
    return _similarity(_normalize(a.body or ""), _normalize(b.body or ""))


def _json_reflects(ex: HttpExchange, value: str) -> bool:
    """True if `value` appears as a value inside the parsed JSON record — a
    stronger signal than a raw substring match (avoids incidental hits)."""
    if not value or ex is None or ex.error:
        return False
    obj = _json_of(ex)
    if obj is None:
        return False
    target = value.strip().lower()
    if not target:
        return False

    def _walk(node: Any) -> bool:
        if isinstance(node, dict):
            return any(_walk(v) for v in node.values())
        if isinstance(node, list):
            return any(_walk(v) for v in node)
        if isinstance(node, bool) or node is None:
            return False
        return str(node).strip().lower() == target

    return _walk(obj)


def _send(client, ep: Endpoint, field: str, value: str,
          role: str) -> Optional[HttpExchange]:
    """Re-issue a JSON endpoint with one id field overridden. Never raises.

    The field is replaced wherever it lives — query/body param or a key of the
    JSON request body — so path-agnostic id references are handled uniformly."""
    if client is None:
        return None
    method = (ep.method or "GET").upper()
    params = dict(ep.params)
    body_obj = _parse_json(ep.body) if ep.body else None

    replaced = False
    if field in params:
        params[field] = value
        replaced = True
    if isinstance(body_obj, dict) and field in body_obj:
        body_obj[field] = value
        replaced = True
    if not replaced:
        params[field] = value  # default: carry it as a param

    sp = urlsplit(ep.url)
    base = urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))
    try:
        if method == "GET":
            return client.request("GET", base, params=params, role=role)
        if isinstance(body_obj, (dict, list)):
            return client.request(method, base, json_body=body_obj, role=role)
        return client.request(method, base, json_body=params, role=role)
    except Exception:
        return None  # best-effort: swallow and move on
