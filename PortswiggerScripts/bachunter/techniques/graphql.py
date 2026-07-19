"""
GraphQL object-level authorization (BOLA / IDOR) technique.

Idea: a GraphQL resolver that fetches an object by id (``node(id:)``,
``user(id:)``, ``order(id:)`` …) but forgets to check that the *caller* owns
that object lets one low-priv user read another user's data simply by asking
for it — the GraphQL flavour of IDOR. We test this the differential way, using
the SAME primitives as the REST IDOR module:

  1. Detect a GraphQL endpoint by POSTing a tiny ``{__typename}`` query to a few
     conventional paths (``/graphql`` …). A JSON body carrying ``data`` or
     ``errors`` means we're talking to GraphQL.
  2. Run an introspection-lite query to enumerate query fields that take an
     ``id``/``ID!`` argument (``node``, ``user``, ``order`` …).
  3. For each such field, as USER (A) ask for an object id that belongs to
     SECOND_USER (B) — pulled from ``ctx.shared['identities']['user2']`` /
     ``ctx.shared['b_objects']``. If A gets a non-null object with no authz
     error AND B's own session returns the same object, object-level access
     control is MISSING (decided via ``ctx.diff``).
  4. Auth-drop: replay the same query with NO session (ANON). If anon still
     gets the object, the field is world-readable.
  5. Also probe the global Relay ``node(id:"<GID>")`` pattern with a synthetic
     base64 ``Type:1`` global id.

We NEVER send mutations — read-only queries only. Severity is HIGH; confidence
follows the differential (CERTAIN on a success-marker / near-identical owner
body, FIRM on a strong differential or reflected identity, TENTATIVE otherwise).
If the target isn't GraphQL, ``run`` yields nothing quietly.
"""
from __future__ import annotations

import base64
import json
from typing import Iterable, Optional
from urllib.parse import urlsplit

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

# Conventional locations a GraphQL endpoint hides behind.
_GQL_PATHS = ("/graphql", "/api/graphql", "/graphql/v1", "/query")

# Argument names that usually carry a direct object reference.
_ID_ARG_NAMES = {"id", "uid", "userid", "user_id", "nodeid", "node_id"}

# Object types worth guessing for the global Relay node(id:) pattern.
_NODE_TYPES = ("User", "Order", "Account", "Customer", "Invoice", "Document")

# Substrings that mark a GraphQL error as an authorization denial (these appear
# in the JSON `errors[].message`, typically with HTTP 200).
_AUTHZ_ERROR_MARKERS = (
    "not authorized", "unauthorized", "forbidden", "permission",
    "access denied", "not allowed", "unauthenticated", "must be logged",
    "denied", "login required",
)

# Introspection-lite: just enough of the schema to find id-argument fields.
_INTROSPECTION = (
    "query{__schema{queryType{fields{name args{name type{kind name "
    "ofType{kind name ofType{kind name}}}}}}}}"
)

_REMEDIATION = (
    "Enforce object-level authorization inside every resolver that loads an "
    "object by id (including the global node(id:) resolver): verify the "
    "authenticated principal owns or may access the requested object server-"
    "side, rather than trusting that possession of the id implies access. Do "
    "not rely on obscurity of GraphQL global ids. Disable introspection in "
    "production."
)


class GraphqlTechnique(Technique):
    """Detect GraphQL object-level (BOLA/IDOR) authz flaws via differential."""

    name = "graphql-idor"
    description = (
        "GraphQL object-level authorization: enumerate id-argument query fields "
        "and check whether a low-priv user can read another identity's object."
    )
    category = "access-control"

    def run(self, ctx: ScanContext) -> Iterable[Finding]:
        user_client = ctx.sessions.client_for(Role.USER)
        if user_client is None:
            return  # no low-priv identity to test from

        url = self._detect(ctx, user_client)
        if url is None:
            return  # not a GraphQL endpoint — stay quiet

        second_client = (
            ctx.sessions.client_for(Role.SECOND_USER)
            if ctx.sessions.is_authenticated(Role.SECOND_USER)
            else None
        )
        anon_client = ctx.sessions.client_for(Role.ANON)
        if anon_client is user_client:
            anon_client = None

        seen: set[str] = set()  # dedupe findings across queries
        for query, label, value in self._build_queries(ctx, url, user_client):
            key = f"{label}|{value}"
            if key in seen:
                continue

            # USER (A) asks for the (B-owned) object. If A is denied or gets
            # nothing back, object-level access control is doing its job here.
            a_ex = self._gql(user_client, url, query, Role.USER.value)
            if not self._got_object(a_ex):
                continue

            f = self._probe_bola(
                ctx, url, query, label, value, a_ex, second_client,
            )
            if f is None:
                f = self._probe_auth_drop(
                    ctx, url, query, label, value, a_ex, anon_client,
                )
            if f is not None:
                seen.add(key)
                yield f

    # ------------------------------------------------------------------
    def _probe_bola(
        self,
        ctx: ScanContext,
        url: str,
        query: str,
        label: str,
        value: str,
        a_ex: HttpExchange,
        second_client,
    ) -> Optional[Finding]:
        """A already fetched a B-owned object; confirm with B's own session as
        ground truth (or a reflected identity marker)."""
        b_ex = self._gql(second_client, url, query, Role.SECOND_USER.value) \
            if second_client is not None else None

        diff = None
        if b_ex is not None and self._got_object(b_ex):
            diff = ctx.diff(b_ex, a_ex)  # priv=B (owner), test=A (attacker)

        reflects = bool(value) and len(value) >= 4 and reflects_identity(a_ex, value)
        missing = diff is not None and diff.verdict == Verdict.MISSING_AC

        if not (missing or reflects):
            return None

        # Confidence: CERTAIN only when the differential said so (success marker
        # or near-identical owner body); FIRM when A's body echoes B's marker.
        conf = Confidence.TENTATIVE
        if reflects:
            conf = Confidence.FIRM
        if missing:
            conf = max(conf, diff.confidence, Confidence.FIRM)

        evidence = [e for e in (b_ex, a_ex) if e is not None]
        reason = (diff.reason if diff is not None
                  else "USER response echoes another identity's value")
        detail = (
            f"USER (low-priv) issued the GraphQL query `{label}` against "
            f"{url} referencing another identity's object ({value}) and "
            f"received it: status={a_ex.status}, {a_ex.length} bytes, no authz "
            f"error. Differential vs SECOND_USER's owning session: {reason}"
        )
        if reflects:
            detail += f"; response reflects identity marker '{value}'"
        return Finding(
            title=f"GraphQL BOLA/IDOR via '{label}' on {urlsplit(url).path}",
            technique=self.name,
            severity=Severity.HIGH,
            confidence=conf,
            url=a_ex.url,
            detail=detail,
            remediation=_REMEDIATION,
            evidence=evidence,
            extra={
                "endpoint": url,
                "field": label,
                "tested_value": value,
                "owned_value_role": Role.SECOND_USER.value,
                "query": query,
                "verdict": diff.verdict.value if diff is not None else "reflects_identity",
                "similarity": round(diff.similarity, 3) if diff is not None else None,
                "poc": a_ex.as_curl(),
            },
        )

    # ------------------------------------------------------------- auth-drop
    def _probe_auth_drop(
        self,
        ctx: ScanContext,
        url: str,
        query: str,
        label: str,
        value: str,
        a_ex: HttpExchange,
        anon_client,
    ) -> Optional[Finding]:
        """Replay the SAME read with NO authentication. If anon still gets the
        object A saw, the field is world-readable — access control is missing."""
        if anon_client is None:
            return None
        anon_ex = self._gql(anon_client, url, query, Role.ANON.value)
        if not self._got_object(anon_ex) or _looks_denied(anon_ex):
            return None

        sim = _similarity(_normalize(a_ex.body), _normalize(anon_ex.body))
        if sim < 0.90:
            return None  # anon got *something*, but not the same object

        markers_hit = [
            m for m in ctx.success_markers
            if m.lower() in (anon_ex.body or "").lower()
        ]
        confidence = Confidence.CERTAIN if markers_hit else Confidence.FIRM
        detail = (
            f"The GraphQL query `{label}` against {url} returns the SAME object "
            f"to an UNAUTHENTICATED request (no session cookie) as it does to "
            f"the authenticated user — body similarity {sim:.2f}, status "
            f"{anon_ex.status}, {anon_ex.length} bytes, no authz error. Object-"
            f"level access control on this field is missing: anyone who can "
            f"guess the id ({value}) can read the data without logging in."
        )
        return Finding(
            title=f"GraphQL: unauthenticated object access via '{label}' "
                  f"on {urlsplit(url).path}",
            technique=self.name,
            severity=Severity.HIGH,
            confidence=confidence,
            url=anon_ex.url,
            detail=detail,
            remediation=_REMEDIATION,
            evidence=[a_ex, anon_ex],
            extra={
                "endpoint": url,
                "field": label,
                "tested_value": value,
                "access_dropped_to": "anonymous",
                "query": query,
                "similarity": round(sim, 3),
                "success_markers_hit": markers_hit,
                "poc": anon_ex.as_curl(),
            },
        )

    # ------------------------------------------------------------------
    def _detect(self, ctx: ScanContext, user_client) -> Optional[str]:
        """Find a live GraphQL endpoint. A JSON body with 'data' or 'errors'
        in response to `{__typename}` is the tell."""
        sp = urlsplit(ctx.base_url)
        root = f"{sp.scheme}://{sp.netloc}" if sp.scheme else ctx.base_url.rstrip("/")
        for path in _GQL_PATHS:
            url = root + path
            ex = self._gql(user_client, url, "{__typename}", Role.USER.value)
            if ex is None or ex.error or ex.status == 0:
                continue
            data = self._json(ex)
            if data is not None and ("data" in data or "errors" in data):
                return ex.url
        return None

    def _build_queries(self, ctx: ScanContext, url: str, user_client):
        """Yield (query, label, value) probes: introspected id-fields crossed
        with B's object values, plus the global node(id:) pattern."""
        b_values = self._b_object_values(ctx)

        # (a) introspection-lite -> id-argument query fields.
        id_fields = self._introspect_id_fields(url, user_client)
        for field, arg in id_fields[:12]:
            for value in (b_values or [])[:4]:
                q = "query { %s(%s: %s) { __typename } }" % (
                    field, arg, json.dumps(value))
                yield q, f"{field}({arg}:)", value

        # (d) global Relay node(id:"<base64 Type:1>") pattern. Try known B
        # values verbatim first, then synthetic Type:1 global ids.
        node_values: list[str] = list((b_values or [])[:2])
        for t in _NODE_TYPES:
            gid = base64.b64encode(f"{t}:1".encode()).decode()
            node_values.append(gid)
        for value in node_values:
            q = "query { node(id: %s) { __typename } }" % json.dumps(value)
            yield q, "node(id:)", value

    def _introspect_id_fields(self, url: str, user_client) -> list[tuple[str, str]]:
        """Return [(field_name, id_arg_name)] for query fields taking an ID arg.
        Empty if introspection is disabled (we still test node())."""
        ex = self._gql(user_client, url, _INTROSPECTION, Role.USER.value)
        data = self._json(ex)
        out: list[tuple[str, str]] = []
        try:
            fields = (data or {})["data"]["__schema"]["queryType"]["fields"]
        except (TypeError, KeyError):
            return out
        if not isinstance(fields, list):
            return out
        for fld in fields:
            if not isinstance(fld, dict):
                continue
            fname = fld.get("name")
            if not fname:
                continue
            for arg in (fld.get("args") or []):
                if isinstance(arg, dict) and _arg_is_id(arg):
                    out.append((fname, arg.get("name")))
                    break
        return out

    def _b_object_values(self, ctx: ScanContext) -> list[str]:
        """Object references belonging to SECOND_USER (B): merge
        ctx.shared['b_objects'] with the 'user2' identity value(s)."""
        out: list[str] = []
        shared = ctx.shared or {}
        for v in (shared.get("b_objects") or []):
            s = str(v).strip()
            if s and s not in out:
                out.append(s)
        entry = (shared.get("identities") or {}).get("user2")
        raw = entry if isinstance(entry, (list, tuple, set)) else [entry]
        for v in raw:
            if v is None:
                continue
            s = str(v).strip()
            if s and s not in out:
                out.append(s)
        return out

    # ------------------------------------------------------------- gql I/O
    def _gql(self, client, url: str, query: str,
             role: str) -> Optional[HttpExchange]:
        """POST a read-only GraphQL query. Never raises, never mutates."""
        if client is None:
            return None
        try:
            return client.request(
                "POST", url, json_body={"query": query}, role=role,
            )
        except Exception:
            return None  # best-effort: swallow and move on

    def _got_object(self, ex: Optional[HttpExchange]) -> bool:
        """True if the response is a GraphQL result carrying a non-null object
        and no authorization error."""
        if ex is None or ex.error or ex.status == 0:
            return False
        data = self._json(ex)
        if data is None or _has_authz_error(data):
            return False
        return _any_data(data)

    @staticmethod
    def _json(ex: Optional[HttpExchange]) -> Optional[dict]:
        if ex is None or ex.error or not ex.body:
            return None
        try:
            d = json.loads(ex.body)
        except Exception:
            return None
        return d if isinstance(d, dict) else None


# ----------------------------------------------------------------------
# Module-level helpers
# ----------------------------------------------------------------------
def _arg_is_id(arg: dict) -> bool:
    """True if a field argument is an id reference (name or ID scalar type)."""
    if (arg.get("name") or "").lower() in _ID_ARG_NAMES:
        return True
    t = arg.get("type")
    while isinstance(t, dict):
        if (t.get("name") or "") == "ID":
            return True
        t = t.get("ofType")
    return False


def _has_authz_error(data: dict) -> bool:
    """True if the GraphQL `errors` array signals an authorization denial."""
    errs = data.get("errors")
    if not isinstance(errs, list):
        return False
    for e in errs:
        msg = (e.get("message") if isinstance(e, dict) else str(e)) or ""
        low = str(msg).lower()
        if any(m in low for m in _AUTHZ_ERROR_MARKERS):
            return True
    return False


def _any_data(data: dict) -> bool:
    """True if the `data` object holds at least one non-null field value."""
    d = data.get("data")
    return isinstance(d, dict) and any(v is not None for v in d.values())
