"""
Extended HTTP verb & content-type fuzzing — the *broad* companion to
``method_tamper.py``.

Where ``method_tamper`` runs the tight, high-signal core (POST<->GET swaps and
method-override headers), this module goes wide. The premise is the same: an
authorization check is often welded to one *shape* of request — a specific verb,
a specific URL spelling, a specific ``Content-Type`` — and the app quietly serves
the same privileged action through a shape the gate never anticipated:

  - uncommon verbs:      OPTIONS / TRACE / PROPFIND / DEBUG or an arbitrary
                         ``FOO`` may route to a fall-through handler that never
                         ran the role check (CONNECT is deliberately skipped —
                         it is a proxy verb, not a resource verb).
  - trailing-path tricks: ``/``, ``/.``, ``%2e``, ``;``, ``.json``, ``/..;/`` and
                         friends change the string the *router / WAF* matches on
                         while still resolving to the same handler downstream —
                         a classic normalization-mismatch authz bypass.
  - Content-Type swaps:   a CSRF / authz filter bound to
                         ``application/x-www-form-urlencoded`` can be sidestepped
                         by re-encoding the same write as ``application/json`` or
                         ``text/plain`` (and vice-versa).

Strategy (pure differential, no business-logic knowledge — mirrors method_tamper):
  1. ADMIN (or any owning) session is ground truth: fire the canonical request
     and keep its privileged response.
  2. Confirm the low-priv identity is genuinely DENIED on the canonical request
     (verdict ENFORCED) — otherwise there is no gate to bypass.
  3. Replay the SAME action from the low-priv identity through each variant. If
     any variant reads as ``MISSING_AC`` against the admin baseline (or trips a
     success marker), the gate is bypassable.

Findings are HIGH severity; the winning variant is recorded in ``extra``.
"""
from __future__ import annotations

from typing import Iterable, Optional
from urllib.parse import urlencode, urlsplit, urlunsplit

from ..core.base import ScanContext, Technique
from ..core.differential import Verdict
from ..core.models import (
    Confidence,
    Endpoint,
    Finding,
    HttpExchange,
    Role,
    Severity,
)

# Path fragments that hint at a privileged / state-changing action worth probing.
_PRIV_HINTS = (
    "admin", "delete", "remove", "promote", "demote", "role", "roles",
    "upgrade", "grant", "revoke", "disable", "enable", "approve", "reject",
    "ban", "block", "privile", "manage", "moderat", "update", "create",
    "edit", "add", "reset", "transfer", "config", "setting", "account",
)

# Uncommon verbs to fling at the router. These are deliberately BROADER than the
# GET/POST/HEAD/PUT/PATCH core method_tamper already covers. CONNECT is excluded
# (proxy-only), and no destructive verb the canonical request didn't already use
# is invented here — these are read-ish / metadata verbs plus a made-up token.
_UNCOMMON_VERBS = ("OPTIONS", "TRACE", "PROPFIND", "DEBUG", "FOO")

# Case-varied verbs. NOTE: HttpClient force-uppercases the method on the wire, so
# these cannot actually be transmitted mixed-case — an unrecognized/odd-case verb
# collapses to the "unknown verb" probe below (routers frequently fall through to
# a default handler that never ran the role gate). Kept here for label fidelity.
_CASE_VERBS = ("Get", "pOsT")

# Trailing-path / normalization tricks appended to the resource path. Each keeps
# the handler reachable while changing the string a route matcher or WAF sees.
_PATH_TRICKS = (
    "/",        # trailing slash — /admin vs /admin/
    "/.",       # current-dir segment
    "%2e",      # percent-encoded dot
    ";",        # matrix/param separator (Tomcat/Spring path params)
    "?",        # empty trailing query
    "#",        # fragment terminator
    ".json",    # content-negotiation suffix
    "/..;/",    # semicolon-guarded traversal (Spring MVC normalization gap)
)

# Content-Type spellings to swap a write between, defeating a filter bound to one.
#   mode -> (Content-Type header value | None for the library default)
_CT_MODES = (
    ("json", "application/json"),
    ("form", "application/x-www-form-urlencoded"),
    ("text", "text/plain"),
)

# Verbs whose handler conventionally carries a request body / form params.
_BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class VerbFuzzTechnique(Technique):
    """Broadly fuzz the verb, URL spelling and Content-Type of a denied
    privileged action, hunting for a request shape the authorization gate never
    guarded."""

    name = "verb-fuzz"
    description = (
        "Extended HTTP verb & content-type fuzzing: replay a denied privileged "
        "action with uncommon verbs (OPTIONS/TRACE/PROPFIND/DEBUG/arbitrary), "
        "trailing-path normalization tricks, and Content-Type swaps to bypass "
        "authz/CSRF filters bound to a specific request shape."
    )
    category = "access-control"

    # ------------------------------------------------------------------ run
    def run(self, ctx: ScanContext) -> Iterable[Finding]:
        admin = ctx.sessions.client_for(Role.ADMIN)
        if not admin or not ctx.sessions.is_authenticated(Role.ADMIN):
            # No ground-truth identity — we can't tell a real action apart from
            # noise, so stay silent rather than guess. (Best-effort: bail clean.)
            return

        # Low-privilege identities to test the bypass from.
        low_roles = [
            r for r in ctx.roles_present()
            if r in (Role.USER, Role.SECOND_USER, Role.ANON)
        ]
        if not low_roles:
            return

        seen: set[str] = set()
        for ep in ctx.endpoints:
            if not self._is_candidate(ep):
                continue
            key = ep.key()
            if key in seen:
                continue
            seen.add(key)

            # Ground truth: the canonical action as ADMIN.
            admin_canon = self._dispatch(admin, ep.method, ep.url, ep, role=Role.ADMIN)
            if admin_canon is None:
                continue

            for role in low_roles:
                client = ctx.sessions.client_for(role)
                if client is None:
                    continue
                finding = self._probe_role(ctx, ep, admin_canon, role, client)
                if finding is not None:
                    yield finding
                    # One confirmed bypass per endpoint is enough signal; move on.
                    break

    # ---------------------------------------------------------- per-identity
    def _probe_role(
        self,
        ctx: ScanContext,
        ep: Endpoint,
        admin_canon: HttpExchange,
        role: Role,
        client,
    ) -> Optional[Finding]:
        """Confirm the canonical request is denied for `role`, then hunt for a
        verb / path / content-type variant that slips through."""
        user_canon = self._dispatch(client, ep.method, ep.url, ep, role=role)
        if user_canon is None:
            return None

        # We only care about endpoints where the canonical request is ENFORCED
        # (admin allowed, low-priv denied) — that's the gate to bypass.
        base = ctx.diff(admin_canon, user_canon)
        if base.verdict != Verdict.ENFORCED:
            # ERROR/INCONCLUSIVE -> no usable ground truth.
            # MISSING_AC        -> already accessible canonically (not our bug).
            return None

        canonical = ep.method.upper()
        for kind, wire_method, url, headers, ct_mode, label in self._build_attempts(ep):
            test = self._dispatch(
                client, wire_method, url, ep, role=role,
                headers=headers, ct_mode=ct_mode,
            )
            if test is None:
                continue
            diff = ctx.diff(admin_canon, test)
            if diff.verdict != Verdict.MISSING_AC:
                continue

            markers_hit = [
                m for m in ctx.success_markers
                if m.lower() in (test.body or "").lower()
            ]
            ct_used = test.request_headers.get("Content-Type")
            return Finding(
                title=f"Access-control bypass via request-shape fuzzing ({label})",
                technique=self.name,
                severity=Severity.HIGH,
                confidence=diff.confidence,
                url=ep.url,
                detail=(
                    f"The privileged action '{canonical} {ep.url}' is denied to "
                    f"the {role.value} identity in its canonical shape (baseline: "
                    f"{base.reason}), but the SAME action succeeds when replayed as "
                    f"'{label}'. The differential engine rates the low-priv response "
                    f"against the ADMIN ground truth as MISSING_AC: {diff.reason}. "
                    f"The authorization check is bound to the request's verb / URL "
                    f"spelling / Content-Type and can be circumvented by varying it."
                ),
                remediation=(
                    "Enforce authorization on the action itself, independent of the "
                    "request's surface form. Canonicalize the URL (resolve dot / "
                    "semicolon / encoded-separator segments) BEFORE the access check, "
                    "return 405 for unexpected verbs instead of falling through to an "
                    "unguarded handler, and apply the same authz/CSRF checks "
                    "regardless of Content-Type."
                ),
                evidence=[admin_canon, user_canon, test],
                extra={
                    "canonical_method": canonical,
                    "canonical_url": ep.url,
                    "bypass_kind": kind,
                    "wire_method": wire_method,
                    "variant_url": url,
                    "content_type": ct_used,
                    "bypass_label": label,
                    "role": role.value,
                    "baseline_verdict": base.verdict.value,
                    "baseline_reason": base.reason,
                    "bypass_reason": diff.reason,
                    "bypass_similarity": round(diff.similarity, 3),
                    "success_markers_hit": markers_hit,
                    "poc": test.as_curl(),
                },
            )
        return None

    # ------------------------------------------------------------- attempts
    def _build_attempts(self, ep: Endpoint):
        """Yield (kind, wire_method, url, headers|None, ct_mode|None, label)."""
        canonical = ep.method.upper()
        is_write = canonical in _BODY_METHODS or ep.body is not None
        attempts: list[
            tuple[str, str, str, Optional[dict[str, str]], Optional[str], str]
        ] = []

        # 1. Uncommon verbs against the canonical URL — a fall-through handler may
        #    skip the role gate the canonical verb enforces.
        for verb in _UNCOMMON_VERBS:
            if verb == canonical:
                continue
            attempts.append(
                ("verb-uncommon", verb, ep.url, None, None,
                 f"{canonical}->{verb}")
            )

        # 2. Case-varied verbs. The client force-uppercases the wire method, so
        #    these ride as the practical equivalent of an unknown verb — routers
        #    often default-route it to an unguarded handler.
        for verb in _CASE_VERBS:
            attempts.append(
                ("verb-case", verb, ep.url, None, None,
                 f"case-varied verb '{verb}'")
            )

        # 3. Trailing-path / normalization tricks on the canonical verb — same
        #    handler, different string for the route matcher / WAF to gate on.
        for trick in _PATH_TRICKS:
            url = _apply_path_trick(ep.url, trick)
            if url == ep.url:
                continue
            attempts.append(
                ("path-trick", canonical, url, None, None,
                 f"path suffix '{trick}'")
            )

        # 4. Content-Type swaps on writes — defeat a filter welded to one type.
        if is_write:
            canon_ct = (ep.content_type or "").lower()
            for mode, ct_value in _CT_MODES:
                if ct_value in canon_ct:
                    continue  # already the canonical spelling — nothing to swap
                attempts.append(
                    ("content-type", canonical, ep.url, None, mode,
                     f"Content-Type -> {ct_value}")
                )
        return attempts

    # --------------------------------------------------------------- helpers
    @staticmethod
    def _is_candidate(ep: Endpoint) -> bool:
        """Focus on state-changing / privileged-looking actions. A plain GET to
        a static path is forced-browsing territory, not verb fuzzing."""
        if ep.method.upper() != "GET":
            return True
        if ep.interesting_params:
            return True
        path = urlsplit(ep.url).path.lower()
        return any(h in path for h in _PRIV_HINTS)

    @staticmethod
    def _dispatch(
        client,
        method: str,
        url: str,
        ep: Endpoint,
        *,
        role: Role,
        headers: Optional[dict[str, str]] = None,
        ct_mode: Optional[str] = None,
    ) -> Optional[HttpExchange]:
        """Fire one request, placing params/body where the shape expects them.
        Never raises — returns None if even the wrapped client blew up."""
        method_u = method.upper()
        req_headers = dict(headers) if headers else {}
        is_write = method_u in _BODY_METHODS or ep.body is not None
        try:
            # --- explicit Content-Type swap on a write -----------------------
            if ct_mode is not None:
                if ct_mode == "json":
                    return client.request(
                        method_u, url, headers=req_headers or None,
                        json_body=(ep.params or {}), role=role.value,
                    )
                if ct_mode == "form":
                    return client.request(
                        method_u, url, headers=req_headers or None,
                        data=(ep.params or None), role=role.value,
                    )
                # text/plain: hand the same params over as a raw urlencoded blob
                # under a mislabelled Content-Type — the swap under test.
                req_headers.setdefault("Content-Type", "text/plain")
                raw = ep.body if ep.body is not None else urlencode(ep.params or {})
                return client.request(
                    method_u, url, headers=req_headers or None,
                    data=raw, role=role.value,
                )

            # --- body-shaped verbs: preserve the captured action -------------
            if is_write:
                if ep.body is not None:
                    if ep.content_type:
                        req_headers.setdefault("Content-Type", ep.content_type)
                    return client.request(
                        method_u, url, headers=req_headers or None,
                        data=ep.body, role=role.value,
                    )
                return client.request(
                    method_u, url, headers=req_headers or None,
                    data=(ep.params or None), role=role.value,
                )

            # --- read-shaped verbs (GET/OPTIONS/unknown): params in the query -
            return client.request(
                method_u, url, headers=req_headers or None,
                params=(ep.params or None), role=role.value,
            )
        except Exception:
            # Defensive: HttpClient already swallows RequestException, but a
            # malformed verb/path/header must not abort the whole scan.
            return None


# ----------------------------------------------------------------------
# Module-level helpers
# ----------------------------------------------------------------------
def _apply_path_trick(url: str, suffix: str) -> str:
    """Append a normalization trick to the URL path, preserving the query.

    Suffixes are joined onto the path component verbatim (no re-encoding) so the
    exact odd string reaches the server's route matcher — that mismatch between
    what the WAF/router normalizes and what the handler resolves is the bug we
    are probing for.
    """
    sp = urlsplit(url)
    new_path = (sp.path or "/") + suffix
    return urlunsplit((sp.scheme, sp.netloc, new_path, sp.query, ""))
