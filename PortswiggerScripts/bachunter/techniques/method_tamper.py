"""
HTTP method / verb tampering — access-control bypass via the *how* of a
request rather than the *what*.

Many apps gate a privileged action on one canonical verb (e.g. ``POST
/admin/delete``) but route — or quietly accept — the same action through an
alternate verb whose handler skips the authorization check. Classic bypasses:

  - swap the verb:           POST  -> GET (params move to the query string)
  - downgrade to a read:     POST  -> HEAD / GET
  - sidestep with PUT/PATCH: the AC middleware only guards POST
  - method-override headers:  X-HTTP-Method-Override / X-HTTP-Method /
                              X-Method-Override let a benign wire verb be
                              re-interpreted by the framework after the AC check
  - an unrecognized verb:     the router falls back to a default handler that
                              never enforced the role gate

Strategy (pure differential, no business-logic knowledge):
  1. Use the ADMIN session as ground truth — fire the canonical request and
     keep its response as the privileged baseline (the action's real effect).
  2. Confirm the low-priv identity is genuinely DENIED on the canonical verb
     (otherwise there is no access control to circumvent — that's plain
     forced-browsing, handled elsewhere).
  3. Replay the *same* action with each alternate verb / override header as the
     low-priv identity. If any alternate yields ``MISSING_AC`` against the admin
     baseline (or trips a success marker), the verb gate is bypassable.

Findings are HIGH severity; the winning verb/override is recorded in ``extra``.
"""
from __future__ import annotations

from typing import Iterable, Optional
from urllib.parse import urlsplit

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
    "edit", "add", "reset", "transfer", "config", "setting",
)

# Methods we will try as alternates. DELETE is deliberately excluded — we never
# want to fire a destructive verb the canonical request didn't already use.
_CANDIDATE_VERBS = ("GET", "POST", "HEAD", "PUT", "PATCH")

# Headers that frameworks honour to override the effective HTTP method.
_OVERRIDE_HEADERS = ("X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override")

# Verbs whose handler conventionally carries a request body / form params.
_BODY_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class MethodTamperTechnique(Technique):
    """Retry ADMIN-only actions with alternate verbs / override headers as a
    low-privilege identity, looking for a method gate that can be circumvented."""

    name = "method-tamper"
    description = (
        "Bypass HTTP method-based access control by replaying a denied "
        "privileged action with alternate verbs (GET/HEAD/PUT/PATCH), "
        "method-override headers, or an unrecognized verb."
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
            admin_canon = self._dispatch(admin, ep.method, ep, role=Role.ADMIN)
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
        """Confirm the canonical verb is denied for `role`, then hunt for an
        alternate verb/override that slips through."""
        user_canon = self._dispatch(client, ep.method, ep, role=role)
        if user_canon is None:
            return None

        # Establish the baseline relationship admin-vs-low-priv on the canonical
        # verb. We only care about endpoints where the canonical request is
        # ENFORCED (admin allowed, low-priv denied) — that's the gate to bypass.
        base = ctx.diff(admin_canon, user_canon)
        if base.verdict != Verdict.ENFORCED:
            # ERROR/INCONCLUSIVE -> no usable ground truth.
            # MISSING_AC        -> already accessible canonically (not our bug).
            return None

        canonical = ep.method.upper()
        for kind, wire_method, headers, label in self._build_attempts(canonical):
            test = self._dispatch(client, wire_method, ep, role=role, headers=headers)
            if test is None:
                continue
            diff = ctx.diff(admin_canon, test)
            if diff.verdict != Verdict.MISSING_AC:
                continue

            markers_hit = [
                m for m in ctx.success_markers
                if m.lower() in (test.body or "").lower()
            ]
            override = next(iter(headers.items())) if headers else None
            return Finding(
                title=f"Method-based access control bypass ({label})",
                technique=self.name,
                severity=Severity.HIGH,
                confidence=diff.confidence,
                url=ep.url,
                detail=(
                    f"The privileged action '{canonical} {ep.url}' is denied to "
                    f"the {role.value} identity on its canonical verb "
                    f"(baseline: {base.reason}), but the SAME action succeeds when "
                    f"replayed as '{label}'. The differential engine rates the "
                    f"low-priv response against the ADMIN ground truth as "
                    f"MISSING_AC: {diff.reason}. The authorization check is bound "
                    f"to the HTTP method/verb and can be circumvented."
                ),
                remediation=(
                    "Enforce authorization on the action itself, independent of "
                    "the HTTP method. Apply the same access-control checks to "
                    "every verb (including HEAD and unrecognized methods), reject "
                    "method-override headers unless explicitly required, and "
                    "return 405 for unexpected verbs instead of falling through "
                    "to an unguarded handler."
                ),
                evidence=[admin_canon, user_canon, test],
                extra={
                    "canonical_method": canonical,
                    "bypass_kind": kind,
                    "wire_method": wire_method,
                    "override_header": override[0] if override else None,
                    "override_value": override[1] if override else None,
                    "bypass_label": label,
                    "role": role.value,
                    "baseline_verdict": base.verdict.value,
                    "baseline_reason": base.reason,
                    "bypass_reason": diff.reason,
                    "bypass_similarity": round(diff.similarity, 3),
                    "success_markers_hit": markers_hit,
                },
            )
        return None

    # ------------------------------------------------------------- attempts
    def _build_attempts(self, canonical: str):
        """Yield (kind, wire_method, headers|None, human_label) tuples."""
        attempts: list[tuple[str, str, Optional[dict[str, str]], str]] = []

        # 1. Straight verb swaps (params relocate to query for read verbs).
        for verb in _CANDIDATE_VERBS:
            if verb == canonical:
                continue
            attempts.append(("verb-swap", verb, None, f"{canonical}->{verb}"))

        # 2. An unrecognized verb. The HttpClient force-uppercases the method, so
        #    true lowercase/odd-case can't be transmitted; an unknown verb is the
        #    practical equivalent — routers often fall back to a handler that
        #    never ran the role gate.
        attempts.append(
            ("verb-unknown", canonical + "X", None, f"unknown-verb {canonical}X")
        )

        # 3. Method-override headers: send a benign wire verb but ask the
        #    framework to re-interpret it after the AC check has run.
        for header in _OVERRIDE_HEADERS:
            attempts.append(
                ("override", "GET", {header: canonical},
                 f"GET +{header}:{canonical}")
            )
            attempts.append(
                ("override", "POST", {header: "GET"},
                 f"POST +{header}:GET")
            )
        return attempts

    # --------------------------------------------------------------- helpers
    @staticmethod
    def _is_candidate(ep: Endpoint) -> bool:
        """Focus on state-changing / privileged-looking actions. A plain GET to
        a static path is forced-browsing territory, not method tampering."""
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
        ep: Endpoint,
        *,
        role: Role,
        headers: Optional[dict[str, str]] = None,
    ) -> Optional[HttpExchange]:
        """Fire one request, placing params where the verb expects them. Never
        raises — returns None if even the wrapped client blew up."""
        method_u = method.upper()
        req_headers = dict(headers) if headers else {}
        try:
            if method_u in _BODY_METHODS:
                # Body verbs: prefer the captured raw body, else form-encode params.
                if ep.body is not None:
                    if ep.content_type:
                        req_headers.setdefault("Content-Type", ep.content_type)
                    return client.request(
                        method_u, ep.url, headers=req_headers or None,
                        data=ep.body, role=role.value,
                    )
                return client.request(
                    method_u, ep.url, headers=req_headers or None,
                    data=(ep.params or None), role=role.value,
                )
            # Read verbs (GET/HEAD/unknown): params ride in the query string.
            return client.request(
                method_u, ep.url, headers=req_headers or None,
                params=(ep.params or None), role=role.value,
            )
        except Exception:
            # Defensive: HttpClient already swallows RequestException, but a
            # malformed param/header must not abort the whole scan.
            return None
