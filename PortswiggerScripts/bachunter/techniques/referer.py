"""
Referer-based access control technique.

Some apps gate privileged *sub-actions* reachable from an admin page (e.g.
`/admin/delete`, `/admin/upgrade`, `/admin-roles?action=upgrade`) by checking
that the request's `Referer` header points at the admin page — instead of
checking the caller's role. That is trivially forgeable.

Strategy, per low-privilege identity (USER / SECOND_USER / ANON):
  1. Fire the sub-action as ADMIN to establish a ground-truth "this worked"
     baseline (the privileged response).
  2. Fire the same sub-action with NO Referer -> expect it to be denied
     (proves access control is normally "enforced").
  3. Fire it again WITH `Referer: <admin page url>`.
If step 3 suddenly grants access (differential says MISSING_AC, or a
success_marker shows up) while step 2 was denied, the only thing that changed
is a forgeable header — a Referer-based access-control bypass.
"""
from __future__ import annotations

from typing import Iterable, Optional
from urllib.parse import urlsplit

from ..core.base import Technique, ScanContext
from ..core.differential import Verdict
from ..core.models import (
    Confidence,
    Endpoint,
    Finding,
    HttpExchange,
    Role,
    Severity,
)


# Path/query tokens that hint an endpoint is a privileged admin *action*
# (as opposed to the admin landing page itself).
_ACTION_TOKENS = (
    "delete", "upgrade", "downgrade", "promote", "demote", "remove",
    "ban", "unban", "block", "unblock", "disable", "enable", "grant",
    "revoke", "approve", "reject", "role", "roles", "privilege", "admin-roles",
)
# Privileged values that an `action`-style param commonly carries.
_ACTION_VALUES = (
    "delete", "upgrade", "downgrade", "promote", "demote", "remove",
    "ban", "block", "disable", "enable", "grant", "revoke",
)
# Low-privilege identities we try the bypass as, most→least privileged.
_LOW_ROLES = (Role.USER, Role.SECOND_USER, Role.ANON)


class RefererTechnique(Technique):
    """Detect access control that trusts the (forgeable) `Referer` header."""

    name = "referer-based"
    description = (
        "Privileged admin sub-actions gated by a Referer-header check rather "
        "than a real role check — bypassable by spoofing the Referer."
    )
    category = "access-control"

    def run(self, ctx: ScanContext) -> Iterable[Finding]:
        admin_url = self._admin_page_url(ctx)
        admin_client = ctx.sessions.client_for(Role.ADMIN)
        if admin_client is None:
            # Without an admin ground truth we can't tell "worked" from
            # "didn't" — bail quietly rather than guess.
            return

        present = set(ctx.roles_present())
        low_roles = [r for r in _LOW_ROLES if r in present]
        if not low_roles:
            return

        seen: set[str] = set()
        for ep in self._candidate_subactions(ctx, admin_url):
            key = ep.key()
            if key in seen:
                continue
            seen.add(key)

            # Ground-truth: admin performing the action should succeed.
            admin_ex = self._fire(admin_client, ep, referer=admin_url,
                                  role=Role.ADMIN.value)
            if admin_ex is None or admin_ex.error or admin_ex.status == 0:
                continue

            for role in low_roles:
                yield from self._probe_role(ctx, ep, admin_ex, role, admin_url)

    # ------------------------------------------------------------------
    def _probe_role(
        self,
        ctx: ScanContext,
        ep: Endpoint,
        admin_ex: HttpExchange,
        role: Role,
        admin_url: str,
    ) -> Iterable[Finding]:
        client = ctx.sessions.client_for(role)
        if client is None:
            return

        no_ref = self._fire(client, ep, referer=None, role=role.value)
        with_ref = self._fire(client, ep, referer=admin_url, role=role.value)
        if no_ref is None or with_ref is None:
            return

        # Does the spoofed Referer grant privileged access?
        ref_diff = ctx.diff(admin_ex, with_ref)
        if ref_diff.verdict != Verdict.MISSING_AC:
            return

        # Make sure the Referer is what flipped it: WITHOUT a Referer the same
        # identity must be denied. Otherwise the endpoint is just unprotected
        # (a different technique's finding), not Referer-gated.
        base_diff = ctx.diff(admin_ex, no_ref)
        if base_diff.verdict == Verdict.MISSING_AC:
            return

        confidence = ref_diff.confidence
        # The contrast (denied without Referer, granted with it) is a strong,
        # unambiguous signal — promote a merely-overlapping diff to FIRM.
        if confidence < Confidence.FIRM and base_diff.verdict == Verdict.ENFORCED:
            confidence = Confidence.FIRM

        path = urlsplit(ep.url).path
        yield Finding(
            title=f"Referer-based access control bypass on {path}",
            technique=self.name,
            severity=Severity.HIGH,
            confidence=confidence,
            url=ep.url,
            detail=(
                f"As '{role.value}', the request to {ep.method} {ep.url} was "
                f"denied with no Referer header but GRANTED once a "
                f"'Referer: {admin_url}' header was added. Access is gated on a "
                f"forgeable Referer header rather than the caller's role. "
                f"Differential vs the ADMIN baseline: {ref_diff.reason}"
            ),
            remediation=(
                "Enforce access control server-side based on the authenticated "
                "user's role/session, never on the Referer (or any other "
                "client-supplied) header. Remove the Referer check entirely."
            ),
            evidence=[admin_ex, no_ref, with_ref],
            extra={
                "role": role.value,
                "referer": admin_url,
                "endpoint": ep.key(),
                "baseline_verdict": base_diff.verdict.value,
                "bypass_similarity": round(ref_diff.similarity, 3),
            },
        )

    # ------------------------------------------------------------------
    def _candidate_subactions(
        self, ctx: ScanContext, admin_url: str
    ) -> list[Endpoint]:
        """Pick endpoints that look like privileged admin sub-actions."""
        out: list[Endpoint] = []
        for ep in ctx.endpoints:
            if self._is_admin_subaction(ep):
                out.append(ep)
        return out

    @staticmethod
    def _is_admin_subaction(ep: Endpoint) -> bool:
        sp = urlsplit(ep.url)
        path_l = sp.path.lower()
        # The bare admin landing page is not itself a sub-action.
        is_admin_root = path_l.rstrip("/").endswith("/admin")
        if is_admin_root and not ep.params:
            return False

        path_tokens = [seg for seg in path_l.split("/") if seg]
        has_action_path = any(
            tok in seg for seg in path_tokens for tok in _ACTION_TOKENS
        )
        # An `action=upgrade`-style query/body param.
        has_action_param = any(
            "action" in k.lower() or k.lower() in ("role", "privilege")
            for k in ep.params
        ) or any(
            str(v).lower() in _ACTION_VALUES for v in ep.params.values()
        )
        under_admin = "admin" in path_l

        # Require an admin association AND an action signal, OR a clearly
        # action-named path under any directory.
        if under_admin and (has_action_path or has_action_param or ep.params):
            return True
        if has_action_path and has_action_param:
            return True
        return False

    def _admin_page_url(self, ctx: ScanContext) -> str:
        """Best-effort admin page URL to use as the spoofed Referer."""
        for ep in ctx.endpoints:
            path = urlsplit(ep.url).path.lower().rstrip("/")
            if path.endswith("/admin") and ep.method.upper() == "GET":
                # Strip any query — we want the page, not an action.
                sp = urlsplit(ep.url)
                return f"{sp.scheme}://{sp.netloc}{sp.path}"
        return ctx.base_url.rstrip("/") + "/admin"

    # ------------------------------------------------------------------
    @staticmethod
    def _fire(
        client,
        ep: Endpoint,
        *,
        referer: Optional[str],
        role: Optional[str] = None,
    ) -> Optional[HttpExchange]:
        """Fire one endpoint, optionally with a spoofed Referer. Never raises."""
        method = (ep.method or "GET").upper()
        headers = {"Referer": referer} if referer else None
        kwargs: dict = {"headers": headers, "role": role}
        if method == "GET":
            if ep.params:
                kwargs["params"] = ep.params
        else:
            if ep.body is not None:
                kwargs["data"] = ep.body
            elif ep.params:
                kwargs["data"] = ep.params
            if ep.content_type:
                hdrs = dict(headers or {})
                hdrs["Content-Type"] = ep.content_type
                kwargs["headers"] = hdrs
        try:
            return client.request(method, ep.url, **kwargs)
        except Exception:  # best-effort coverage — keep scanning
            return None
