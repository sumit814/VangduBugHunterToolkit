"""
Vertical privilege-escalation technique.

Two escalation paths are probed, both leaning on the differential engine so we
never have to understand the app's business logic:

  (A) Forced browsing — admin-only URLs (a built-in list plus anything discovery
      flagged as wordlist/robots/js sourced) are fetched as ADMIN to establish a
      privileged ground-truth, then replayed as USER and ANON. If a lower role
      gets the same privileged content, access control is missing.

  (B) Role-via-parameter — the request is replayed as USER with privilege-claim
      parameters (admin=true, roleid=2, role=admin, ...) injected into the query
      string AND the body. If that flips a denied/ordinary response into the
      privileged one, the app trusts client-supplied role state.

The ADMIN response is always the baseline; `ctx.diff()` (or a success_marker
hit) decides whether a lower role illegitimately reached it.
"""
from __future__ import annotations

from typing import Iterable, Optional
from urllib.parse import urljoin, urlsplit, urlencode, parse_qsl

from ..core.base import Technique, ScanContext
from ..core.differential import DiffResult, Verdict
from ..core.http import HttpClient
from ..core.models import (
    Confidence,
    Endpoint,
    Finding,
    HttpExchange,
    Role,
    Severity,
)


# Admin functionality that is commonly reachable by forced browsing. Kept
# path-only so it can be joined onto any base_url.
_ADMIN_PATHS: tuple[str, ...] = (
    "/admin",
    "/admin/",
    "/admin/login",
    "/admin/dashboard",
    "/admin/users",
    "/admin/delete",
    "/administrator",
    "/administrator/",
    "/admin-panel",
    "/admin_panel",
    "/adminpanel",
    "/manage",
    "/management",
    "/manager",
    "/console",
    "/dashboard",
    "/internal",
    "/backend",
    "/staff",
    "/superuser",
    "/sysadmin",
    "/control",
    "/controlpanel",
    "/cms",
    "/wp-admin/",
    "/admin/config",
    "/admin/settings",
    "/settings/admin",
    "/api/admin",
    "/api/admin/users",
    "/api/v1/admin",
    "/users/admin",
    "/account/admin",
)

# Sources that hint a discovered endpoint is an admin/forced-browsing candidate.
_FORCED_BROWSE_SOURCES = ("wordlist", "robots", "js")

# Role-claim parameters to smuggle in (name -> privileged value).
_ROLE_PARAMS: tuple[tuple[str, str], ...] = (
    ("admin", "true"),
    ("isAdmin", "true"),
    ("is_admin", "true"),
    ("role", "admin"),
    ("roleid", "2"),
    ("role_id", "2"),
    ("privilege", "admin"),
    ("privileged", "true"),
    ("access", "admin"),
    ("usertype", "admin"),
    ("user_type", "admin"),
    ("group", "admin"),
)

_REMEDIATION = (
    "Enforce server-side authorization on every privileged route and action. "
    "Decide access from the authenticated session's role, never from the URL "
    "alone or from client-supplied parameters (admin=, role=, roleid=...). "
    "Deny by default and fail closed."
)


class PrivEscTechnique(Technique):
    """Vertical privilege escalation: forced browsing + role-via-parameter."""

    name = "priv-esc"
    read_only = True   # GETs privileged pages/params — non-mutating
    description = (
        "Detects vertical privilege escalation — admin functionality reachable "
        "by lower-privilege/anonymous users via forced browsing, and role "
        "elevation through client-controlled parameters."
    )
    category = "access-control"

    # ------------------------------------------------------------------ run
    def run(self, ctx: ScanContext) -> Iterable[Finding]:
        admin_client = ctx.sessions.client_for(Role.ADMIN)
        if admin_client is None or not ctx.sessions.is_authenticated(Role.ADMIN):
            # Without an authenticated admin we have no privileged ground truth
            # to compare against; the differential engine would be guessing.
            return

        seen: set[str] = set()
        yield from self._forced_browsing(ctx, admin_client, seen)
        yield from self._role_via_parameter(ctx, admin_client, seen)

    # ------------------------------------------------- (A) forced browsing
    def _forced_browsing(
        self, ctx: ScanContext, admin_client: HttpClient, seen: set[str]
    ) -> Iterable[Finding]:
        # The roles we want to prove escalation for, weakest first.
        lower_roles = [
            r for r in (Role.ANON, Role.USER)
            if ctx.sessions.client_for(r) is not None
        ]
        if not lower_roles:
            return

        for url in self._forced_browse_targets(ctx):
            priv = self._safe_get(admin_client, url, Role.ADMIN)
            if priv is None or priv.error or priv.status == 0:
                continue

            for role in lower_roles:
                client = ctx.sessions.client_for(role)
                if client is None:
                    continue
                test = self._safe_get(client, url, role)
                if test is None:
                    continue

                diff = ctx.diff(priv, test)
                if diff.verdict is not Verdict.MISSING_AC:
                    continue

                key = f"forced|{role.value}|{urlsplit(url).path}"
                if key in seen:
                    continue
                seen.add(key)

                yield self._make_forced_finding(url, role, diff, priv, test)

    def _forced_browse_targets(self, ctx: ScanContext) -> Iterable[str]:
        """Built-in admin paths plus discovery-sourced admin candidates."""
        emitted: set[str] = set()

        def _emit(url: str):
            norm = urlsplit(url).path.rstrip("/") or "/"
            if norm in emitted:
                return None
            emitted.add(norm)
            return url

        for path in _ADMIN_PATHS:
            url = _emit(urljoin(ctx.base_url + "/", path.lstrip("/")))
            if url:
                yield url

        for ep in ctx.endpoints:
            if ep.method.upper() != "GET":
                continue
            path_l = urlsplit(ep.url).path.lower()
            looks_admin = "admin" in path_l or "manage" in path_l or "internal" in path_l
            from_discovery = ep.source in _FORCED_BROWSE_SOURCES
            if looks_admin or from_discovery:
                url = _emit(ep.url)
                if url:
                    yield url

    # ------------------------------------------ (B) role-via-parameter
    def _role_via_parameter(
        self, ctx: ScanContext, admin_client: HttpClient, seen: set[str]
    ) -> Iterable[Finding]:
        user_client = ctx.sessions.client_for(Role.USER)
        if user_client is None or not ctx.sessions.is_authenticated(Role.USER):
            return

        for ep in ctx.endpoints:
            # Admin baseline: the unmodified request as ADMIN is our ground truth
            # for "what privileged content looks like".
            priv = self._safe_send(admin_client, ep, Role.ADMIN)
            if priv is None or priv.error or priv.status == 0:
                continue

            # Sanity baseline: the plain request as USER (no injected params).
            plain = self._safe_send(user_client, ep, Role.USER)

            for pname, pval in _ROLE_PARAMS:
                for location in ("query", "body"):
                    test = self._safe_send(
                        user_client, ep, Role.USER,
                        inject=(pname, pval), location=location,
                    )
                    if test is None or test.error:
                        continue

                    diff = ctx.diff(priv, test)
                    if diff.verdict is not Verdict.MISSING_AC:
                        continue

                    # Avoid crying wolf: if the plain USER request ALREADY matched
                    # the admin baseline, that's a forced-browsing/IDOR issue, not
                    # a parameter-driven escalation. Only report when the param is
                    # what made the difference.
                    if plain is not None and not plain.error:
                        plain_diff = ctx.diff(priv, plain)
                        if plain_diff.verdict is Verdict.MISSING_AC:
                            continue

                    key = f"param|{ep.key()}|{pname}|{location}"
                    if key in seen:
                        continue
                    seen.add(key)

                    yield self._make_param_finding(
                        ep, pname, pval, location, diff, priv, plain, test
                    )

    # ------------------------------------------------------- finding builders
    def _make_forced_finding(
        self,
        url: str,
        role: Role,
        diff: DiffResult,
        priv: HttpExchange,
        test: HttpExchange,
    ) -> Finding:
        anon = role is Role.ANON
        severity = Severity.CRITICAL if anon else Severity.HIGH
        who = "an unauthenticated user" if anon else "a low-privilege user"
        detail = (
            f"Forced browsing reached privileged content as {role.value}. The "
            f"ADMIN baseline for {url} returned status {priv.status} "
            f"({priv.length} bytes); the same request as {role.value} returned "
            f"status {test.status} ({test.length} bytes). "
            f"Differential verdict: MISSING_AC — {diff.reason} "
            f"(body similarity {diff.similarity:.2f}).\n\n"
            f"Impact: {who} can access admin functionality directly by "
            f"requesting the URL — no role check is enforced server-side."
        )
        return Finding(
            title=f"Admin functionality reachable by {role.value} (forced browsing)",
            technique=self.name,
            severity=severity,
            confidence=diff.confidence,
            url=url,
            detail=detail,
            remediation=_REMEDIATION,
            evidence=[priv, test],
            extra={
                "escalation": "forced-browsing",
                "baseline_role": Role.ADMIN.value,
                "escalated_role": role.value,
                "similarity": round(diff.similarity, 3),
                "verdict": diff.verdict.value,
            },
        )

    def _make_param_finding(
        self,
        ep: Endpoint,
        pname: str,
        pval: str,
        location: str,
        diff: DiffResult,
        priv: HttpExchange,
        plain: Optional[HttpExchange],
        test: HttpExchange,
    ) -> Finding:
        plain_status = plain.status if (plain and not plain.error) else "n/a"
        detail = (
            f"Role elevation via a client-supplied parameter. As USER, the plain "
            f"request to {ep.url} returned status {plain_status}, but adding "
            f"`{pname}={pval}` to the {location} produced a response matching the "
            f"ADMIN baseline (status {priv.status}). "
            f"Differential verdict: MISSING_AC — {diff.reason} "
            f"(body similarity {diff.similarity:.2f}).\n\n"
            f"Impact: the application derives privilege from the request "
            f"({location} parameter `{pname}`) instead of the authenticated "
            f"session, so any user can self-elevate to admin."
        )
        return Finding(
            title=f"Privilege escalation via {location} parameter `{pname}`",
            technique=self.name,
            severity=Severity.HIGH,
            confidence=diff.confidence,
            url=ep.url,
            detail=detail,
            remediation=_REMEDIATION,
            evidence=[e for e in (priv, plain, test) if e is not None],
            extra={
                "escalation": "role-via-parameter",
                "parameter": pname,
                "value": pval,
                "location": location,
                "baseline_role": Role.ADMIN.value,
                "escalated_role": Role.USER.value,
                "similarity": round(diff.similarity, 3),
                "verdict": diff.verdict.value,
            },
        )

    # --------------------------------------------------------------- helpers
    @staticmethod
    def _safe_get(
        client: HttpClient, url: str, role: Role
    ) -> Optional[HttpExchange]:
        """GET that never raises out of run()."""
        try:
            return client.get(url, role=role.value)
        except Exception:  # best-effort coverage; one bad request must not abort
            return None

    @staticmethod
    def _safe_send(
        client: HttpClient,
        ep: Endpoint,
        role: Role,
        *,
        inject: Optional[tuple[str, str]] = None,
        location: str = "query",
    ) -> Optional[HttpExchange]:
        """Replay an Endpoint through `client`, optionally injecting one param
        into the query string or the body. Never raises."""
        method = ep.method.upper()

        # Start from the endpoint's known params, split by where they belong.
        is_write = method in ("POST", "PUT", "PATCH", "DELETE")
        query_params: dict[str, str] = {}
        body_params: dict[str, str] = {}

        # Existing query params come off the URL itself.
        split = urlsplit(ep.url)
        base_url = f"{split.scheme}://{split.netloc}{split.path}" if split.scheme else ep.url
        for k, v in parse_qsl(split.query):
            query_params[k] = v

        # Endpoint.params are body params for writes, extra query params for GETs.
        if ep.params:
            if is_write:
                body_params.update(ep.params)
            else:
                query_params.update(ep.params)

        if inject is not None:
            name, value = inject
            if location == "body":
                body_params[name] = value
            else:
                query_params[name] = value

        data = None
        json_body = None
        if is_write:
            if ep.body and not body_params:
                data = ep.body
            elif ep.content_type and "json" in ep.content_type.lower():
                json_body = body_params or None
            else:
                data = body_params or (ep.body or None)

        try:
            return client.request(
                method,
                base_url,
                params=query_params or None,
                data=data,
                json_body=json_body,
                role=role.value,
            )
        except Exception:
            return None
