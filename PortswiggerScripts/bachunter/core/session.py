"""
Session manager — owns one HttpClient per role (admin / user / user2 / anon)
and knows how to log each one in and keep it logged in.

The differential engine asks this manager for a client by role and fires the
same request through several identities; that's the heart of access-control
testing.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from .http import HttpClient
from .models import HttpExchange, Role
from .vault import Account


# Heuristics for auto-detecting login forms and success/failure.
_LOGIN_PATH_HINTS = ("login", "signin", "sign-in", "auth", "session", "account/login")
_USER_FIELD_HINTS = ("username", "user", "email", "login", "userid", "user_name")
_PASS_FIELD_HINTS = ("password", "pass", "passwd", "pwd")
_LOGIN_FAIL_HINTS = ("invalid", "incorrect", "try again", "wrong", "failed", "error")


@dataclass
class LoginRecipe:
    """How to authenticate against a target. Auto-derived or user-supplied."""
    login_url: str
    method: str = "POST"
    user_field: str = "username"
    pass_field: str = "password"
    extra_fields: dict[str, str] = field(default_factory=dict)  # csrf etc (static)
    csrf_field: Optional[str] = None     # name of a per-request hidden token
    success_url: Optional[str] = None    # where a good login lands
    logged_in_marker: Optional[str] = None   # string present only when authed
    logged_out_marker: Optional[str] = None  # string present only when anon


@dataclass
class ManagedSession:
    role: Role
    client: HttpClient
    account: Optional[Account] = None
    authenticated: bool = False


class SessionManager:
    """Creates and maintains one client per role."""

    def __init__(
        self,
        base_url: str,
        recipe: Optional[LoginRecipe] = None,
        verify_tls: bool = False,
        throttle: float = 0.0,
        proxy: Optional[str] = None,
        user_agent: Optional[str] = None,
        safe_mode: bool = False,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.recipe = recipe
        self._http_kwargs = dict(verify_tls=verify_tls, throttle=throttle,
                                 proxy=proxy, user_agent=user_agent,
                                 safe_mode=safe_mode)
        self.sessions: dict[Role, ManagedSession] = {}
        # An anon session always exists.
        self.sessions[Role.ANON] = ManagedSession(
            role=Role.ANON, client=HttpClient(**self._http_kwargs), authenticated=False
        )

    # ----- recipe discovery -------------------------------------------
    def discover_login(self) -> Optional[LoginRecipe]:
        """Best-effort auto-detection of the login form on the target."""
        if self.recipe:
            return self.recipe
        anon = self.sessions[Role.ANON].client
        candidates = [self.base_url + "/login", self.base_url + "/", self.base_url]
        for url in candidates:
            ex = anon.get(url, allow_redirects=True)
            if ex.error or ex.status >= 400:
                continue
            recipe = self._parse_login_form(ex)
            if recipe:
                self.recipe = recipe
                return recipe
        return None

    def _parse_login_form(self, ex: HttpExchange) -> Optional[LoginRecipe]:
        soup = BeautifulSoup(ex.body, "html.parser")
        for form in soup.find_all("form"):
            inputs = form.find_all("input")
            names = [(i.get("name") or "").lower() for i in inputs]
            types = [(i.get("type") or "").lower() for i in inputs]
            user_field = next((n for n in names if any(h in n for h in _USER_FIELD_HINTS)), None)
            pass_field = next((n for n in names if any(h in n for h in _PASS_FIELD_HINTS)), None)

            # Many real apps (Angular/React SPAs like PortSwigger's Gin & Juice
            # Shop) render the password input client-side, so the server-sent
            # HTML carries only username + CSRF. If we found a username field
            # (or a form that's clearly a login form via input types/class),
            # assume a standard "password" field rather than giving up.
            looks_like_login = (
                user_field
                or "username" in types or "password" in types
                or "login" in (form.get("class") and " ".join(form.get("class")) or "").lower()
                or "login" in (form.get("action") or "").lower()
            )
            if not pass_field and looks_like_login:
                pass_field = "password"
            if not user_field and looks_like_login:
                user_field = "username"
            if not (user_field and pass_field):
                continue
            action = form.get("action") or ex.url
            login_url = urljoin(ex.url, action)
            method = (form.get("method") or "POST").upper()
            # Capture hidden fields; flag a likely CSRF token.
            extra, csrf = {}, None
            for i in inputs:
                name = (i.get("name") or "")
                if not name or name.lower() in (user_field, pass_field):
                    continue
                itype = (i.get("type") or "").lower()
                # Capture hidden fields (CSRF tokens etc.) AND the submit button:
                # many apps gate login on the submit param being present
                # (e.g. DVWA checks isset($_POST['Login'])), so omitting it makes
                # a valid credential set silently fail.
                if itype in ("hidden", "submit"):
                    extra[name] = i.get("value", "") or ""
                    if itype == "hidden" and ("csrf" in name.lower() or "token" in name.lower()):
                        csrf = name
            return LoginRecipe(
                login_url=login_url, method=method,
                user_field=user_field, pass_field=pass_field,
                extra_fields=extra, csrf_field=csrf,
            )
        return None

    # ----- login ------------------------------------------------------
    def _fetch_csrf(self, client: HttpClient, recipe: LoginRecipe) -> dict[str, str]:
        """Re-fetch the login page to grab a fresh CSRF token + hidden fields."""
        fields = dict(recipe.extra_fields)
        ex = client.get(recipe.login_url, allow_redirects=True)
        if ex.error:
            return fields
        soup = BeautifulSoup(ex.body, "html.parser")
        for i in soup.find_all("input", {"type": "hidden"}):
            name = i.get("name")
            if name:
                fields[name] = i.get("value", "")
        return fields

    def login(self, role: Role, account: Account) -> ManagedSession:
        """Authenticate `account` and store the session under `role`."""
        recipe = self.recipe or self.discover_login()
        client = HttpClient(**self._http_kwargs)
        managed = ManagedSession(role=role, client=client, account=account)
        if not recipe:
            # No login form found — keep the (anon-equivalent) client so the
            # engine can still run forced-browsing style tests.
            self.sessions[role] = managed
            return managed

        fields = self._fetch_csrf(client, recipe)
        fields[recipe.user_field] = account.username
        fields[recipe.pass_field] = account.password

        ex = client.request(
            recipe.method, recipe.login_url, data=fields, allow_redirects=True,
            role=role.value, allow_unsafe=True,   # login POST is the one allowed write
        )
        managed.authenticated = self._login_succeeded(ex, recipe)
        self.sessions[role] = managed
        return managed

    def _login_succeeded(self, ex: HttpExchange, recipe: LoginRecipe) -> bool:
        if ex.error or ex.status == 0:
            return False
        body_l = (ex.body or "").lower()
        if recipe.logged_in_marker and recipe.logged_in_marker.lower() in body_l:
            return True
        # Explicit failure keyword → rejected.
        if any(h in body_l for h in _LOGIN_FAIL_HINTS):
            return False
        # Strongest signal: if the response STILL shows a login form (a password
        # field, or the same login path), the credentials were not accepted —
        # this catches apps that re-render /login on failure without a "wrong
        # password" string (e.g. DVWA 302→login.php). Avoids the false positive
        # where any 200/302 was treated as success.
        login_form_present = (
            'type="password"' in body_l or "type=password" in body_l
            or (recipe.pass_field and f'name="{recipe.pass_field.lower()}"' in body_l)
        )
        on_login_page = any(h in urlsplit(ex.url).path.lower() for h in _LOGIN_PATH_HINTS)
        if login_form_present or on_login_page:
            return False
        return ex.status in (200, 302)

    # ----- access ------------------------------------------------------
    def client_for(self, role: Role) -> Optional[HttpClient]:
        s = self.sessions.get(role)
        return s.client if s else None

    def is_authenticated(self, role: Role) -> bool:
        s = self.sessions.get(role)
        return bool(s and s.authenticated)

    def available_roles(self) -> list[Role]:
        return [r for r, s in self.sessions.items()
                if s.authenticated or r == Role.ANON]
