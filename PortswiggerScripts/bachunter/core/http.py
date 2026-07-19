"""
HTTP client wrapper — every request in the tool goes through here so that
all modules speak the same `HttpExchange` language and inherit the same
safety rails (timeouts, TLS-off for labs, redirect control, throttling).
"""
from __future__ import annotations

import time
from typing import Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from urllib3.exceptions import InsecureRequestWarning

from .models import HttpExchange
from .ratelimit import RateGovernor

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)  # lab certs

DEFAULT_UA = "bachunter/1.0 (authorized-access-control-testing)"


class HttpClient:
    """Thin wrapper around a requests.Session.

    One HttpClient == one identity (cookies live in the session). The
    SessionManager creates one client per role.
    """

    def __init__(
        self,
        verify_tls: bool = False,
        timeout: float = 20.0,
        throttle: float = 0.0,
        max_retries: int = 2,
        proxy: Optional[str] = None,
        user_agent: Optional[str] = None,
        safe_mode: bool = False,
    ) -> None:
        self.timeout = timeout
        self.throttle = throttle           # seconds to sleep between requests
        self.verify_tls = verify_tls
        # Production-safe read-only mode: block every state-changing verb so the
        # tool can NEVER modify or destroy data on a live target. The only
        # exception is an explicit allow_unsafe=True (used solely for login).
        self.safe_mode = safe_mode
        self.session = requests.Session()
        # Bug-bounty programs almost always REQUIRE a specific User-Agent token
        # (e.g. "bugbounty-0421") so their WAF whitelists your traffic. Pass it
        # via --user-agent or the config; without it you risk being blocked.
        self.session.headers["User-Agent"] = user_agent or DEFAULT_UA
        if proxy:                          # e.g. route through Burp: http://127.0.0.1:8080
            self.session.proxies = {"http": proxy, "https": proxy}
        retry = Retry(
            total=max_retries,
            backoff_factor=0.4,
            status_forcelist=(502, 503, 504),
            allowed_methods=None,          # retry all verbs
        )
        adapter = HTTPAdapter(max_retries=retry, pool_connections=20, pool_maxsize=20)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        self._last_request_ts = 0.0
        # Adaptive governor: starts at the fixed throttle but grows the delay
        # when the target pushes back (429/503/Retry-After) and decays it again
        # once requests are flowing cleanly. Keeps us polite and unblocked.
        self._gov = RateGovernor(base_delay=throttle)

    def _throttle(self) -> None:
        # If the target has been slamming the door (a streak of 429/503/WAF),
        # take a single longer cool-off before resuming instead of hammering.
        if self._gov.should_pause():
            time.sleep(self._gov.suggested_cooloff())
            self._gov.reset()
        # Honour the adaptive delay (never below the fixed throttle floor).
        self._gov.before()
        if self.throttle > 0:
            delta = time.time() - self._last_request_ts
            if delta < self.throttle:
                time.sleep(self.throttle - delta)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[dict] = None,
        params: Optional[dict] = None,
        data=None,
        json_body=None,
        allow_redirects: bool = False,     # default OFF — redirects matter for BAC
        role: Optional[str] = None,
        cookies: Optional[dict] = None,
        allow_unsafe: bool = False,
    ) -> HttpExchange:
        # Safe-mode guardrail: refuse any state-changing verb outright so we can
        # never mutate/destroy data on a production target. login() opts in with
        # allow_unsafe=True; everything else is GET/HEAD/OPTIONS only.
        if self.safe_mode and not allow_unsafe \
                and method.upper() not in ("GET", "HEAD", "OPTIONS"):
            return HttpExchange(
                method=method.upper(), url=url, request_headers=headers or {},
                status=0, role=role,
                error="blocked-by-safe-mode (state-changing verb suppressed)",
            )
        self._throttle()
        merged_headers = dict(self.session.headers)
        if headers:
            merged_headers.update(headers)
        start = time.time()
        try:
            resp = self.session.request(
                method=method.upper(),
                url=url,
                headers=headers,
                params=params,
                data=data,
                json=json_body,
                cookies=cookies,
                timeout=self.timeout,
                verify=self.verify_tls,
                allow_redirects=allow_redirects,
            )
            self._last_request_ts = time.time()
            elapsed = (self._last_request_ts - start) * 1000
            req_body = None
            if resp.request.body is not None:
                req_body = (
                    resp.request.body
                    if isinstance(resp.request.body, str)
                    else resp.request.body.decode("utf-8", "replace")
                )
            ex = HttpExchange(
                method=method.upper(),
                url=resp.request.url,
                request_headers=dict(resp.request.headers),
                request_body=req_body,
                status=resp.status_code,
                response_headers=dict(resp.headers),
                body=resp.text,
                elapsed_ms=round(elapsed, 1),
                role=role,
            )
            # Feed the response back to the governor so it can grow the delay on
            # 429/503/Retry-After (or a WAF challenge served as 200/403) and decay
            # it again on a clean streak.
            self._gov.observe_exchange(ex)
            return ex
        except requests.RequestException as exc:
            self._last_request_ts = time.time()
            return HttpExchange(
                method=method.upper(),
                url=url,
                request_headers=merged_headers,
                status=0,
                elapsed_ms=round((time.time() - start) * 1000, 1),
                role=role,
                error=str(exc),
            )

    # convenience verbs
    def get(self, url: str, **kw) -> HttpExchange:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw) -> HttpExchange:
        return self.request("POST", url, **kw)

    @property
    def cookies(self) -> dict:
        return self.session.cookies.get_dict()
