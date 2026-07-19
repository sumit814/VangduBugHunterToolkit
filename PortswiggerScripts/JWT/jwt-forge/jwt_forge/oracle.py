"""Success oracle: send a candidate token to the target and decide SUCCESS/FAIL.

SUCCESS is decided ONLY by observable server behaviour (status / redirect /
body regex from the profile). The tool never claims 'solved' on its own.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import httpx


@dataclass
class Evidence:
    success: bool
    status: int
    url: str
    matched: str | None
    snippet: str


class Oracle:
    def __init__(
        self,
        client: httpx.Client,
        base_url: str,
        protected_path: str,
        cookie_name: str = "session",
        success_regex: str | None = None,
        success_status: int | None = None,
        failure_regex: str | None = None,
        send_as: str = "cookie",  # cookie | header | authorization
        header_name: str = "Authorization",
    ):
        self.client = client
        self.base_url = base_url.rstrip("/")
        self.protected_path = protected_path
        self.cookie_name = cookie_name
        self.success_re = re.compile(success_regex, re.I) if success_regex else None
        self.success_status = success_status
        self.failure_re = re.compile(failure_regex, re.I) if failure_regex else None
        self.send_as = send_as
        self.header_name = header_name

    def _apply_token(self, token: str) -> dict[str, Any]:
        kwargs: dict[str, Any] = {}
        if self.send_as == "cookie":
            kwargs["cookies"] = {self.cookie_name: token}
        elif self.send_as == "authorization":
            kwargs["headers"] = {"Authorization": f"Bearer {token}"}
        else:  # custom header
            kwargs["headers"] = {self.header_name: token}
        return kwargs

    def test(self, token: str) -> Evidence:
        url = f"{self.base_url}{self.protected_path}"
        resp = self.client.get(url, follow_redirects=False, **self._apply_token(token))
        body = resp.text
        matched = None
        success = True  # start optimistic, then require positive signals below

        # explicit failure signal wins
        if self.failure_re and self.failure_re.search(body):
            success = False

        signals = []
        if self.success_status is not None:
            signals.append(resp.status_code == self.success_status)
        if self.success_re is not None:
            m = self.success_re.search(body)
            signals.append(bool(m))
            if m:
                matched = m.group(0)
        if signals:
            success = success and all(signals)
        else:
            # no positive criteria supplied -> fall back to 200 + not-a-redirect
            success = success and resp.status_code == 200

        snippet = body[:600].replace("\n", " ")
        return Evidence(success, resp.status_code, str(resp.url), matched, snippet)
