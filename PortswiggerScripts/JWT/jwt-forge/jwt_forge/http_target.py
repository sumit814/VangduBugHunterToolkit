"""Target request modelling — the sqlmap `-r` / dalfox `-u` equivalent.

A JWT lives *inside* a real request (a cookie, an Authorization header, or a body
param). We capture the whole request once, locate the token, and can then replay
the exact same request with any forged token swapped in at the same spot.

Token substitution is done by string replacement of the (long, unique) original
token — the same robust trick Burp/sqlmap use for request templates.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

import httpx

# A JWS/JWT: header.payload.signature (signature may be empty for alg=none)
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")


@dataclass
class TargetRequest:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    content: str = ""
    token: str | None = None
    token_where: str = ""  # human description of where the token was found

    # ---- token discovery ------------------------------------------------ #
    def _searchable(self) -> Iterable[tuple[str, str]]:
        for k, v in self.headers.items():
            yield f"header {k}", v
        for k, v in self.cookies.items():
            yield f"cookie {k}", v
        if self.content:
            yield "body", self.content

    def locate_token(self, override: str | None = None) -> str | None:
        if override:
            self.token = override
            self.token_where = "supplied via --token"
            return override
        for where, value in self._searchable():
            m = JWT_RE.search(value)
            if m:
                self.token = m.group(0)
                self.token_where = where
                return self.token
        return None

    # ---- replay --------------------------------------------------------- #
    def _swap(self, value: str, new_token: str) -> str:
        if self.token and self.token in value:
            return value.replace(self.token, new_token)
        return value

    def send(self, client: httpx.Client, token: str) -> httpx.Response:
        headers = {k: self._swap(v, token) for k, v in self.headers.items()}
        cookies = {k: self._swap(v, token) for k, v in self.cookies.items()}
        content = self._swap(self.content, token) if self.content else None
        # httpx sets Host/Content-Length itself; drop conflicting ones
        headers.pop("Host", None)
        headers.pop("host", None)
        headers.pop("Content-Length", None)
        headers.pop("content-length", None)
        return client.request(
            self.method, self.url, headers=headers, cookies=cookies,
            content=content, follow_redirects=False,
        )


# --------------------------------------------------------------------------- #
# builders                                                                     #
# --------------------------------------------------------------------------- #
def from_raw_request(raw: str, scheme: str = "https", host_override: str | None = None) -> TargetRequest:
    """Parse a raw HTTP request (Burp 'Copy to file' / `-r` format)."""
    raw = raw.replace("\r\n", "\n")
    head, _, body = raw.partition("\n\n")
    lines = head.split("\n")
    method, path, *_ = lines[0].split()

    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}
    host = host_override
    for line in lines[1:]:
        if not line.strip() or ":" not in line:
            continue
        name, _, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if name.lower() == "host" and not host:
            host = value
        if name.lower() == "cookie":
            for pair in value.split(";"):
                if "=" in pair:
                    ck, _, cv = pair.strip().partition("=")
                    cookies[ck] = cv
        else:
            headers[name] = value
    if host:
        headers.setdefault("Host", host)
    url = f"{scheme}://{host}{path}"
    return TargetRequest(method=method.upper(), url=url, headers=headers,
                         cookies=cookies, content=body.strip("\n"))


def from_url(url: str, headers: list[str] | None = None, cookie: str | None = None,
             data: str | None = None, method: str | None = None) -> TargetRequest:
    hdrs: dict[str, str] = {}
    for h in headers or []:
        if ":" in h:
            k, _, v = h.partition(":")
            hdrs[k.strip()] = v.strip()
    cookies: dict[str, str] = {}
    if cookie:
        for pair in cookie.split(";"):
            if "=" in pair:
                ck, _, cv = pair.strip().partition("=")
                cookies[ck] = cv
    m = method or ("POST" if data else "GET")
    return TargetRequest(method=m.upper(), url=url, headers=hdrs, cookies=cookies,
                         content=data or "")
