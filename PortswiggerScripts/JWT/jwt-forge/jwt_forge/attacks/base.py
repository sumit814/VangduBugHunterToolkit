"""Shared attack interface and run context."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import httpx

from ..jwt_codec import JWT


@dataclass
class Context:
    """Everything an attack might need, resolved by the runner/scanner."""
    base_url: str
    client: httpx.Client
    # Claims to inject into forged tokens. In DETECTION mode this is a harmless
    # probe marker (e.g. {"jwtforge":"probe"}) so the forged token differs from
    # the real one WITHOUT changing identity -> a clean accept/reject signal.
    # In EXPLOIT mode the operator sets identity claims (e.g. {"sub":"admin"}).
    tamper_claims: dict[str, Any] = field(default_factory=dict)
    # extra JWTs captured from the same signing key (for sig2n / lab 8)
    extra_tokens: list[str] = field(default_factory=list)
    # attacker-reachable exploit-server base (PortSwigger) for jku
    exploit_server_url: str | None = None
    # optional local JWKS host:port if not using the exploit server
    local_jwks_host: str = "0.0.0.0"
    local_jwks_port: int = 8000
    # wordlist path for HMAC cracking
    wordlist: str | None = None
    # known/observed JWKS endpoints to try for algo-confusion
    jwks_paths: list[str] = field(default_factory=lambda: [
        "/jwks.json", "/.well-known/jwks.json", "/jwks", "/.well-known/openid-configuration",
    ])
    verbose: bool = False
    log: Any = None  # callable(str)
    # OOB listeners (e.g. the jku JWKS server) so the scanner can confirm the
    # target actually fetched attacker-controlled content.
    oob_servers: list = field(default_factory=list)

    def say(self, msg: str) -> None:
        if self.log:
            self.log(msg)


@dataclass
class Candidate:
    token: str
    attack: str
    note: str = ""


class Attack:
    name: str = "base"
    description: str = ""

    def applicable(self, jwt: JWT, ctx: Context) -> bool:
        raise NotImplementedError

    def forge(self, jwt: JWT, ctx: Context) -> list[Candidate]:
        raise NotImplementedError

    # helper: forged payload = original claims, plus any tamper/probe claims.
    # Identity claims are preserved unless the operator explicitly overrides them,
    # which keeps the differential oracle clean (body stays the same as baseline).
    def _payload(self, jwt: JWT, ctx: Context) -> dict[str, Any]:
        payload = dict(jwt.payload)
        if ctx.tamper_claims:
            payload.update(ctx.tamper_claims)
        return payload
