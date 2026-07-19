"""
Runtime configuration. Loaded from CLI flags and/or an optional YAML file,
with sane defaults so the tool runs with just a target URL.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml


@dataclass
class Config:
    target: str = ""
    mode: str = "auto"               # auto | lab | scan | replay
    # Replay mode: a HAR / Burp-XML / URL-list file of traffic captured while
    # browsing as Account A. Every request is replayed as B and anon and diffed
    # (the Autorize workflow — highest real-world BAC yield).
    capture_file: Optional[str] = None
    verify_tls: bool = False
    throttle: float = 0.0            # seconds between requests per client
    proxy: Optional[str] = None      # e.g. http://127.0.0.1:8080 for Burp
    # Custom User-Agent. Bug-bounty programs typically REQUIRE a specific token
    # appended to it (e.g. "... bugbounty-0421") so their WAF whitelists you.
    user_agent: Optional[str] = None
    # Production-safe read-only mode: only GET/HEAD leave the tool, no scraping
    # wordlist, only read-only techniques run. For strict programs (e.g.
    # healthcare) that forbid scraping / data modification.
    safe_mode: bool = False
    max_endpoints: int = 300
    crawl_depth: int = 2
    # Which roles to collect/login. Two same-level accounts (A=user, B=user2)
    # are the default: this is what powers cross-account horizontal IDOR — the
    # single highest-yield real-world BAC test. Add "admin" for vertical tests.
    roles: list[str] = field(default_factory=lambda: ["user", "user2"])
    # Extra success markers (strings proving privileged access) supplied by user.
    success_markers: list[str] = field(default_factory=list)
    out_dir: str = "bac_reports"
    verbose: bool = False
    # Optional explicit login recipe overrides (advanced).
    login: dict = field(default_factory=dict)

    @classmethod
    def from_file(cls, path: str) -> "Config":
        data = yaml.safe_load(Path(path).read_text()) or {}
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in data.items() if k in known})

    def merge_cli(self, **overrides) -> "Config":
        for k, v in overrides.items():
            if v is not None and hasattr(self, k):
                setattr(self, k, v)
        return self
