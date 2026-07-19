"""
Shared data models — the contracts every module depends on.

Keep this dependency-free (stdlib only) so every other module can import it
without creating import cycles.
"""
from __future__ import annotations

import enum
import hashlib
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Optional


class Severity(enum.IntEnum):
    """Higher value = more severe. IntEnum so findings sort naturally."""
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def label(self) -> str:
        return self.name.title()


class Confidence(enum.IntEnum):
    """How sure the engine is that a finding is a true positive."""
    TENTATIVE = 0   # likely false-positive, needs eyes
    FIRM = 1        # strong differential signal
    CERTAIN = 2     # confirmed (e.g. lab solved, or oracle string matched)

    def label(self) -> str:
        return self.name.title()


class Role(enum.Enum):
    """Privilege level of a session. Drives differential comparisons."""
    ADMIN = "admin"        # high-privilege / ground-truth session
    USER = "user"          # low-privilege authenticated session
    SECOND_USER = "user2"  # a second low-priv user (for horizontal/IDOR)
    ANON = "anon"          # unauthenticated


@dataclass
class HttpExchange:
    """A single request/response pair, normalized across the HTTP backend."""
    method: str
    url: str
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: Optional[str] = None
    status: int = 0
    response_headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    elapsed_ms: float = 0.0
    role: Optional[str] = None          # Role.value of the session used
    error: Optional[str] = None         # set if the request blew up

    @property
    def length(self) -> int:
        return len(self.body or "")

    def body_hash(self) -> str:
        return hashlib.sha256((self.body or "").encode("utf-8", "replace")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def as_curl(self) -> str:
        """A copy-pasteable PoC. Bodies/headers are kept verbatim."""
        parts = [f"curl -i -sk -X {self.method} '{self.url}'"]
        for k, v in self.request_headers.items():
            parts.append(f"-H '{k}: {v}'")
        if self.request_body:
            parts.append(f"--data '{self.request_body}'")
        return " \\\n  ".join(parts)


@dataclass
class Endpoint:
    """A discovered request target the engine may probe."""
    method: str
    url: str
    params: dict[str, str] = field(default_factory=dict)   # query/body params
    body: Optional[str] = None
    content_type: Optional[str] = None
    source: str = "crawl"        # how it was discovered: crawl|wordlist|js|robots|seed
    interesting_params: list[str] = field(default_factory=list)  # id/userid/role...
    discovered_by: Optional[str] = None   # Role.value of the identity that found it
                                          # (e.g. "user2" => this ref belongs to B)

    def key(self) -> str:
        """Stable identity for dedupe — method + path + sorted param names."""
        from urllib.parse import urlsplit
        sp = urlsplit(self.url)
        pnames = ",".join(sorted(self.params.keys()))
        return f"{self.method.upper()} {sp.path}?{pnames}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """One potential access-control issue, with evidence and a confidence score."""
    title: str
    technique: str                       # which module raised it
    severity: Severity
    confidence: Confidence
    url: str
    detail: str = ""                     # human explanation of WHY it's a finding
    remediation: str = ""
    evidence: list[HttpExchange] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=lambda: time.time())

    def dedupe_key(self) -> str:
        from urllib.parse import urlsplit
        path = urlsplit(self.url).path
        return f"{self.technique}|{path}|{self.title}"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.label()
        d["confidence"] = self.confidence.label()
        d["evidence"] = [e.to_dict() for e in self.evidence]
        return d
