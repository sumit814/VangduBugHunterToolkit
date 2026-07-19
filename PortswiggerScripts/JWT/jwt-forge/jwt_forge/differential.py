"""Differential oracle — decides whether the server treated a forged token as an
authenticated session, with NO target-specific success string required.

Method (same idea sqlmap uses for boolean-blind):
  * POSITIVE baseline  = replay with the real, valid token   -> "accepted" shape
  * NEGATIVE baseline  = replay with a clearly-invalid token -> "rejected" shape
Then classify each candidate by which baseline it resembles (status code +
normalised body length + auth/deny markers). A candidate that resembles the
POSITIVE baseline while being a token the server SHOULD have rejected == finding.

To keep false positives low we require the two baselines to be *distinguishable*
first; if they are not, we report low confidence and say so.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

import httpx

from .http_target import TargetRequest

# Signals that a response is an UN-authenticated / denied one.
_DENY_MARKERS = re.compile(
    r"(?i)(log ?in|sign ?in|unauthor|forbidden|access denied|not authenticated|"
    r"session (?:expired|invalid)|please authenticate|401 |403 )"
)


@dataclass
class Sample:
    status: int
    length: int
    location: str
    denied: bool
    body_head: str

    @classmethod
    def of(cls, resp: httpx.Response) -> "Sample":
        body = resp.text
        return cls(
            status=resp.status_code,
            length=len(body),
            location=resp.headers.get("location", ""),
            denied=bool(_DENY_MARKERS.search(body)),
            body_head=body[:400].replace("\n", " "),
        )


def _len_close(a: int, b: int, tol: float = 0.05, floor: int = 48) -> bool:
    return abs(a - b) <= max(floor, int(b * tol))


@dataclass
class Baselines:
    positive: Sample
    negative: Sample

    @property
    def distinguishable(self) -> bool:
        """Can we actually tell accepted from rejected on this endpoint?"""
        if self.positive.status != self.negative.status:
            return True
        if self.positive.denied != self.negative.denied:
            return True
        if not _len_close(self.positive.length, self.negative.length):
            return True
        # redirect target differs (e.g. accepted -> page, rejected -> /login)
        return self.positive.location != self.negative.location


class Differential:
    def __init__(self, target: TargetRequest, client: httpx.Client, valid_token: str):
        self.target = target
        self.client = client
        self.valid_token = valid_token
        self.baselines: Baselines | None = None

    def calibrate(self) -> Baselines:
        pos = Sample.of(self.target.send(self.client, self.valid_token))
        # a structurally-broken token no server can map to a session
        neg = Sample.of(self.target.send(self.client, "invalid.invalid.invalid"))
        self.baselines = Baselines(positive=pos, negative=neg)
        return self.baselines

    def classify(self, resp: httpx.Response) -> tuple[bool, str]:
        """Return (accepted_as_authenticated, reason)."""
        assert self.baselines, "call calibrate() first"
        pos, neg = self.baselines.positive, self.baselines.negative
        s = Sample.of(resp)

        # strong reject signals first
        if s.denied and not pos.denied:
            return False, "response shows auth/deny marker"
        if s.status != pos.status and s.status == neg.status:
            return False, f"status {s.status} matches rejected baseline"

        pos_like = (s.status == pos.status and _len_close(s.length, pos.length)
                    and s.denied == pos.denied and s.location == pos.location)
        neg_like = (s.status == neg.status and _len_close(s.length, neg.length))

        if pos_like and not neg_like:
            return True, (f"matches accepted baseline (status {s.status}, "
                          f"len~{s.length} vs {pos.length})")
        if neg_like and not pos_like:
            return False, "matches rejected baseline"
        # ambiguous: use closeness of length to the nearer baseline
        if _len_close(s.length, pos.length) and s.status == pos.status:
            return True, "closer to accepted baseline (length/status)"
        return False, "does not match accepted baseline"
