"""
Differential engine — the brain of access-control detection.

Core idea (the same principle behind Burp's Autorize):
  Fire the SAME request as a high-privilege identity AND as a low-privilege /
  anonymous identity, then decide whether the low-priv identity got access it
  should not have.

We never need to understand the app's business logic. We only compare the two
responses and reason about the DIFFERENCE:

  - Admin gets 200 + meaningful body, low-priv ALSO gets ~same 200 + body
        => access control is MISSING (low-priv sees privileged content)
  - Admin gets 200, low-priv gets 401/403/redirect-to-login
        => access control is ENFORCED (good)
  - Both get the same generic error/login page
        => endpoint not privileged, or both denied (no finding)

The engine returns a verdict + a confidence score; the caller turns verdicts
into Findings.
"""
from __future__ import annotations

import enum
import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from urllib.parse import urlsplit

from .models import HttpExchange, Confidence


class Verdict(enum.Enum):
    MISSING_AC = "missing_access_control"   # low-priv saw privileged content
    ENFORCED = "enforced"                    # properly denied
    INCONCLUSIVE = "inconclusive"            # can't tell — needs a human
    ERROR = "error"                          # request(s) failed


# Strings that strongly indicate a request was DENIED / bounced to auth.
_DENY_MARKERS = (
    "access denied", "forbidden", "not authorized", "unauthorized",
    "you do not have permission", "permission denied", "must be an administrator",
    "admin interface only", "login", "sign in", "please log in",
)
_DENY_STATUS = {401, 403}
_AUTH_REDIRECT_HINTS = ("login", "signin", "sign-in", "auth")


@dataclass
class DiffResult:
    verdict: Verdict
    confidence: Confidence
    reason: str
    similarity: float = 0.0          # 0..1 body similarity between the two
    priv_exchange: HttpExchange | None = None
    test_exchange: HttpExchange | None = None


def _looks_denied(ex: HttpExchange) -> bool:
    """Was this response a denial / bounce-to-login / non-resource?"""
    if ex.error or ex.status == 0:
        return True
    if ex.status in _DENY_STATUS:
        return True
    # 404 / 405 / 410 and any other 4xx-5xx is NOT privileged content — treat
    # as "no access". This stops two identical 404s from looking like a shared
    # privileged page (the classic forced-browsing false positive).
    if ex.status >= 400:
        return True
    if ex.status in (301, 302, 303, 307, 308):
        loc = ex.response_headers.get("Location", "").lower()
        if any(h in loc for h in _AUTH_REDIRECT_HINTS):
            return True
    body_l = (ex.body or "").lower()
    # Only treat as denied if the page is SHORT and dominated by a deny marker;
    # long pages mentioning "login" in a navbar shouldn't count.
    if len(body_l) < 2000 and any(m in body_l for m in _DENY_MARKERS):
        return True
    return False


def _similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    # Cap to keep SequenceMatcher fast on big bodies.
    a, b = a[:20000], b[:20000]
    return SequenceMatcher(None, a, b).ratio()


def _normalize(body: str) -> str:
    """Strip volatile noise so two 'equivalent' pages compare as similar."""
    body = re.sub(r"csrf[\"'=:\s]+[A-Za-z0-9+/=_-]{8,}", "csrf=X", body, flags=re.I)
    body = re.sub(r"\b[0-9a-f]{16,}\b", "HEX", body)        # nonces/ids
    body = re.sub(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", "TS", body)  # timestamps
    body = re.sub(r"\s+", " ", body)
    return body.strip()


def compare(
    priv: HttpExchange,
    test: HttpExchange,
    *,
    success_markers: list[str] | None = None,
) -> DiffResult:
    """Compare a privileged response (`priv`) with a low-priv/anon one (`test`).

    success_markers: optional strings that, if present in BOTH, prove the
    low-priv identity reached privileged content (high confidence).
    """
    if priv.error or priv.status == 0:
        return DiffResult(Verdict.ERROR, Confidence.TENTATIVE,
                          f"privileged baseline request failed: {priv.error}",
                          priv_exchange=priv, test_exchange=test)

    priv_denied = _looks_denied(priv)
    test_denied = _looks_denied(test)

    # If even the privileged identity was denied, this endpoint isn't a useful
    # oracle (maybe it needs a different role, or doesn't exist).
    if priv_denied:
        return DiffResult(Verdict.INCONCLUSIVE, Confidence.TENTATIVE,
                          "privileged baseline itself looks denied/empty; "
                          "cannot use as ground truth",
                          priv_exchange=priv, test_exchange=test)

    np, nt = _normalize(priv.body), _normalize(test.body)
    sim = _similarity(np, nt)

    # Strong oracle: explicit success markers visible to the low-priv identity.
    if success_markers:
        hit = [m for m in success_markers if m.lower() in (test.body or "").lower()]
        if hit and not test_denied:
            return DiffResult(Verdict.MISSING_AC, Confidence.CERTAIN,
                              f"low-priv response contains privileged marker(s): {hit}",
                              similarity=sim, priv_exchange=priv, test_exchange=test)

    if test_denied:
        return DiffResult(Verdict.ENFORCED, Confidence.FIRM,
                          f"low-priv request denied (status={test.status})",
                          similarity=sim, priv_exchange=priv, test_exchange=test)

    # Both succeeded. How alike are the bodies?
    if test.status == priv.status and sim >= 0.90:
        return DiffResult(Verdict.MISSING_AC, Confidence.FIRM,
                          f"low-priv response near-identical to privileged "
                          f"baseline (similarity={sim:.2f}, status={test.status})",
                          similarity=sim, priv_exchange=priv, test_exchange=test)

    if test.status in (200, 302) and sim >= 0.55:
        return DiffResult(Verdict.MISSING_AC, Confidence.TENTATIVE,
                          f"low-priv response substantially overlaps privileged "
                          f"baseline (similarity={sim:.2f}); verify manually",
                          similarity=sim, priv_exchange=priv, test_exchange=test)

    return DiffResult(Verdict.ENFORCED, Confidence.TENTATIVE,
                      f"responses differ (similarity={sim:.2f}); access likely "
                      f"distinct per identity",
                      similarity=sim, priv_exchange=priv, test_exchange=test)


def reflects_identity(ex: HttpExchange, identity_value: str) -> bool:
    """True if a response body echoes a given identity value (username/id) —
    useful for IDOR: did user A's request return user B's data?"""
    if not identity_value or ex.error:
        return False
    return identity_value.lower() in (ex.body or "").lower()
