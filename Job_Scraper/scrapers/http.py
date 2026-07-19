"""Shared HTTP client with retries and polite delays."""

from __future__ import annotations

import time
import requests

import config

_session = requests.Session()
_session.headers.update({"User-Agent": config.USER_AGENT})


def get(url: str, params: dict | None = None, expect: str = "text"):
    """GET with retry/backoff. Returns text, json, or None on failure."""
    last_err = None
    for attempt in range(1, config.REQUEST_RETRIES + 1):
        try:
            resp = _session.get(
                url, params=params, timeout=config.REQUEST_TIMEOUT
            )
            if resp.status_code == 200:
                time.sleep(config.POLITE_DELAY)
                return resp.json() if expect == "json" else resp.text
            # 429 / 5xx -> back off and retry
            if resp.status_code in (429, 500, 502, 503, 504):
                last_err = f"HTTP {resp.status_code}"
                time.sleep(config.POLITE_DELAY * attempt * 2)
                continue
            # Anything else: give up quietly (e.g. 400 bad query)
            return None
        except requests.RequestException as exc:
            last_err = str(exc)
            time.sleep(config.POLITE_DELAY * attempt)
    if last_err:
        print(f"    [http] gave up on {url} ({last_err})")
    return None
