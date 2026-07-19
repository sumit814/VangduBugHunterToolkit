"""
Capture parsers — turn recorded HTTP traffic into replayable requests.

This is the front door to bachunter's **replay mode** (the Autorize workflow):
you browse the target manually while logged in as Account A, export the traffic,
and bachunter replays every single request as Account B and as an anonymous
client — diffing the responses to find broken access control on the app's REAL
surface (not a guessed crawl). That is where real-world IDOR/BAC bounties live.

Supported inputs (auto-detected by content):
  * HAR  (`.har`, Chrome/Firefox/Burp "Save as HAR") — JSON, the richest source.
  * Burp Suite XML item export — base64-encoded request/response pairs.
  * Plain URL list — one URL per line (method defaults to GET; no baseline).

Every parser yields :class:`CapturedRequest`, which carries the request AND the
recorded response so the recorded (Account-A) response can serve as the
ground-truth baseline even when we don't have A's live session.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit
from xml.etree import ElementTree

# Request headers that carry the *captured* identity. We strip these on replay
# so the replay client's own session (Account B / anon) applies instead of
# leaking Account A's credentials into every probe.
_IDENTITY_HEADERS = {
    "cookie", "authorization", "x-csrf-token", "x-xsrf-token", "x-csrf",
    "x-auth-token", "authentication", "proxy-authorization", "x-api-key",
    "content-length", "host",   # recomputed by the client
}


@dataclass
class CapturedRequest:
    """One recorded request/response pair, ready to replay as another identity."""
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None
    # Recorded response (as the captured identity, i.e. Account A):
    resp_status: int = 0
    resp_body: str = ""
    resp_headers: dict[str, str] = field(default_factory=dict)
    source: str = "har"

    def key(self) -> str:
        """Stable identity for dedupe — method + path + sorted query keys."""
        sp = urlsplit(self.url)
        from urllib.parse import parse_qs
        qnames = ",".join(sorted(parse_qs(sp.query).keys()))
        return f"{self.method.upper()} {sp.path}?{qnames}"

    def replay_headers(self) -> dict[str, str]:
        """Headers safe to reuse on replay (identity-bearing ones removed)."""
        return {k: v for k, v in self.headers.items()
                if k.lower() not in _IDENTITY_HEADERS}

    def looks_static(self) -> bool:
        """True for asset requests not worth access-control testing."""
        path = urlsplit(self.url).path.lower()
        return path.endswith((
            ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
            ".woff", ".woff2", ".ttf", ".map", ".mp4", ".webp", ".pdf",
        ))


# ----------------------------------------------------------------------
# Format detection + top-level loader
# ----------------------------------------------------------------------
def load_captures(text: str) -> list[CapturedRequest]:
    """Parse recorded traffic in whatever format `text` is. Never raises on a
    malformed entry — it skips it. Returns [] if nothing parseable is found."""
    stripped = text.lstrip()
    if not stripped:
        return []
    # HAR / JSON
    if stripped[0] in "{[":
        try:
            return parse_har(text)
        except Exception:
            pass
    # Burp XML
    if "<items" in stripped[:200] or "<item>" in stripped[:400] or stripped.startswith("<?xml"):
        try:
            return parse_burp_xml(text)
        except Exception:
            pass
    # Fallback: plain URL list
    return parse_url_list(text)


# ----------------------------------------------------------------------
# HAR
# ----------------------------------------------------------------------
def parse_har(text: str) -> list[CapturedRequest]:
    data = json.loads(text)
    entries = (data.get("log", {}) or {}).get("entries", []) if isinstance(data, dict) else []
    out: list[CapturedRequest] = []
    for e in entries:
        try:
            out.append(_har_entry(e))
        except Exception:
            continue
    return [c for c in out if c is not None]


def _har_entry(e: dict) -> Optional[CapturedRequest]:
    req = e.get("request") or {}
    resp = e.get("response") or {}
    url = req.get("url")
    method = (req.get("method") or "GET").upper()
    if not url:
        return None
    headers = {}
    for h in req.get("headers", []) or []:
        name = h.get("name", "")
        if name and not name.startswith(":"):      # skip HTTP/2 pseudo-headers
            headers[name] = h.get("value", "")
    body = None
    post = req.get("postData") or {}
    if isinstance(post, dict):
        body = post.get("text")
        if body is None and post.get("params"):
            from urllib.parse import urlencode
            body = urlencode({p.get("name", ""): p.get("value", "")
                              for p in post["params"]})
    resp_headers = {}
    for h in resp.get("headers", []) or []:
        if h.get("name"):
            resp_headers[h["name"]] = h.get("value", "")
    resp_body = ((resp.get("content") or {}).get("text")) or ""
    return CapturedRequest(
        method=method, url=url, headers=headers, body=body,
        resp_status=int(resp.get("status") or 0),
        resp_body=resp_body, resp_headers=resp_headers, source="har",
    )


# ----------------------------------------------------------------------
# Burp Suite XML item export
# ----------------------------------------------------------------------
def parse_burp_xml(text: str) -> list[CapturedRequest]:
    root = ElementTree.fromstring(text)
    out: list[CapturedRequest] = []
    for item in root.findall(".//item"):
        try:
            c = _burp_item(item)
            if c is not None:
                out.append(c)
        except Exception:
            continue
    return out


def _burp_item(item) -> Optional[CapturedRequest]:
    url_el = item.find("url")
    url = url_el.text if url_el is not None else None
    if not url:
        return None
    req_el = item.find("request")
    resp_el = item.find("response")
    raw_req = _maybe_b64(req_el)
    raw_resp = _maybe_b64(resp_el)
    method, headers, body = _split_raw_request(raw_req)
    resp_status, resp_headers, resp_body = _split_raw_response(raw_resp)
    return CapturedRequest(
        method=method or "GET", url=url, headers=headers, body=body,
        resp_status=resp_status, resp_body=resp_body,
        resp_headers=resp_headers, source="burp",
    )


def _maybe_b64(el) -> str:
    if el is None or el.text is None:
        return ""
    text = el.text
    if (el.get("base64") or "").lower() == "true":
        try:
            return base64.b64decode(text).decode("utf-8", "replace")
        except Exception:
            return ""
    return text


def _split_raw_request(raw: str) -> tuple[str, dict, Optional[str]]:
    if not raw:
        return "GET", {}, None
    head, _, body = raw.partition("\r\n\r\n")
    if not head:
        head, _, body = raw.partition("\n\n")
    lines = head.splitlines()
    if not lines:
        return "GET", {}, None
    method = lines[0].split(" ", 1)[0].upper() if lines[0] else "GET"
    headers = _parse_header_lines(lines[1:])
    return method, headers, (body or None)


def _split_raw_response(raw: str) -> tuple[int, dict, str]:
    if not raw:
        return 0, {}, ""
    head, _, body = raw.partition("\r\n\r\n")
    if not head:
        head, _, body = raw.partition("\n\n")
    lines = head.splitlines()
    status = 0
    if lines:
        m = re.search(r"\s(\d{3})\s", lines[0]) or re.search(r"\s(\d{3})$", lines[0])
        if m:
            status = int(m.group(1))
    return status, _parse_header_lines(lines[1:]), (body or "")


def _parse_header_lines(lines) -> dict[str, str]:
    headers = {}
    for line in lines:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()
    return headers


# ----------------------------------------------------------------------
# Plain URL list
# ----------------------------------------------------------------------
def parse_url_list(text: str) -> list[CapturedRequest]:
    out: list[CapturedRequest] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Allow "METHOD url" or just "url".
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].isalpha() and parts[0].isupper():
            method, url = parts[0], parts[1]
        else:
            method, url = "GET", line
        if not url.lower().startswith("http"):
            continue
        out.append(CapturedRequest(method=method, url=url, source="urllist"))
    return out
