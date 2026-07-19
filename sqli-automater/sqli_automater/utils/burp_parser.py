"""Burp Suite / raw HTTP request file parser.

Supports:
  - Burp "Copy as requests" plain-text format
  - Raw HTTP/1.1 request files saved from Burp Repeater
  - Auto-detects host, method, path, headers, body
  - Returns dict compatible with Detector + Injector
"""

import re
from typing import Dict, Optional
from urllib.parse import urljoin


class BurpRequestParser:
    """Parse a raw HTTP request file (Burp .txt format)."""

    def parse_file(self, path: str) -> Dict:
        """Read file and return parsed request config."""
        with open(path, 'r', errors='replace') as f:
            raw = f.read()
        return self.parse(raw)

    def parse(self, raw: str) -> Dict:
        """
        Parse raw HTTP request string.

        Returns dict with keys:
            url, method, data, headers, cookies, content_type
        """
        raw = raw.strip()
        # Split headers block from body on first blank line
        if '\r\n\r\n' in raw:
            header_block, body = raw.split('\r\n\r\n', 1)
            lines = header_block.split('\r\n')
        elif '\n\n' in raw:
            header_block, body = raw.split('\n\n', 1)
            lines = header_block.split('\n')
        else:
            lines = raw.split('\n')
            body = ''

        if not lines:
            raise ValueError("Empty request file")

        # ── Request line ──────────────────────────────────────────────────────
        request_line = lines[0].strip()
        parts = request_line.split()
        if len(parts) < 2:
            raise ValueError(f"Invalid request line: {request_line!r}")

        method = parts[0].upper()
        path   = parts[1]

        # ── Parse headers ─────────────────────────────────────────────────────
        headers: Dict[str, str] = {}
        for line in lines[1:]:
            line = line.strip()
            if not line:
                continue
            if ':' in line:
                k, v = line.split(':', 1)
                headers[k.strip()] = v.strip()

        # ── Build full URL ────────────────────────────────────────────────────
        host = headers.get('Host', headers.get('host', ''))
        scheme = 'https' if headers.get('X-Forwarded-Proto') == 'https' or ':443' in host else 'http'
        host = host.replace(':443', '').replace(':80', '')
        url = f"{scheme}://{host}{path}" if host else path

        # ── Cookies ───────────────────────────────────────────────────────────
        cookie_str = headers.pop('Cookie', headers.pop('cookie', None))

        # ── Content-Type ──────────────────────────────────────────────────────
        content_type = headers.pop('Content-Type', headers.pop('content-type', None))

        # Remove hop-by-hop headers that break re-sending
        for h in ['Host', 'host', 'Content-Length', 'content-length',
                  'Transfer-Encoding', 'transfer-encoding']:
            headers.pop(h, None)

        return {
            'url':          url,
            'method':       method,
            'data':         body.strip() or None,
            'headers':      headers,
            'cookies':      cookie_str,
            'content_type': content_type,
        }

    # ── Utility: find injection params ────────────────────────────────────────

    def find_injectable_params(self, parsed: Dict) -> Dict[str, list]:
        """
        List all parameters that could be injection points.
        Returns: {'url': [...], 'body': [...], 'cookies': [...]}
        """
        from urllib.parse import urlparse, parse_qs

        result = {'url': [], 'body': [], 'cookies': []}

        # URL params
        qs = urlparse(parsed['url']).query
        if qs:
            result['url'] = list(parse_qs(qs, keep_blank_values=True).keys())

        # Body params
        if parsed.get('data'):
            ct = (parsed.get('content_type') or '').lower()
            if 'json' in ct:
                result['body'] = _json_keys(parsed['data'])
            elif 'xml' in ct:
                result['body'] = _xml_params(parsed['data'])
            else:
                result['body'] = list(parse_qs(parsed['data'], keep_blank_values=True).keys())

        # Cookie params
        if parsed.get('cookies'):
            result['cookies'] = [c.split('=')[0].strip()
                                  for c in parsed['cookies'].split(';') if '=' in c]

        return result


# ── helpers ────────────────────────────────────────────────────────────────────

def _json_keys(body: str) -> list:
    """Extract top-level JSON keys."""
    try:
        import json
        obj = json.loads(body)
        if isinstance(obj, dict):
            return list(obj.keys())
    except Exception:
        pass
    return re.findall(r'"(\w+)"\s*:', body)


def _xml_params(body: str) -> list:
    """Extract XML tag names (shallow)."""
    return re.findall(r'<(\w+)[^/]', body)
