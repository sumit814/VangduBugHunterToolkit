"""
Tests for the open-redirect technique.

Open redirect is the most-commonly-accepted class on many disclosure programs
and chains into OAuth-token-theft / account-takeover, so it earns a place in the
toolkit. These tests pin the detector's bypass handling and the end-to-end
behaviour: a naive redirector is flagged, a properly-hardened one is not.

Run:  python -m pytest tests/test_open_redirect.py -v
"""
from __future__ import annotations

import socket
import threading
import time

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from bachunter.core.session import SessionManager
from bachunter.core.base import ScanContext
from bachunter.core.models import Endpoint, HttpExchange
from bachunter.techniques.open_redirect import (
    OpenRedirectTechnique, _points_at_canary, _redirects_to_canary, _CANARY,
)


def test_points_at_canary_bypasses():
    assert _points_at_canary(f"https://{_CANARY}/")
    assert _points_at_canary(f"//{_CANARY}/")            # protocol-relative
    assert _points_at_canary(f"https:/{_CANARY}/")       # missing slash
    assert _points_at_canary("/\\" + _CANARY + "/")      # backslash trick
    # must NOT match legitimate relative paths or the canary as a mere substring
    assert not _points_at_canary("/apps/")
    assert not _points_at_canary(f"https://airship.com/{_CANARY}")


def test_redirects_to_canary_header_and_body():
    hdr = HttpExchange(method="GET", url="x", status=302,
                       response_headers={"Location": f"https://{_CANARY}/"})
    assert _redirects_to_canary(hdr) == "header"
    body = HttpExchange(method="GET", url="x", status=200,
                        body=f'<meta http-equiv="refresh" content="0;url=https://{_CANARY}/">')
    assert _redirects_to_canary(body) == "body"
    assert _redirects_to_canary(HttpExchange(method="GET", url="x", status=200,
                                             body="nothing here")) is None


class _RedirectApp(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        nxt = q.get("next", [""])[0]
        if u.path == "/login":                       # VULNERABLE: no validation
            if nxt:
                self.send_response(302); self.send_header("Location", nxt); self.end_headers()
                return
            self.send_response(200); self.end_headers(); self.wfile.write(b"login")
            return
        if u.path == "/safe":                        # HARDENED: relative-only
            safe = nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt
            self.send_response(302)
            self.send_header("Location", nxt if safe else "/home")
            self.end_headers()
            return
        self.send_response(200); self.end_headers(); self.wfile.write(b"home")


def _serve():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
    srv = ThreadingHTTPServer(("127.0.0.1", port), _RedirectApp)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.2)
    return srv, f"http://127.0.0.1:{port}"


def test_flags_vulnerable_not_hardened():
    srv, base = _serve()
    try:
        sm = SessionManager(base)
        eps = [
            Endpoint(method="GET", url=f"{base}/login", params={"next": "/apps/"}),
            Endpoint(method="GET", url=f"{base}/safe", params={"next": "/apps/"}),
        ]
        ctx = ScanContext(base_url=base, sessions=sm, endpoints=eps)
        findings = list(OpenRedirectTechnique().run(ctx))
        assert len(findings) == 1, [f.url for f in findings]
        assert "/login" in findings[0].url
        assert findings[0].technique == "open-redirect"
    finally:
        srv.shutdown()


if __name__ == "__main__":
    import sys
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in fns:
        try:
            fn(); print(f"  PASS  {fn.__name__}")
        except AssertionError as e:
            failed += 1; print(f"  FAIL  {fn.__name__}: {e}")
    print(f"\n{len(fns)-failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
