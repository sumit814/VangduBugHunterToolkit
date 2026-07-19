"""
Tests for capture parsing + replay (Autorize) mode.

Replay mode is the rule-compliant way to use bachunter against real bug-bounty
programs that forbid active scanning: a human browses as Account A, exports the
traffic, and the tool replays only those captured requests as B / anon. These
tests pin the parsers and the end-to-end replay detection against the mock app.

Run:  python -m pytest tests/test_replay.py -v
"""
from __future__ import annotations

import base64
import json
import socket
import tempfile
import threading
import time

from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit

from bachunter.core import capture
from bachunter.core.vault import Vault, Account
from bachunter.core.config import Config
from bachunter.engine import Engine
from tests.mock_app import H


# ----- capture parsers -------------------------------------------------
def test_har_parse_and_strip_identity_headers():
    har = {"log": {"entries": [
        {"request": {"method": "GET", "url": "https://t.ex/o?id=1",
                     "headers": [{"name": "Cookie", "value": "s=A"},
                                 {"name": "Accept", "value": "*/*"}]},
         "response": {"status": 200, "content": {"text": "hi"}}},
    ]}}
    caps = capture.load_captures(json.dumps(har))
    assert len(caps) == 1
    c = caps[0]
    assert c.method == "GET" and c.resp_status == 200 and c.resp_body == "hi"
    # identity-bearing headers are stripped for replay
    assert "Cookie" not in c.replay_headers()
    assert c.replay_headers().get("Accept") == "*/*"


def test_static_asset_flagged():
    har = {"log": {"entries": [
        {"request": {"method": "GET", "url": "https://t.ex/app.js", "headers": []},
         "response": {"status": 200, "content": {"text": "x"}}},
    ]}}
    assert capture.load_captures(json.dumps(har))[0].looks_static() is True


def test_burp_xml_parse():
    req = base64.b64encode(b"GET /admin HTTP/1.1\r\nHost: t\r\nCookie: x\r\n\r\n").decode()
    resp = base64.b64encode(b"HTTP/1.1 200 OK\r\n\r\nADMIN").decode()
    xml = (f"<items><item><url>https://t.ex/admin</url>"
           f"<request base64='true'>{req}</request>"
           f"<response base64='true'>{resp}</response></item></items>")
    caps = capture.parse_burp_xml(xml)
    assert len(caps) == 1
    assert caps[0].method == "GET" and caps[0].resp_status == 200
    assert "ADMIN" in caps[0].resp_body


def test_url_list_parse():
    caps = capture.parse_url_list("GET https://t.ex/a\n# c\nhttps://t.ex/b\nPOST https://t.ex/c")
    assert [(c.method, c.url) for c in caps] == [
        ("GET", "https://t.ex/a"), ("GET", "https://t.ex/b"), ("POST", "https://t.ex/c")]


# ----- end-to-end replay ----------------------------------------------
def _start(handler):
    """Robust test server: bind directly to an ephemeral port (no bind→close→
    rebind race), daemon threads, and return (server, base_url)."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.3)
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _serve():
    return _start(H)


def test_replay_detects_unauthenticated_bac():
    srv, base = _serve()
    try:
        har = {"log": {"entries": [
            {"request": {"method": "GET",
                         "url": f"{base}/order/details?orderId=0250010",
                         "headers": [{"name": "Cookie", "value": "session=AAA"}]},
             "response": {"status": 200,
                          "content": {"text": "Order 0250010 Payment **** 5613"}}},
        ]}}
        hf = tempfile.mktemp(suffix=".har")
        open(hf, "w").write(json.dumps(har))
        v = Vault(); v.set_account(base, Account("user2", "carlos", "carlos123"))
        cfg = Config(target=base, mode="replay", capture_file=hf, roles=["user2"],
                     success_markers=["Payment", "5613"],
                     out_dir=tempfile.mkdtemp(prefix="replay_"))
        findings = Engine(cfg, vault=v, log=lambda m: None).run().findings
        replay = [f for f in findings if f.technique == "replay-autorize"]
        assert replay, "replay mode did not flag the anonymous/B access to A's order"
        # anonymous access to a private object must be HIGH
        assert any(f.extra.get("replayed_as") == "anonymous" for f in replay)
    finally:
        srv.shutdown()


class _DeleteApp(BaseHTTPRequestHandler):
    """Vulnerable app: any authenticated user can DELETE any appointment
    (no object-level ownership check)."""
    cookies: dict = {}

    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")   # no keep-alive → no stale-socket races
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _read_body(self):
        ln = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(ln).decode() if ln else ""

    def _user(self):
        ck = self.headers.get("Cookie", "")
        return self.cookies.get(ck.split("session=")[-1]) if "session=" in ck else None

    def do_GET(self):
        if urlsplit(self.path).path == "/login":
            self._send(200, "<html><body><form method=POST action=/login>"
                            "<input name=username><input name=password type=password>"
                            "</form></body></html>")
            return
        self._send(200, "home")

    def do_POST(self):
        body = self._read_body()
        if urlsplit(self.path).path == "/login":
            who = "B" if "Victim" in body else "A"
            self.cookies[who + "-tok"] = who
            self._send(302, "", {"Set-Cookie": f"session={who}-tok", "Location": "/"})
            return
        self._send(404, "no")

    def do_DELETE(self):
        self._read_body()
        if urlsplit(self.path).path.startswith("/appointments/") and self._user():
            self._send(200, "deleted")
            return
        self._send(403, "denied")


def test_replay_detects_cross_account_delete():
    """A DELETE Account A performed on its OWN object, replayed as B, is
    accepted -> horizontal privilege escalation via a state-changing action."""
    srv, base = _start(_DeleteApp)
    try:
        har = {"log": {"entries": [
            {"request": {"method": "DELETE", "url": f"{base}/appointments/12345",
                         "headers": [{"name": "Cookie", "value": "session=A-tok"}]},
             "response": {"status": 200, "content": {"text": "deleted"}}},
        ]}}
        hf = tempfile.mktemp(suffix=".har"); open(hf, "w").write(json.dumps(har))
        v = Vault()
        v.set_account(base, Account("user", "Hunter", "x"))
        v.set_account(base, Account("user2", "Victim", "x"))
        cfg = Config(target=base, mode="replay", capture_file=hf,
                     roles=["user", "user2"], out_dir=tempfile.mkdtemp(prefix="act_"))
        findings = Engine(cfg, vault=v, log=lambda m: None).run().findings
        act = [f for f in findings if f.technique == "replay-action"]
        assert act, "cross-account DELETE was not detected"
        assert act[0].extra.get("object") == "12345"
        assert int(act[0].severity) >= 3   # HIGH
    finally:
        srv.shutdown()


def test_safe_mode_blocks_state_changing_replay():
    """--safe must block DELETE/POST at the HTTP layer so nothing mutates."""
    from bachunter.core.http import HttpClient
    ex = HttpClient(safe_mode=True).request("DELETE", "http://127.0.0.1:1/x")
    assert "blocked-by-safe-mode" in (ex.error or "")
    assert ex.status == 0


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
