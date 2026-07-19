"""A deliberately vulnerable JWT app for local testing (the DVWA stand-in).

Modes (env VULN):
  unverified : decodes the JWT but never checks the signature  -> accepts alg=none & bad sig
  weak       : verifies HS256 but with the weak secret 'secret' -> crackable
Run:  python -m tests.vuln_app            # default port 5001
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import base64

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.exceptions import InvalidSignature

SECRET = b"secret"
MODE = os.environ.get("VULN", "unverified")

# RSA key for the algorithm-confusion mode
_RSA = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_PUB_PEM = _RSA.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _b64u(n: int) -> str:
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _jwks() -> bytes:
    nums = _RSA.public_key().public_numbers()
    return json.dumps({"keys": [{"kty": "RSA", "alg": "RS256", "use": "sig",
                                 "kid": "app", "n": _b64u(nums.n), "e": _b64u(nums.e)}]}).encode()


def make_rs256_token(sub="wiener") -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT", "kid": "app"}).encode()).rstrip(b"=")
    payload = base64.urlsafe_b64encode(json.dumps({"sub": sub}).encode()).rstrip(b"=")
    signing = header + b"." + payload
    sig = _RSA.sign(signing, padding.PKCS1v15(), hashes.SHA256())
    return (signing + b"." + base64.urlsafe_b64encode(sig).rstrip(b"=")).decode()


def b64d(s: str) -> bytes:
    s = s.encode() if isinstance(s, str) else s
    return base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))


def make_token(sub="wiener") -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=")
    payload = base64.urlsafe_b64encode(json.dumps({"sub": sub}).encode()).rstrip(b"=")
    signing = header + b"." + payload
    sig = hmac.new(SECRET, signing, hashlib.sha256).digest()
    return (signing + b"." + base64.urlsafe_b64encode(sig).rstrip(b"=")).decode()


def _valid_user(token: str) -> str | None:
    try:
        h_b, p_b, s_b = token.split(".")
        header = json.loads(b64d(h_b))
        payload = json.loads(b64d(p_b))
    except Exception:
        return None
    alg = header.get("alg", "")
    if MODE in ("unverified", "spa"):
        # BUG: signature never checked; alg=none also slips through
        return payload.get("sub")
    if MODE == "weak":
        if alg != "HS256":
            return None
        signing = (h_b + "." + p_b).encode()
        expected = hmac.new(SECRET, signing, hashlib.sha256).digest()
        if hmac.compare_digest(base64.urlsafe_b64encode(expected).rstrip(b"="), s_b.encode()):
            return payload.get("sub")
        return None
    if MODE == "confusion":
        signing = (h_b + "." + p_b).encode()
        try:
            sig = b64d(s_b)
        except Exception:
            return None
        if alg == "RS256":
            try:
                _RSA.public_key().verify(sig, signing, padding.PKCS1v15(), hashes.SHA256())
                return payload.get("sub")
            except InvalidSignature:
                return None
        if alg == "HS256":
            # BUG: same public-key material fed into HMAC verify
            expected = hmac.new(_PUB_PEM, signing, hashlib.sha256).digest()
            if hmac.compare_digest(expected, sig):
                return payload.get("sub")
            return None
        return None
    return None


class H(BaseHTTPRequestHandler):
    def _cookie_token(self) -> str:
        raw = self.headers.get("Cookie", "")
        for pair in raw.split(";"):
            if pair.strip().startswith("session="):
                return pair.strip()[len("session="):]
        return ""

    def _bearer_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        return auth[7:] if auth.lower().startswith("bearer ") else ""

    def do_GET(self):  # noqa: N802
        if MODE == "spa" and self.path == "/":
            tok = make_token("wiener")
            html = (
                "<!doctype html><html><body><h1>SPA</h1><div id=o>loading</div>"
                "<script>"
                f"localStorage.setItem('access_token','{tok}');"
                "fetch('/api/me',{headers:{'Authorization':'Bearer '+localStorage.getItem('access_token')}})"
                ".then(r=>r.text()).then(t=>document.getElementById('o').innerText=t);"
                "</script></body></html>"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(html)
            return
        if MODE == "spa" and self.path == "/api/me":
            # unverified-signature bug, token delivered as a Bearer header
            user = _valid_user(self._bearer_token()) if self._bearer_token() else None
            if user:
                self.send_response(200); self.end_headers()
                self.wfile.write(f"<h1>Welcome back, {user}</h1><p>dashboard</p>".encode())
            else:
                self.send_response(401); self.end_headers()
                self.wfile.write(b"Please log in to continue")
            return
        if self.path == "/jwks.json":
            body = _jwks()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/login":
            tok = make_rs256_token() if MODE == "confusion" else make_token()
            self.send_response(200)
            self.send_header("Set-Cookie", f"session={tok}")
            self.end_headers()
            self.wfile.write(b"logged in")
            return
        if self.path == "/me":
            user = _valid_user(self._cookie_token())
            if user:
                body = f"<h1>Welcome back, {user}</h1><p>Your account dashboard.</p>".encode()
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b"Please log in to continue")
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, *a):
        pass


def serve(port: int = 5001):
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()


if __name__ == "__main__":
    print(f"vuln app (MODE={MODE}) on http://127.0.0.1:5001  (/login, /me)")
    serve()
