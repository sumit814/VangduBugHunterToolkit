"""
Realistic vulnerable mock app — a PortSwigger-style shop used as the
ground-truth oracle for integration-testing every technique.

Seeded vulnerabilities (each maps to one technique):
  - priv-esc / forced-browse : GET /admin has NO auth check
  - priv-esc / role-param    : ?admin=true grants admin view
  - idor                     : GET /my-account?id=<other> returns other user's data
  - mass-assignment          : POST /my-account/change-email honours injected "roleid"
  - header-bypass            : /admin-x blocked unless X-Original-URL header set
  - method-tamper            : POST /admin/delete denied to user; GET allowed
  - referer-based            : /admin/upgrade allowed only with Referer: .../admin
  - multistep                : /promote step 'confirm' reachable directly

Users: wiener/peter (regular), administrator/admin (admin), carlos (victim).
Run:  python tests/mock_app.py [port]
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
import json
import re
import sys
import uuid

# session-cookie -> username
SESSIONS: dict[str, str] = {}
USERS = {"wiener": "peter", "administrator": "admin", "carlos": "carlos123"}
ROLES = {"wiener": "user", "administrator": "admin", "carlos": "user"}
API_KEYS = {u: f"APIKEY-{u}-{uuid.uuid5(uuid.NAMESPACE_DNS, u).hex[:24]}" for u in USERS}

PAGE = "<html><body>{}</body></html>"


def admin_panel():
    # Realistic: the admin page links every privileged sub-action, the way
    # PortSwigger labs do, so a crawl from the admin identity discovers them.
    return PAGE.format(
        "<h1>Admin interface</h1><p>Users panel.</p>"
        "<a href='/admin/delete?username=carlos'>Delete carlos</a> "
        "<a href='/admin/upgrade?username=carlos'>Upgrade carlos</a> "
        "<a href='/admin-x'>Extended admin</a> "
        "<a href='/promote'>Promote user</a>"
    )


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    # ---- helpers ----
    def _cookies(self) -> dict:
        raw = self.headers.get("Cookie", "")
        out = {}
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    def _user(self):
        return SESSIONS.get(self._cookies().get("session", ""))

    def _send(self, code, body, headers=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def _read_body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n).decode() if n else ""

    def _form(self):
        body = self._read_body()
        ct = self.headers.get("Content-Type", "")
        if "application/json" in ct:
            try:
                return json.loads(body or "{}")
            except Exception:
                return {}
        return {k: v[0] for k, v in parse_qs(body).items()}

    # ---- routing ----
    def do_GET(self):
        u = urlparse(self.path)
        path, q = u.path, parse_qs(u.query)
        user = self._user()

        # VULN header-bypass: a front-end proxy enforces auth on the wire path,
        # but the app reroutes on X-Original-URL / X-Rewrite-URL after the check.
        # So a request to '/' carrying X-Original-URL:/admin-x reaches /admin-x.
        rewrite = self.headers.get("X-Original-URL") or self.headers.get("X-Rewrite-URL")
        if rewrite and ROLES.get(user) != "admin":
            ru = urlparse(rewrite)
            if ru.path == "/admin-x":
                return self._send(200, admin_panel())

        if path in ("/", ""):
            who = user or "wiener"
            return self._send(200, PAGE.format(
                "<h1>Shop</h1><a href='/login'>Login</a> "
                f"<a href='/my-account?id={who}'>My account</a> <a href='/admin'>Admin</a>"))

        if path == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /admin\n")

        if path == "/login":
            return self._send(200, PAGE.format(
                "<form class=login-form method=POST action=/login>"
                "<input name=csrf type=hidden value=tok123>"
                "<input name=username><input name=password type=password>"
                "<button>Log in</button></form>"))

        # VULN priv-esc/forced-browse + role-param: /admin never checks role
        if path == "/admin":
            if q.get("admin", [""])[0] == "true" or True:  # no real check
                return self._send(200, admin_panel())

        # VULN method-tamper: GET delete works; POST is "blocked" for users
        if path == "/admin/delete":
            victim = q.get("username", ["?"])[0]
            return self._send(200, PAGE.format(f"<h1>Admin interface</h1>User {victim} deleted."))

        # VULN referer-based
        if path == "/admin/upgrade":
            ref = self.headers.get("Referer", "")
            if ref.endswith("/admin"):
                return self._send(200, PAGE.format("<h1>Admin interface</h1>User upgraded."))
            return self._send(401, PAGE.format("Access denied"))

        # /admin-x: admins allowed (ground truth), everyone else 403. The
        # header-based bypass is handled at the top of do_GET.
        if path == "/admin-x":
            if ROLES.get(user) == "admin":
                return self._send(200, admin_panel())
            return self._send(403, PAGE.format("Forbidden"))

        # VULN idor (auth-drop): /order/details?orderId= returns the order to
        # ANYONE, authenticated or not — mirrors the live Gin & Juice Shop bug.
        # IDs are zero-padded (0250010..) to exercise leading-zero enumeration.
        if path == "/order/details":
            oid = q.get("orderId", [""])[0]
            valid = {f"025{n:04d}" for n in range(10, 60, 7)}  # sparse, padded
            if oid in valid:
                return self._send(200, PAGE.format(
                    f"<h1>Order details</h1><p>Order no: {oid}</p>"
                    f"<p>Product name: Sloe Gin Kit</p>"
                    f"<p>Payment Method: **** **** **** 5613</p>"
                    f"<p>Total: $85.78</p>"))
            return self._send(400, '"Order not found"')

        # VULN idor: id param returns ANY user's account
        if path == "/my-account":
            target = q.get("id", [user or ""])[0]
            if not target:
                return self._send(302, "", {"Location": "/login"})
            if target in USERS:
                return self._send(200, PAGE.format(
                    f"<h1>My Account</h1><p>Username: {target}</p>"
                    f"<p>Your API Key is: {API_KEYS[target]}</p>"
                    f"<p>Role: {ROLES[target]}</p>"
                    "<p><a href='/order/details?orderId=0250010'>Order details</a></p>"
                    "<form method=POST action=/my-account/change-email>"
                    "<input name=csrf type=hidden value=tok123>"
                    "<input name=email></form>"))
            return self._send(404, PAGE.format("No such user"))

        return self._send(404, PAGE.format("Not found"))

    def do_POST(self):
        u = urlparse(self.path)
        path = u.path
        user = self._user()

        if path == "/login":
            f = self._form()
            un, pw = f.get("username", ""), f.get("password", "")
            if USERS.get(un) == pw:
                sid = uuid.uuid4().hex
                SESSIONS[sid] = un
                return self._send(302, PAGE.format("ok"),
                                  {"Location": "/my-account",
                                   "Set-Cookie": f"session={sid}; Path=/"})
            return self._send(200, PAGE.format(
                "<form class=login-form method=POST action=/login>Invalid username or password."
                "<input name=username></form>"))

        # VULN mass-assignment: change-email honours injected roleid/role
        if path == "/my-account/change-email":
            f = self._form()
            if "roleid" in f or f.get("role") == "admin":
                # privilege escalation took effect
                return self._send(200, PAGE.format(
                    "<h1>My Account</h1>Email updated. Role: admin"))
            return self._send(200, PAGE.format("<h1>My Account</h1>Email updated. Role: user"))

        # VULN method-tamper: admin's POST works (ground truth); a non-admin's
        # POST is denied — but the GET handler (do_GET) has no such check, so a
        # user can delete by swapping the verb to GET.
        if path == "/admin/delete":
            if ROLES.get(user) == "admin":
                return self._send(200, PAGE.format(
                    f"<h1>Admin interface</h1>User {self._form().get('username','?')} deleted."))
            return self._send(401, PAGE.format("Access denied"))

        # VULN multistep: confirm step reachable directly
        if path == "/promote":
            f = self._form()
            if f.get("confirmed") == "true":
                return self._send(200, PAGE.format("<h1>Admin interface</h1>User promoted (confirmed)."))
            return self._send(200, PAGE.format("Step 1 ok, please confirm."))

        return self._send(404, PAGE.format("Not found"))


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    print(f"mock vulnerable app on http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
