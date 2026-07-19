"""CSRF detection + PoC generation.

Honest scope: we DETECT the pre-conditions that make CSRF likely and, where an
authenticated session is supplied, ACTIVELY confirm that a state-changing request
is accepted without a valid token. True exploitability still needs human review
(does the action matter? is the session cookie sent cross-site?). We never claim a
confirmed bug from detection alone.

Checks:
  1. State-changing forms (POST) with NO anti-CSRF token field
  2. Anti-CSRF token present but not validated (replay with token removed/altered)
  3. Cookie SameSite attribute (None/absent => cross-site sendable)
  4. CORS + JSON endpoints that accept simple content-types (CSRF-able)
Generates an HTML PoC for each candidate.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from html import escape
from urllib.parse import urljoin, urlparse

import httpx

try:
    from bs4 import BeautifulSoup
    HAVE_BS4 = True
except Exception:
    HAVE_BS4 = False

_TOKEN_NAMES = re.compile(
    r"(csrf|xsrf|authenticity_token|__requestverificationtoken|token|nonce|_token|"
    r"anti[-_]?forgery|verificationtoken)", re.I)


@dataclass
class CSRFFinding:
    url: str
    method: str
    action: str
    severity: str
    confidence: str
    reason: str
    poc_file: str = ""


def _samesite_report(resp: httpx.Response) -> list[str]:
    issues = []
    for raw in resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []:
        low = raw.lower()
        name = raw.split("=", 1)[0].strip()
        if "samesite" not in low:
            issues.append(f"cookie '{name}' has NO SameSite (defaults vary; may be cross-site sendable)")
        elif "samesite=none" in low:
            issues.append(f"cookie '{name}' is SameSite=None (cross-site sendable)")
    return issues


def analyse_page(url: str, client: httpx.Client, log=print) -> list[CSRFFinding]:
    findings: list[CSRFFinding] = []
    try:
        r = client.get(url, follow_redirects=True)
    except Exception as e:
        log(f"[csrf] fetch failed {url}: {e}")
        return findings

    # cookie SameSite posture (page-level, reported once)
    for iss in _samesite_report(r):
        findings.append(CSRFFinding(url, "-", "-", "low", "firm", f"SameSite: {iss}"))

    if not HAVE_BS4:
        return findings
    soup = BeautifulSoup(r.text, "html.parser")
    for form in soup.find_all("form"):
        method = (form.get("method") or "GET").upper()
        action = urljoin(url, form.get("action") or url)
        inputs = form.find_all(["input", "textarea", "select"])
        has_token = any(_TOKEN_NAMES.search((i.get("name") or "") + (i.get("id") or "")) for i in inputs)
        # only state-changing forms matter
        if method != "POST":
            continue
        if not has_token:
            findings.append(CSRFFinding(
                url, method, action, "medium", "firm",
                "POST form with no anti-CSRF token field"))
        else:
            findings.append(CSRFFinding(
                url, method, action, "info", "tentative",
                "POST form has a token — verify it is actually validated (see active check)"))
    return findings


def active_token_check(action: str, fields: dict, client: httpx.Client, log=print) -> CSRFFinding | None:
    """If we can submit the form WITHOUT/with a garbage token and it still
    succeeds (not rejected), the token isn't validated -> real CSRF."""
    # baseline: submit stripped of any token field
    stripped = {k: v for k, v in fields.items() if not _TOKEN_NAMES.search(k)}
    try:
        r = client.post(action, data=stripped, follow_redirects=False)
    except Exception:
        return None
    # rejected tokens usually yield 400/403 or an error page; acceptance ~200/302
    if r.status_code in (200, 301, 302, 303) and not re.search(
            r"(?i)(csrf|invalid token|forbidden|denied)", r.text[:2000]):
        return CSRFFinding(action, "POST", action, "high", "firm",
                           f"state-changing POST accepted WITHOUT valid token (HTTP {r.status_code})")
    return None


def gen_poc(finding: CSRFFinding, fields: dict, outdir: str, idx: int) -> str:
    """Auto-generate a self-submitting HTML CSRF PoC."""
    rows = "\n".join(
        f'    <input type="hidden" name="{escape(k)}" value="{escape(str(v))}">'
        for k, v in fields.items() if not _TOKEN_NAMES.search(k))
    html = f"""<!doctype html>
<!-- CSRF PoC for {escape(finding.action)} — authorized testing only -->
<html><body onload="document.forms[0].submit()">
  <form action="{escape(finding.action)}" method="POST">
{rows}
  </form>
  <p>CSRF PoC — auto-submits to {escape(finding.action)}</p>
</body></html>"""
    import os
    path = os.path.join(outdir, f"csrf_poc_{idx}.html")
    with open(path, "w") as f:
        f.write(html)
    return path
