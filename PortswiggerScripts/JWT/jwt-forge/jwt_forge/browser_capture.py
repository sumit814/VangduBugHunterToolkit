"""Headless-browser JWT capture (for SPAs that keep tokens in localStorage).

Drives a real Chromium via Selenium:
  1. loads the app (optionally logging in with supplied credentials),
  2. reads localStorage / sessionStorage / cookies for JWTs,
  3. captures the app's OWN authenticated API requests from the performance log
     (the ones carrying `Authorization: Bearer <jwt>`),
  4. returns a TargetRequest built from a real authenticated request — so the
     scanner attacks exactly the endpoint the app itself calls, with the token
     delivered the same way (bearer header vs cookie).

Selenium + a matching chromedriver/chromium are required; import failures are
handled gracefully so the rest of the tool works without a browser.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from .http_target import JWT_RE, TargetRequest

try:
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options
    from selenium.webdriver.chrome.service import Service
    from selenium.webdriver.common.by import By
    HAVE_SELENIUM = True
except Exception:  # noqa: BLE001
    HAVE_SELENIUM = False


@dataclass
class Capture:
    target: TargetRequest | None = None
    token: str | None = None
    where: str = ""
    all_tokens: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _driver(headless: bool, chromium: str, chromedriver: str):
    o = Options()
    o.binary_location = chromium
    for a in ("--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage",
              "--remote-allow-origins=*", "--window-size=1280,900"):
        o.add_argument(a)
    if headless:
        o.add_argument("--headless=new")
    # capture network requests via the performance log
    o.set_capability("goog:loggingPrefs", {"performance": "ALL", "browser": "ALL"})
    return webdriver.Chrome(service=Service(chromedriver), options=o)


def _storage(driver) -> dict[str, str]:
    out = {}
    for kind in ("localStorage", "sessionStorage"):
        try:
            items = driver.execute_script(
                f"return Object.fromEntries(Object.entries(window.{kind}||{{}}))")
            for k, v in (items or {}).items():
                out[f"{kind}:{k}"] = v
        except Exception:  # noqa: BLE001
            pass
    return out


def _find_jwts_in_storage(store: dict[str, str]) -> list[tuple[str, str]]:
    found = []
    for k, v in store.items():
        if not isinstance(v, str):
            continue
        m = JWT_RE.search(v)
        if m:
            found.append((k, m.group(0)))
        # tokens are often nested in JSON blobs
        elif v.strip().startswith("{"):
            m2 = JWT_RE.search(v)
            if m2:
                found.append((k, m2.group(0)))
    return found


def _auth_requests(driver) -> list[dict[str, Any]]:
    """Pull authenticated requests (Authorization: Bearer <jwt>) from perf log."""
    reqs = []
    try:
        logs = driver.get_log("performance")
    except Exception:  # noqa: BLE001
        return reqs
    for entry in logs:
        try:
            msg = json.loads(entry["message"])["message"]
        except Exception:  # noqa: BLE001
            continue
        if msg.get("method") != "Network.requestWillBeSent":
            continue
        req = msg.get("params", {}).get("request", {})
        headers = req.get("headers", {})
        # header names vary in case
        auth = next((v for k, v in headers.items() if k.lower() == "authorization"), "")
        cookie = next((v for k, v in headers.items() if k.lower() == "cookie"), "")
        blob = auth + " " + cookie + " " + req.get("url", "")
        if JWT_RE.search(blob):
            reqs.append({"url": req.get("url"), "method": req.get("method", "GET"),
                         "headers": headers})
    return reqs


def _click_text(driver, *words) -> bool:
    """Click the first visible button whose text matches any of *words."""
    for b in driver.find_elements(By.TAG_NAME, "button"):
        try:
            if b.is_displayed() and any(w.lower() in (b.text or "").lower() for w in words):
                b.click()
                return True
        except Exception:  # noqa: BLE001
            pass
    return False


def _wait_field(driver, css, tries=12, delay=1.5):
    for _ in range(tries):
        els = [e for e in driver.find_elements(By.CSS_SELECTOR, css) if e.is_displayed()]
        if els:
            return els[0]
        time.sleep(delay)
    return None


def _try_login(driver, login_url, username, password, user_sel, pass_sel, submit_sel, log, wait):
    """Multi-step aware login: handles one-page forms AND modern providers
    (Clerk/Auth0/Okta) that split email and password across steps, plus cookie
    consent banners that block the form."""
    from selenium.webdriver.common.keys import Keys
    driver.get(login_url)
    time.sleep(wait + 2)
    try:
        _click_text(driver, "Accept", "Decline", "Got it", "Agree")  # dismiss consent

        # step 1: identifier / email (poll — SPAs hydrate late)
        ub = (driver.find_element(By.CSS_SELECTOR, user_sel) if user_sel else _wait_field(
            driver, "input[name=identifier],input[type=email],input[type=text],"
                    "input[name*=user],input[name*=email]"))
        if not ub:
            log("[browser] could not locate the email/identifier field")
            return False
        ub.clear(); ub.send_keys(username)
        if not (submit_sel and driver.find_element(By.CSS_SELECTOR, submit_sel).click()):
            if not _click_text(driver, "Continue", "Next"):
                ub.send_keys(Keys.ENTER)

        # step 2: password (may be same page or a new step)
        pb = (driver.find_element(By.CSS_SELECTOR, pass_sel) if pass_sel else _wait_field(
            driver, "input[type=password],input[name=password]"))
        if not pb:
            log("[browser] no password field appeared (OAuth-only or captcha?)")
            return False
        pb.clear(); pb.send_keys(password)
        if not _click_text(driver, "Continue", "Sign in", "Log in", "Submit"):
            pb.send_keys(Keys.ENTER)
        time.sleep(wait + 4)
        log("[browser] submitted credentials")
        return True
    except Exception as e:  # noqa: BLE001
        log(f"[browser] login attempt failed: {e}")
        return False


def capture(url: str, log=lambda *_: None, username: str | None = None,
            password: str | None = None, login_url: str | None = None,
            user_sel: str | None = None, pass_sel: str | None = None,
            submit_sel: str | None = None, headless: bool = True, wait: float = 4.0,
            chromium: str = "/usr/bin/chromium",
            chromedriver: str = "/usr/bin/chromedriver") -> Capture:
    cap = Capture()
    if not HAVE_SELENIUM:
        cap.notes.append("selenium not installed; --browser unavailable")
        return cap

    try:
        driver = _driver(headless, chromium, chromedriver)
    except Exception as e:  # noqa: BLE001
        cap.notes.append(f"could not start browser: {e}")
        return cap

    try:
        log(f"[browser] loading {url}")
        driver.get(url)
        time.sleep(wait)

        if username and password:
            _try_login(driver, login_url or url, username, password,
                       user_sel, pass_sel, submit_sel, log, wait)
            # let the app settle and fire authenticated XHRs
            driver.get(url)
            time.sleep(wait)

        # 1) storage tokens
        store = _storage(driver)
        store_hits = _find_jwts_in_storage(store)
        for k, tok in store_hits:
            cap.all_tokens.append(tok)
            log(f"[browser] JWT in {k}")

        # 2) cookie tokens
        cookie_jwts = []
        for c in driver.get_cookies():
            m = JWT_RE.search(c.get("value", ""))
            if m:
                cookie_jwts.append((c["name"], m.group(0)))
                cap.all_tokens.append(m.group(0))
                log(f"[browser] JWT in cookie {c['name']}")

        # 3) real authenticated requests (best signal)
        auth_reqs = _auth_requests(driver)
        current_cookies = {c["name"]: c["value"] for c in driver.get_cookies()}

        # Prefer building the attack target from a real authenticated request.
        if auth_reqs:
            r = auth_reqs[0]
            tok = JWT_RE.search(json.dumps(r["headers"]) + " " + r["url"]).group(0)
            cap.token, cap.where = tok, "authenticated API request (Bearer/cookie)"
            headers = {k: v for k, v in r["headers"].items()
                       if k.lower() not in ("cookie", "content-length", "host")}
            cap.target = TargetRequest(
                method=r["method"], url=r["url"], headers=headers,
                cookies=current_cookies, token=tok,
                token_where="Authorization header (captured)")
            log(f"[browser] attack target from live request: {r['method']} {r['url']}")
        elif store_hits:
            # localStorage token, no captured XHR: send it as a bearer to the app URL
            k, tok = store_hits[0]
            cap.token, cap.where = tok, k
            cap.target = TargetRequest(
                method="GET", url=driver.current_url,
                headers={"Authorization": f"Bearer {tok}"},
                cookies=current_cookies, token=tok,
                token_where="Authorization: Bearer (from localStorage)")
        elif cookie_jwts:
            name, tok = cookie_jwts[0]
            cap.token, cap.where = tok, f"cookie {name}"
            cap.target = TargetRequest(
                method="GET", url=driver.current_url, headers={},
                cookies=current_cookies, token=tok, token_where=f"cookie {name}")

        if not cap.token:
            cap.notes.append("browser loaded the app but found no JWT in storage, "
                             "cookies, or network requests. If it needs login, pass "
                             "--username/--password (and --login-url if separate).")
        return cap
    finally:
        try:
            driver.quit()
        except Exception:  # noqa: BLE001
            pass
