#!/usr/bin/env python3
"""Self-contained validation harness.

Spins up the local deliberately-vulnerable app (tests/vuln_app.py) in each
vulnerability mode and asserts that jwt-forge detects exactly the right issue
with no false positives. This is the reproducible proof the engine works; the
PortSwigger labs are the same techniques against per-account URLs (see
profiles/portswigger + README).

Run:  python run_all.py
"""
from __future__ import annotations

import base64
import importlib
import json
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from jwt_forge.http_target import from_url          # noqa: E402
from jwt_forge.scanner import scan, ScanOptions      # noqa: E402

WORDLIST = os.path.join(HERE, "wordlists", "jwt.secrets.list")


def _spawn(mode: str, port: int):
    """Run the vuln app in a subprocess so its module-level MODE is set cleanly."""
    env = dict(os.environ, VULN=mode)
    p = subprocess.Popen(
        [sys.executable, "-c",
         f"import sys; sys.path.insert(0,{HERE!r});"
         f"import tests.vuln_app as v; v.serve({port})"],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(1.2)
    return p


def _login_token(port: int) -> str:
    import httpx
    r = httpx.get(f"http://127.0.0.1:{port}/login")
    return r.cookies.get("session")


def check(mode: str, port: int, expect_attack: str, forbid: list[str], opts: ScanOptions):
    p = _spawn(mode, port)
    try:
        tok = _login_token(port)
        target = from_url(f"http://127.0.0.1:{port}/me", cookie=f"session={tok}")
        rep = scan(target, opts)
        names = {f.attack for f in rep.findings}
        ok = expect_attack in names
        no_fp = not (names & set(forbid))
        status = "PASS" if (ok and no_fp) else "FAIL"
        detail = f"found={sorted(names) or '[]'}"
        if not ok:
            detail += f"  (MISSING {expect_attack})"
        if not no_fp:
            detail += f"  (FALSE POSITIVE {sorted(names & set(forbid))})"
        return status, mode, expect_attack, detail
    finally:
        p.terminate()


def check_auto(mode: str, port: int, expect_attack: str, opts):
    """Full autonomous path: only a base URL is given; recon must find the token."""
    import httpx
    from jwt_forge.recon import acquire
    from jwt_forge.scanner import scan
    p = _spawn(mode, port)
    try:
        with httpx.Client(timeout=15, follow_redirects=False) as c:
            acq = acquire(f"http://127.0.0.1:{port}", c)
        if not acq.target:
            return "FAIL", f"auto/{mode}", expect_attack, "recon found no token"
        rep = scan(acq.target, opts)
        names = {f.attack for f in rep.findings}
        status = "PASS" if expect_attack in names else "FAIL"
        return status, f"auto/{mode}", expect_attack, f"acquired via {acq.how}; found={sorted(names) or '[]'}"
    finally:
        p.terminate()


def main() -> int:
    print("jwt-forge — local validation harness\n" + "=" * 50)
    cases = [
        # mode,        port,  expected finding,          must-NOT-appear
        ("unverified", 5101, "unverified-signature",
         ["weak-secret", "algo-confusion"],
         ScanOptions()),
        ("weak",       5102, "weak-secret",
         ["empty-secret", "unverified-signature"],
         ScanOptions(wordlist=WORDLIST)),
        ("confusion",  5103, "algo-confusion",
         ["unverified-signature", "alg-none", "jwk-injection"],
         ScanOptions()),
    ]
    results = []
    for mode, port, expect, forbid, opts in cases:
        results.append(check(mode, port, expect, forbid, opts))

    # autonomous path: only a base URL, recon must acquire the token itself
    results.append(check_auto("unverified", 5111, "unverified-signature", ScanOptions()))
    results.append(check_auto("confusion", 5112, "algo-confusion", ScanOptions()))
    results.append(check_auto("weak", 5113, "weak-secret", ScanOptions(wordlist=WORDLIST)))

    print(f"\n{'RESULT':6}  {'MODE':11}  {'EXPECTED':22}  DETAIL")
    print("-" * 90)
    passed = 0
    for status, mode, expect, detail in results:
        mark = "✅" if status == "PASS" else "❌"
        print(f"{mark} {status:4}  {mode:11}  {expect:22}  {detail}")
        passed += status == "PASS"
    print("-" * 90)
    print(f"{passed}/{len(results)} checks passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
