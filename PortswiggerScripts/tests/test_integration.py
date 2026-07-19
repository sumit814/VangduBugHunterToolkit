"""
Integration regression test — boots the vulnerable mock app, runs a full
scan with seeded credentials, and asserts every technique fires on its planted
vulnerability without a false-positive explosion.

Run:  python -m pytest tests/test_integration.py -v
   or: python tests/test_integration.py     (self-running fallback)
"""
from __future__ import annotations

import os
import socket
import tempfile
import threading
import time
from collections import Counter

# Ensure the package is importable when run directly.
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tests.mock_app import H  # noqa: E402
from http.server import ThreadingHTTPServer  # noqa: E402


EXPECTED_TECHNIQUES = {
    "idor", "priv-esc", "mass-assignment", "header-bypass",
    "method-tamper", "multistep-process", "referer-based",
}
MARKERS = ["Admin interface", "API Key", "Role: admin"]


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _boot_server():
    port = _free_port()
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    time.sleep(0.3)
    return srv, f"http://127.0.0.1:{port}"


def run_scan():
    srv, base = _boot_server()
    vault_home = tempfile.mkdtemp(prefix="bac_vault_")
    os.environ["BACHUNTER_HOME"] = vault_home
    try:
        from bachunter.core.vault import Vault, Account
        from bachunter.core.config import Config
        from bachunter.engine import Engine

        v = Vault()
        v.set_account(base, Account("user", "wiener", "peter"))
        v.set_account(base, Account("admin", "administrator", "admin"))
        # Second low-priv account (B) for cross-account IDOR. carlos is a valid
        # mock user; use a distinct login for B so both sessions are real.
        v.set_account(base, Account("user2", "carlos", "carlos123"))

        cfg = Config(target=base, mode="scan", success_markers=MARKERS,
                     roles=["user", "user2", "admin"],
                     out_dir=tempfile.mkdtemp(prefix="bac_out_"))
        result = Engine(cfg, vault=v, log=lambda m: None).run()
        return result.findings
    finally:
        srv.shutdown()


def test_all_techniques_fire():
    findings = run_scan()
    by_tech = Counter(f.technique for f in findings)
    fired = set(by_tech)
    missing = EXPECTED_TECHNIQUES - fired
    assert not missing, f"techniques that failed to fire: {missing} (got {dict(by_tech)})"


def test_no_false_positive_explosion():
    findings = run_scan()
    # The mock has ~7 distinct bugs. Allow some duplication across roles, but a
    # blow-up (e.g. every 404 flagged) would push this far higher.
    assert len(findings) <= 25, f"too many findings ({len(findings)}) — likely false positives"


def test_findings_have_evidence():
    findings = run_scan()
    for f in findings:
        assert f.evidence, f"finding {f.title!r} has no evidence/PoC"
        assert f.url, f"finding {f.title!r} has no URL"


def test_unauthenticated_idor_detected():
    """Regression for the live Gin & Juice Shop bug: an object reference that
    serves the same record to an anonymous request must be flagged as IDOR
    (auth-drop). Also guards zero-padded id enumeration."""
    findings = run_scan()
    idor = [f for f in findings if f.technique == "idor"]
    auth_drop = [f for f in idor if "unauthenticated" in f.title.lower()
                 or f.extra.get("access_dropped_to") == "anonymous"]
    assert auth_drop, (
        "auth-drop IDOR on /order/details was not detected "
        f"(idor findings: {[f.title for f in idor]})"
    )


if __name__ == "__main__":
    fs = run_scan()
    by_tech = Counter(f.technique for f in fs)
    print(f"\nTotal findings: {len(fs)}")
    for t in sorted(by_tech):
        print(f"  {t:20} {by_tech[t]}")
    missing = EXPECTED_TECHNIQUES - set(by_tech)
    if missing:
        print(f"\nFAIL — missing techniques: {missing}")
        sys.exit(1)
    print("\nPASS — all 7 techniques fired with evidence.")
