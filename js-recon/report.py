#!/usr/bin/env python3
"""report.py — turn a SecretCrawler v3 output dir into a professional HTML
dashboard + findings.json with severity scoring.

Usage:  report.py <recon_output_dir>   (defaults to cwd)
Writes: <dir>/report.html  and  <dir>/findings.json
"""
from __future__ import annotations

import html
import json
import os
import sys
from datetime import datetime, timezone

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_COLOR = {"critical": "#e5484d", "high": "#f76808", "medium": "#f5d90a",
             "low": "#3e63dd", "info": "#8b8d98"}


def rd(path: str) -> list[str]:
    try:
        return [l.rstrip("\n") for l in open(path, errors="ignore") if l.strip()]
    except Exception:
        return []


def collect(d: str) -> list[dict]:
    """Aggregate findings from all output files into scored records."""
    F: list[dict] = []

    def add(sev, cat, title, items, note=""):
        items = [i for i in items if i]
        if items:
            F.append({"severity": sev, "category": cat, "title": title,
                      "count": len(items), "items": items[:200], "note": note})

    # deep-engine structured secrets (highest signal)
    dj = os.path.join(d, "deep", "findings.json")
    if os.path.exists(dj):
        try:
            data = json.load(open(dj))
            by_sev: dict[str, list[str]] = {}
            for s in data.get("secrets", []):
                by_sev.setdefault(s["severity"], []).append(
                    f"{s['type']}: {s['match']}  [{s['source']}]"
                    + (f"  — {s['note']}" if s.get("note") else ""))
            for sev, its in by_sev.items():
                add(sev, "Secrets (deep)", f"{sev.title()} secrets in JS/source-maps", its)
        except Exception:
            pass

    # verified secrets from trufflehog = critical
    add("critical", "Secrets", "TruffleHog VERIFIED live secrets",
        rd(os.path.join(d, "secrets_trufflehog_verified.txt")))
    # validated API keys = critical
    add("critical", "Keys", "Live-validated API keys", rd(os.path.join(d, "keys_validated.txt")))
    # source maps recovered = high (full source disclosure)
    smap = os.path.join(d, "js_src")
    if os.path.isdir(smap) and os.listdir(smap):
        srcs = []
        for root, _, files in os.walk(smap):
            for fn in files:
                srcs.append(os.path.relpath(os.path.join(root, fn), d))
        add("high", "Source Disclosure", "Source maps unpacked (original source recovered)", srcs)
    # JWTs found = medium (feed jwt-forge)
    add("medium", "JWT", "JWTs discovered (analyse with jwt-forge)", rd(os.path.join(d, "jwt_found.txt")))
    # DOM XSS candidates
    add("medium", "DOM XSS", "DOM source→sink candidates (needs manual verify)",
        rd(os.path.join(d, "deep", "dom_flows.txt")) or rd(os.path.join(d, "dom_sinks.txt")))
    # JS-mined live endpoints
    add("info", "Attack Surface", "Live endpoints mined from JS", rd(os.path.join(d, "endpoints_live.txt")))
    # GraphQL
    add("medium", "GraphQL", "GraphQL endpoints (test introspection)", rd(os.path.join(d, "deep", "graphql.txt")))
    # takeover / cors / dast / xss / nuclei
    add("high", "Takeover", "Subdomain takeover candidates", rd(os.path.join(d, "takeover_subzy.txt")))
    add("medium", "CORS", "CORS misconfig", rd(os.path.join(d, "cors_corsy.txt")))
    add("high", "XSS", "Reflected XSS (dalfox)", rd(os.path.join(d, "xss_dalfox.txt")))
    add("high", "DAST", "nuclei DAST param fuzzing", rd(os.path.join(d, "nuclei_dast.txt")))
    add("info", "Nuclei", "nuclei full scan (crit/high/med)", rd(os.path.join(d, "nuclei_full.txt")))
    # generic aggregated secrets (lower confidence, may overlap)
    add("low", "Secrets", "Other secret-like strings (review)", rd(os.path.join(d, "secrets_ALL.txt")))

    F.sort(key=lambda x: SEV_ORDER.index(x["severity"]))
    return F


def render(d: str, findings: list[dict]) -> str:
    counts = {s: 0 for s in SEV_ORDER}
    for f in findings:
        counts[f["severity"]] += f["count"]
    target = os.path.basename(os.path.abspath(d)).replace("_recon", "")
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    chips = "".join(
        f'<span class="chip" style="background:{SEV_COLOR[s]}22;border:1px solid {SEV_COLOR[s]};'
        f'color:{SEV_COLOR[s]}">{s.upper()}: {counts[s]}</span>'
        for s in SEV_ORDER)

    cards = []
    for f in findings:
        c = SEV_COLOR[f["severity"]]
        items = "\n".join(f'<li>{html.escape(str(i))}</li>' for i in f["items"])
        more = f'<div class="more">… {f["count"] - len(f["items"])} more (see raw files)</div>' if f["count"] > len(f["items"]) else ""
        note = f'<div class="note">{html.escape(f["note"])}</div>' if f.get("note") else ""
        cards.append(f'''
        <div class="card" style="border-left:4px solid {c}">
          <div class="card-h">
            <span class="sev" style="background:{c}">{f["severity"].upper()}</span>
            <span class="cat">{html.escape(f["category"])}</span>
            <span class="title">{html.escape(f["title"])}</span>
            <span class="cnt">{f["count"]}</span>
          </div>
          {note}
          <ul>{items}</ul>{more}
        </div>''')

    return f'''<!doctype html><html><head><meta charset="utf-8">
<title>SecretCrawler — {html.escape(target)}</title>
<style>
 body{{background:#0d0f14;color:#e6e8eb;font:14px/1.5 ui-monospace,Menlo,monospace;margin:0;padding:24px}}
 h1{{font-size:20px;margin:0 0 4px}} .sub{{color:#8b8d98;margin-bottom:16px}}
 .chips{{margin:12px 0 24px}} .chip{{padding:4px 10px;border-radius:14px;margin-right:8px;font-weight:700;font-size:12px}}
 .card{{background:#161922;border-radius:8px;padding:14px 16px;margin:12px 0}}
 .card-h{{display:flex;align-items:center;gap:10px;flex-wrap:wrap}}
 .sev{{color:#000;font-weight:800;font-size:11px;padding:2px 8px;border-radius:4px}}
 .cat{{color:#8b8d98;font-size:12px;text-transform:uppercase}}
 .title{{font-weight:600;flex:1}} .cnt{{color:#8b8d98}}
 ul{{margin:8px 0 0;padding-left:18px;max-height:340px;overflow:auto}}
 li{{word-break:break-all;color:#c8ccd4}} .more{{color:#8b8d98;font-size:12px;margin-top:6px}}
 .note{{color:#f5d90a;font-size:12px;margin:6px 0}}
 footer{{color:#8b8d98;margin-top:24px;font-size:12px}}
</style></head><body>
 <h1>🕷️ SecretCrawler v3 — {html.escape(target)}</h1>
 <div class="sub">Generated {ts} · {len(findings)} finding groups</div>
 <div class="chips">{chips}</div>
 {''.join(cards) if cards else '<div class="card">No findings collected.</div>'}
 <footer>Automated recon output — verify every finding manually before reporting. @VangduSec</footer>
</body></html>'''


def main() -> int:
    d = sys.argv[1] if len(sys.argv) > 1 else "."
    findings = collect(d)
    open(os.path.join(d, "report.html"), "w").write(render(d, findings))
    json.dump({"generated": datetime.now(timezone.utc).isoformat(), "findings": findings},
              open(os.path.join(d, "findings.json"), "w"), indent=2)
    tot = sum(f["count"] for f in findings)
    crit = sum(f["count"] for f in findings if f["severity"] == "critical")
    print(f"report.html written — {tot} items across {len(findings)} groups ({crit} critical)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
