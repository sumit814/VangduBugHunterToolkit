"""
Reporting — dedupe + rank findings, then emit machine-readable JSON and a
self-contained HTML report with copy-pasteable PoCs.
"""
from __future__ import annotations

import html
import json
import time
from pathlib import Path
from typing import Iterable

from ..core.models import Finding, Severity, Confidence


_SEV_COLOR = {
    "Critical": "#b3144b", "High": "#d9480f", "Medium": "#e8590c",
    "Low": "#2b8a3e", "Info": "#1971c2",
}
_CONF_COLOR = {"Certain": "#2b8a3e", "Firm": "#e8590c", "Tentative": "#868e96"}


def dedupe_and_rank(findings: Iterable[Finding]) -> list[Finding]:
    """Collapse duplicates (same technique+path+title), keeping the highest
    confidence instance, then sort by (severity, confidence) descending."""
    best: dict[str, Finding] = {}
    for f in findings:
        k = f.dedupe_key()
        cur = best.get(k)
        if cur is None or (f.confidence, f.severity) > (cur.confidence, cur.severity):
            best[k] = f
    ranked = sorted(
        best.values(),
        key=lambda f: (int(f.severity), int(f.confidence)),
        reverse=True,
    )
    return ranked


def _summary(findings: list[Finding]) -> dict:
    by_sev: dict[str, int] = {}
    by_conf: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity.label()] = by_sev.get(f.severity.label(), 0) + 1
        by_conf[f.confidence.label()] = by_conf.get(f.confidence.label(), 0) + 1
    return {"total": len(findings), "by_severity": by_sev, "by_confidence": by_conf}


def write_json(findings: list[Finding], target: str, out_dir: str) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / "bac_report.json"
    payload = {
        "tool": "bachunter",
        "target": target,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "summary": _summary(findings),
        "findings": [f.to_dict() for f in findings],
    }
    path.write_text(json.dumps(payload, indent=2))
    return path


def _evidence_html(f: Finding) -> str:
    blocks = []
    for ex in f.evidence:
        req_line = f"{ex.method} {ex.url}  ->  {ex.status}"
        if ex.error:
            req_line += f"  [ERROR: {ex.error}]"
        body_preview = (ex.body or "")[:1200]
        blocks.append(
            "<div class='ev'>"
            f"<div class='evhead'>{html.escape(req_line)} "
            f"<span class='role'>{html.escape(ex.role or '?')}</span></div>"
            f"<pre class='curl'>{html.escape(ex.as_curl())}</pre>"
            f"<details><summary>response body ({ex.length} bytes)</summary>"
            f"<pre>{html.escape(body_preview)}</pre></details>"
            "</div>"
        )
    return "".join(blocks)


def write_html(findings: list[Finding], target: str, out_dir: str) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / "bac_report.html"
    summ = _summary(findings)

    cards = []
    for i, f in enumerate(findings, 1):
        sev, conf = f.severity.label(), f.confidence.label()
        cards.append(f"""
        <div class="card">
          <div class="cardhead">
            <span class="num">#{i}</span>
            <span class="badge" style="background:{_SEV_COLOR.get(sev,'#555')}">{sev}</span>
            <span class="badge" style="background:{_CONF_COLOR.get(conf,'#555')}">{conf}</span>
            <span class="tech">{html.escape(f.technique)}</span>
            <span class="title">{html.escape(f.title)}</span>
          </div>
          <div class="url">{html.escape(f.url)}</div>
          <p class="detail">{html.escape(f.detail)}</p>
          {f"<p class='rem'><b>Fix:</b> {html.escape(f.remediation)}</p>" if f.remediation else ""}
          {f"<p class='extra'>{html.escape(json.dumps(f.extra))}</p>" if f.extra else ""}
          <div class="evidence">{_evidence_html(f)}</div>
        </div>""")

    sev_chips = " ".join(
        f"<span class='chip' style='background:{_SEV_COLOR.get(k,'#555')}'>{k}: {v}</span>"
        for k, v in summ["by_severity"].items()
    ) or "<span class='chip'>no findings</span>"

    doc = f"""<!doctype html><html><head><meta charset="utf-8">
<title>BAC Report — {html.escape(target)}</title>
<style>
 body{{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0d1117;color:#e6edf3;margin:0;padding:24px}}
 h1{{font-size:20px}} .meta{{color:#8b949e;font-size:13px;margin-bottom:16px}}
 .chip,.badge{{display:inline-block;padding:2px 8px;border-radius:10px;color:#fff;font-size:12px;margin-right:6px}}
 .card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:14px;margin:12px 0}}
 .cardhead{{display:flex;align-items:center;gap:8px;flex-wrap:wrap}}
 .num{{color:#8b949e;font-weight:bold}} .tech{{color:#58a6ff;font-size:12px}}
 .title{{font-weight:600}} .url{{font-family:monospace;color:#7ee787;margin:6px 0;word-break:break-all}}
 .detail{{color:#c9d1d9;font-size:14px}} .rem{{color:#ffa657;font-size:13px}}
 .extra{{color:#8b949e;font-size:12px;font-family:monospace}}
 .ev{{border-left:3px solid #30363d;padding-left:10px;margin:8px 0}}
 .evhead{{font-family:monospace;font-size:12px;color:#d2a8ff}} .role{{color:#f0883e}}
 pre{{background:#0d1117;border:1px solid #21262d;border-radius:6px;padding:8px;overflow:auto;font-size:12px}}
 .curl{{color:#79c0ff}} summary{{cursor:pointer;color:#8b949e;font-size:12px}}
</style></head><body>
 <h1>🔓 bachunter — Broken Access Control Report</h1>
 <div class="meta">Target: <b>{html.escape(target)}</b> &nbsp;|&nbsp; Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}
   &nbsp;|&nbsp; Findings: <b>{summ['total']}</b></div>
 <div>{sev_chips}</div>
 {''.join(cards) if cards else "<p>No access-control issues detected. (Absence of findings is not proof of security — review manually.)</p>"}
</body></html>"""
    path.write_text(doc)
    return path


def emit(findings: Iterable[Finding], target: str, out_dir: str) -> dict:
    ranked = dedupe_and_rank(findings)
    jp = write_json(ranked, target, out_dir)
    hp = write_html(ranked, target, out_dir)
    return {"json": str(jp), "html": str(hp), "count": len(ranked), "findings": ranked}
