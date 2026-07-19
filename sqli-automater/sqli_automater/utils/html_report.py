"""HTML report generator with evidence — produces a self-contained .html file."""

import html
import json
from datetime import datetime
from typing import Dict, List, Optional


def generate_html_report(scan_results: Dict, output_path: str) -> str:
    """
    Generate a self-contained HTML report from scan results dict.

    scan_results keys:
        url, method, waf_detected, dbms_detected, findings (list),
        extraction (ExtractionResult or dict), requests_made, scan_time
    """
    findings    = scan_results.get('findings', []) or []
    extraction  = scan_results.get('extraction') or {}
    url         = scan_results.get('url', '')
    dbms        = scan_results.get('dbms_detected', 'Unknown')
    waf         = scan_results.get('waf_detected') or 'None detected'
    reqs        = scan_results.get('requests_made', 0)
    scan_time   = scan_results.get('scan_time', datetime.now().isoformat())
    severity    = _calc_severity(findings)

    vuln_rows   = _build_vuln_table(findings)
    db_section  = _build_extraction_section(extraction)
    sev_badge   = _severity_badge(severity)

    report = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SQLi Automater Report — {html.escape(url)}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:'Segoe UI',system-ui,sans-serif;background:#0d1117;color:#c9d1d9;line-height:1.6}}
  header{{background:#161b22;border-bottom:1px solid #30363d;padding:24px 40px;display:flex;align-items:center;gap:16px}}
  header h1{{font-size:1.4rem;color:#58a6ff}}
  .badge{{padding:4px 12px;border-radius:9999px;font-size:.75rem;font-weight:700;text-transform:uppercase}}
  .critical{{background:#f851497a;color:#ff7b72}}
  .high{{background:#d29922a0;color:#f0a000}}
  .medium{{background:#1f6feb80;color:#79c0ff}}
  .info{{background:#21262d;color:#8b949e}}
  .none{{background:#238636a0;color:#56d364}}
  main{{max-width:1200px;margin:32px auto;padding:0 24px}}
  .card{{background:#161b22;border:1px solid #30363d;border-radius:8px;margin-bottom:24px;overflow:hidden}}
  .card-header{{background:#1c2128;padding:12px 20px;border-bottom:1px solid #30363d;font-weight:600;color:#58a6ff;font-size:.95rem}}
  .card-body{{padding:20px}}
  .meta-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:12px}}
  .meta-item label{{font-size:.75rem;color:#8b949e;text-transform:uppercase;letter-spacing:.05em}}
  .meta-item span{{display:block;font-size:.9rem;word-break:break-all}}
  table{{width:100%;border-collapse:collapse;font-size:.875rem}}
  th{{background:#21262d;padding:8px 12px;text-align:left;color:#8b949e;font-weight:600;font-size:.75rem;text-transform:uppercase}}
  td{{padding:8px 12px;border-bottom:1px solid #21262d;vertical-align:top}}
  tr:hover td{{background:#1c2128}}
  code{{background:#0d1117;border:1px solid #30363d;padding:2px 6px;border-radius:4px;font-family:monospace;font-size:.82rem;word-break:break-all}}
  pre{{background:#0d1117;border:1px solid #30363d;padding:12px;border-radius:6px;overflow-x:auto;font-size:.8rem;line-height:1.5}}
  .stat-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(140px,1fr));gap:12px}}
  .stat{{background:#21262d;border-radius:6px;padding:16px;text-align:center}}
  .stat-val{{font-size:2rem;font-weight:700;color:#58a6ff}}
  .stat-lbl{{font-size:.75rem;color:#8b949e;margin-top:4px}}
  .empty{{color:#8b949e;font-style:italic;padding:12px 0}}
  details summary{{cursor:pointer;color:#58a6ff;font-size:.85rem;padding:6px 0}}
</style>
</head>
<body>
<header>
  <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="#58a6ff" stroke-width="2">
    <ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4.03 3-9 3S3 13.66 3 12"/>
    <path d="M3 5v14c0 1.66 4.03 3 9 3s9-1.34 9-3V5"/>
  </svg>
  <div>
    <h1>SQLi Automater Report</h1>
    <small style="color:#8b949e">{html.escape(url)}</small>
  </div>
  <div style="margin-left:auto;display:flex;align-items:center;gap:10px">
    {sev_badge}
    <span style="font-size:.8rem;color:#8b949e">{scan_time[:19].replace('T',' ')}</span>
  </div>
</header>

<main>

<!-- Stats row -->
<div class="stat-grid" style="margin-bottom:24px">
  <div class="stat"><div class="stat-val">{len(findings)}</div><div class="stat-lbl">Vulnerabilities</div></div>
  <div class="stat"><div class="stat-val">{html.escape(str(dbms))}</div><div class="stat-lbl">DBMS</div></div>
  <div class="stat"><div class="stat-val">{html.escape(str(waf))}</div><div class="stat-lbl">WAF</div></div>
  <div class="stat"><div class="stat-val">{reqs}</div><div class="stat-lbl">Requests Sent</div></div>
</div>

<!-- Scan meta -->
<div class="card">
  <div class="card-header">Scan Details</div>
  <div class="card-body">
    <div class="meta-grid">
      <div class="meta-item"><label>Target URL</label><span><code>{html.escape(url)}</code></span></div>
      <div class="meta-item"><label>Method</label><span>{html.escape(str(scan_results.get('method','GET')))}</span></div>
      <div class="meta-item"><label>DBMS</label><span>{html.escape(str(dbms))}</span></div>
      <div class="meta-item"><label>WAF</label><span>{html.escape(str(waf))}</span></div>
      <div class="meta-item"><label>Scan Time</label><span>{html.escape(str(scan_time))}</span></div>
      <div class="meta-item"><label>Total Requests</label><span>{reqs}</span></div>
    </div>
  </div>
</div>

<!-- Vulnerabilities -->
<div class="card">
  <div class="card-header">Vulnerabilities Found ({len(findings)})</div>
  <div class="card-body">
    {'<p class="empty">No vulnerabilities found.</p>' if not findings else f"""
    <table>
      <thead><tr><th>#</th><th>Parameter</th><th>Technique</th><th>DBMS</th><th>Confidence</th><th>Payload</th></tr></thead>
      <tbody>{vuln_rows}</tbody>
    </table>"""}
  </div>
</div>

<!-- Extraction results -->
{db_section}

<!-- Raw findings JSON -->
<div class="card">
  <div class="card-header">Raw Findings (JSON)</div>
  <div class="card-body">
    <details>
      <summary>Expand JSON</summary>
      <pre>{html.escape(json.dumps(scan_results, indent=2, default=str))}</pre>
    </details>
  </div>
</div>

</main>
<footer style="text-align:center;padding:24px;color:#8b949e;font-size:.75rem;border-top:1px solid #21262d;margin-top:40px">
  SQLi Automater &mdash; For authorized security testing only
</footer>
</body>
</html>"""

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(report)

    return output_path


# ── helpers ────────────────────────────────────────────────────────────────────

def _calc_severity(findings: List) -> str:
    if not findings:
        return 'none'
    types = [str(f.get('technique', f.get('type', ''))).lower() for f in findings]
    if any(t in ('union-based', 'error-based', 'stacked queries', 'oob') for t in types):
        return 'critical'
    if any(t in ('boolean-based blind', 'time-based blind') for t in types):
        return 'high'
    return 'medium'


def _severity_badge(sev: str) -> str:
    label = {'critical': 'CRITICAL', 'high': 'HIGH', 'medium': 'MEDIUM',
             'info': 'INFO', 'none': 'CLEAN'}.get(sev, sev.upper())
    return f'<span class="badge {sev}">{label}</span>'


def _build_vuln_table(findings: List[Dict]) -> str:
    rows = []
    for i, f in enumerate(findings, 1):
        param    = html.escape(str(f.get('parameter', f.get('injection_point', '-'))))
        tech     = html.escape(str(f.get('technique', f.get('type', '-'))))
        dbms     = html.escape(str(f.get('dbms', '-') or '-'))
        conf     = f.get('confidence', 0)
        conf_pct = f"{conf*100:.0f}%" if isinstance(conf, float) else str(conf)
        payload  = html.escape(str(f.get('payload', '-'))[:200])
        rows.append(
            f"<tr><td>{i}</td><td><code>{param}</code></td><td>{tech}</td>"
            f"<td>{dbms}</td><td>{conf_pct}</td><td><code>{payload}</code></td></tr>"
        )
    return ''.join(rows)


def _build_extraction_section(extraction) -> str:
    if not extraction:
        return ''

    # Handle both ExtractionResult object and plain dict
    if hasattr(extraction, '__dict__'):
        extraction = extraction.__dict__

    databases = extraction.get('databases', [])
    tables    = extraction.get('tables', {})
    columns   = extraction.get('columns', {})
    rows_data = extraction.get('rows', {})

    if not databases and not tables:
        return ''

    db_html = ''
    for db in databases:
        tbls = tables.get(db, [])
        tbl_html = ''
        for tbl in tbls:
            key = f"{db}.{tbl}"
            cols = columns.get(key, [])
            rows = rows_data.get(key, [])

            # Build data table
            data_table = ''
            if cols:
                header = ''.join(f'<th>{html.escape(c)}</th>' for c in cols)
                body = ''
                for row in rows[:50]:  # cap at 50 rows in report
                    cells = ''.join(f'<td>{html.escape(str(v))}</td>' for v in row)
                    body += f'<tr>{cells}</tr>'
                if rows:
                    data_table = f"""
                    <details style="margin-top:8px">
                      <summary>{len(rows)} rows</summary>
                      <div style="overflow-x:auto;margin-top:8px">
                        <table><thead><tr>{header}</tr></thead><tbody>{body}</tbody></table>
                      </div>
                    </details>"""

            cols_str = ', '.join(html.escape(c) for c in cols[:20])
            tbl_html += f"""
            <div style="margin:8px 0 16px;padding:12px;background:#0d1117;border-radius:6px;border:1px solid #21262d">
              <strong style="color:#58a6ff">{html.escape(tbl)}</strong>
              <span style="color:#8b949e;font-size:.8rem;margin-left:8px">({len(cols)} columns)</span>
              {f'<div style="font-size:.8rem;margin-top:4px;color:#8b949e">Columns: <code>{cols_str}</code></div>' if cols else ''}
              {data_table}
            </div>"""

        db_html += f"""
        <div style="margin-bottom:20px">
          <h3 style="color:#f0a000;font-size:.95rem;margin-bottom:8px">
            📦 {html.escape(db)} ({len(tbls)} tables)
          </h3>
          {tbl_html or '<p class="empty">No tables found.</p>'}
        </div>"""

    return f"""
<div class="card">
  <div class="card-header">Extracted Data ({len(databases)} database(s))</div>
  <div class="card-body">{db_html}</div>
</div>"""
