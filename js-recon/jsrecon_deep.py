#!/usr/bin/env python3
"""jsrecon_deep — the deep JS-analysis engine behind SecretCrawler v3.

Does the things bash can't do well:
  * source-map discovery (trailer comment, inline data: URI, .map probe, X-SourceMap)
  * webpack runtime parsing -> enumerate ALL lazy/dynamic chunk URLs
  * secret scanning with a large ruleset + public-key suppression + placeholder + entropy
  * endpoint / GraphQL mining
  * DOM XSS source->sink candidate flagging

Usage:
  jsrecon_deep.py --js-list live_js.txt --outdir OUT [--scope REGEX] [--insecure]
Outputs (in OUT/):
  discovered_chunks.txt   extra JS chunk URLs found via webpack runtime
  sourcemaps.txt          source-map URLs discovered (feed sourcemapper)
  inline_sources/         original sources recovered from inline/data-URI maps
  secrets.jsonl           one JSON finding per line (with severity + confidence)
  endpoints.txt           mined endpoints/URLs
  graphql.txt             GraphQL endpoint hints
  dom_flows.txt           source->sink DOM XSS candidates
  findings.json           aggregated structured result
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import os
import re
import sys
from urllib.parse import urljoin, urlsplit

try:
    import httpx
    _CLIENT_KW = dict(timeout=15, follow_redirects=True,
                      headers={"User-Agent": "Mozilla/5.0 jsrecon-deep"})
except Exception:  # pragma: no cover
    httpx = None


# ─────────────────────────────────────────────────────────────────────────────
# secret ruleset  (name, regex, severity, public_by_design)
# ─────────────────────────────────────────────────────────────────────────────
SECRET_RULES: list[tuple[str, str, str, bool]] = [
    ("aws_access_key",   r"(?:A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}", "critical", False),
    ("aws_secret",       r"(?i)aws.{0,20}['\"]([0-9a-zA-Z/+]{40})['\"]", "critical", False),
    ("aws_mws",          r"amzn\.mws\.[0-9a-f-]{36}", "high", False),
    ("s3_bucket",        r"[a-z0-9.-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|s3://[a-z0-9._-]{3,}", "info", False),
    ("gcp_api_key",      r"AIza[0-9A-Za-z\-_]{35}", "medium", True),
    ("gcp_oauth_client", r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com", "low", True),
    ("gcp_oauth_token",  r"ya29\.[0-9A-Za-z\-_]{20,}", "high", False),
    ("gcp_service_acct", r"\"type\"\s*:\s*\"service_account\"", "critical", False),
    ("firebase_db",      r"[a-z0-9.-]+\.firebaseio\.com|[a-z0-9-]+\.firebaseapp\.com", "info", True),
    ("firebase_fcm",     r"AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}", "high", False),
    ("stripe_live_sk",   r"sk_live_[0-9a-zA-Z]{24}", "critical", False),
    ("stripe_restricted",r"rk_live_[0-9a-zA-Z]{24}", "high", False),
    ("stripe_pub",       r"pk_live_[0-9a-zA-Z]{24}", "info", True),
    ("twilio_sid",       r"AC[0-9a-fA-F]{32}", "medium", False),
    ("twilio_key",       r"SK[0-9a-fA-F]{32}", "high", False),
    ("sendgrid",         r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}", "critical", False),
    ("mailgun",          r"key-[0-9a-zA-Z]{32}", "high", False),
    ("mailchimp",        r"[0-9a-f]{32}-us[0-9]{1,2}", "high", False),
    ("square_access",    r"sq0atp-[0-9A-Za-z\-_]{22}", "high", False),
    ("square_oauth",     r"sq0csp-[0-9A-Za-z\-_]{43}", "high", False),
    ("braintree_prod",   r"access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}", "critical", False),
    ("github_pat",       r"ghp_[0-9A-Za-z]{36}", "critical", False),
    ("github_fine",      r"github_pat_[0-9A-Za-z_]{82}", "critical", False),
    ("github_oauth",     r"gh[ousr]_[0-9A-Za-z]{36}", "high", False),
    ("gitlab_pat",       r"glpat-[0-9A-Za-z\-_]{20}", "critical", False),
    ("slack_token",      r"xox[baprs]-[0-9A-Za-z-]{10,72}", "critical", False),
    ("slack_app",        r"xapp-[0-9]-[A-Z0-9]+-[0-9]+-[0-9a-f]+", "high", False),
    ("slack_webhook",    r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]{8,}/B[A-Za-z0-9_]{8,}/[A-Za-z0-9_]{24}", "high", False),
    ("algolia_admin",    r"(?i)algolia.{0,20}['\"]([a-z0-9]{32})['\"]", "medium", False),
    ("mapbox_jwt",       r"(?:sk|tk)\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "high", False),
    ("npm_token",        r"npm_[A-Za-z0-9]{36}", "high", False),
    ("openai",           r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}", "critical", False),
    ("anthropic",        r"sk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{80,120}", "critical", False),
    ("jwt",              r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}", "medium", False),
    ("private_key",      r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----", "critical", False),
    ("basic_auth_url",   r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]{1,40}:[^/\s:@]{1,40}@[^\s\"'<>]+", "high", False),
    ("bearer_hardcoded", r"(?i)authorization['\"]?\s*[:=]\s*['\"]?bearer\s+[A-Za-z0-9._\-]{20,}", "high", False),
    ("recaptcha_secret", r"6L[0-9A-Za-z_-]{38}", "low", True),
    # scheme REQUIRED: bare `x.internal` / `a.b.internal` in minified JS are just
    # property chains (noise). A real internal host is referenced as a URL.
    ("internal_host",    r"(?i)https?://(?:[a-z0-9-]+\.)+(?:internal|corp|intranet|local)\b(?::\d+)?|https?://(?:10|127|192\.168|172\.(?:1[6-9]|2[0-9]|3[01]))\.[0-9]", "low", False),
]

# JS files that are framework/vendor bundles — their DOM "sinks" are library
# internals (React/Next reconciler etc.), pure noise. Only flag DOM flows in
# app-specific chunks.
FRAMEWORK_RE = re.compile(
    r"(?i)(framework|polyfills?|webpack|runtime|vendors?|chunk-vendors|"
    r"react-dom|react\.|next[/-]|_buildManifest|_ssgManifest|jquery|lodash|"
    r"core-js|regenerator|commons?|main-[0-9a-f]{8,})", )

# obvious non-secrets — suppress
PLACEHOLDER_RE = re.compile(
    r"(?i)(example|xxxx+|your[_-]?(api|key|token)|placeholder|dummy|sample|test[_-]|"
    r"AKIAIOSFODNN7EXAMPLE|1234567890|abcdef|foo|bar|changeme|<[a-z_]+>|\$\{)")

GRAPHQL_RE = re.compile(r"/graphql\w*|/graphiql|/v\d/graphql|__schema|persistedQuery|apollo", re.I)
ENDPOINT_RE = re.compile(r"""['"](/[A-Za-z0-9_][A-Za-z0-9_./\-]{1,80}|https?://[A-Za-z0-9_.\-]+/[A-Za-z0-9_./\-]{0,80})['"]""")
_BADEXT = re.compile(r"\.(png|jpe?g|gif|svg|css|woff2?|ttf|ico|map|scss|less)(\?|$)", re.I)

DOM_SOURCES = ["location.hash", "location.search", "location.href", "location.pathname",
               "document.URL", "document.documentURI", "document.referrer", "window.name",
               "history.state", "postMessage", "localStorage", "sessionStorage", "document.cookie"]
DOM_SINKS = ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "document.writeln",
             "eval(", "Function(", "setTimeout(", "setInterval(", "dangerouslySetInnerHTML",
             "v-html", "bypassSecurityTrust", "$(", ".html(", ".append(", "srcdoc",
             "location.assign", "location.replace", "location.href", "window.open"]


# ─────────────────────────────────────────────────────────────────────────────
def entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


def fetch(client, url: str) -> str | None:
    try:
        r = client.get(url)
        if r.status_code == 200 and len(r.text) < 8_000_000:
            return r.text
    except Exception:
        return None
    return None


# ── source map discovery ─────────────────────────────────────────────────────
def find_sourcemaps(js_url: str, js: str, outdir: str) -> tuple[list[str], list[str]]:
    """Return (external_map_urls, recovered_inline_source_texts)."""
    maps: list[str] = []
    inline_sources: list[str] = []
    for m in re.finditer(r"(?://[#@]|/\*[#@])\s*sourceMappingURL=([^\s*]+)", js):
        ref = m.group(1).strip()
        if ref.startswith("data:"):
            inline_sources += _unpack_inline_map(ref, js_url, outdir)
        else:
            maps.append(urljoin(js_url, ref))
    maps.append(js_url + ".map")  # deleted-but-present
    return list(dict.fromkeys(maps)), inline_sources


def strip_inline_maps(js: str) -> str:
    """Remove data: sourceMappingURL blobs before scanning, so their base64
    payload doesn't create false secret matches."""
    return re.sub(r"(?://[#@]|/\*[#@])\s*sourceMappingURL=data:[^\s*]+", "", js)


def _unpack_inline_map(data_uri: str, js_url: str, outdir: str) -> list[str]:
    """Decode an inline map; return recovered source texts (so we can scan them)."""
    try:
        b64 = data_uri.split(",", 1)[1]
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
        doc = json.loads(raw)
        _write_map_sources(doc, js_url, outdir)
        return [c for c in (doc.get("sourcesContent") or []) if c]
    except Exception:
        return []


def _write_map_sources(doc: dict, js_url: str, outdir: str) -> int:
    srcs = doc.get("sources") or []
    contents = doc.get("sourcesContent") or []
    n = 0
    base = os.path.join(outdir, "inline_sources",
                        re.sub(r"[^A-Za-z0-9_.-]", "_", urlsplit(js_url).path)[-60:] or "map")
    for i, name in enumerate(srcs):
        if i < len(contents) and contents[i]:
            safe = re.sub(r"[^A-Za-z0-9_./-]", "_", name).lstrip("./")
            path = os.path.join(base, safe)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            try:
                with open(path, "w", errors="ignore") as f:
                    f.write(contents[i])
                n += 1
            except Exception:
                pass
    return n


# ── webpack chunk enumeration ────────────────────────────────────────────────
def enumerate_chunks(js_url: str, js: str) -> list[str]:
    """Reconstruct lazy/dynamic chunk URLs from the webpack runtime."""
    chunks: set[str] = set()
    origin = f"{urlsplit(js_url).scheme}://{urlsplit(js_url).netloc}"
    # publicPath
    pp = re.search(r"__webpack_require__\.p\s*=\s*[\"']([^\"']*)[\"']", js)
    public = pp.group(1) if pp else os.path.dirname(urlsplit(js_url).path) + "/"
    base = urljoin(origin + "/", public)
    # id -> contenthash maps (there can be several: js + css)
    hashmaps = re.findall(r"\{((?:\s*\"?\d+\"?\s*:\s*\"[0-9a-f]{4,32}\"\s*,?){2,})\}", js)
    pairs: dict[str, str] = {}
    for hm in hashmaps:
        for cid, h in re.findall(r"\"?(\d+)\"?\s*:\s*\"([0-9a-f]{4,32})\"", hm):
            pairs.setdefault(cid, h)
    # id -> name map (optional)
    namemap = {}
    nm = re.findall(r"\{((?:\s*\"?\d+\"?\s*:\s*\"[A-Za-z0-9_.-]+\"\s*,?){2,})\}", js)
    for block in nm:
        for cid, name in re.findall(r"\"?(\d+)\"?\s*:\s*\"([A-Za-z0-9_.-]+)\"", block):
            namemap.setdefault(cid, name)
    # reconstruct common webpack filename shapes
    for cid, h in pairs.items():
        stem = namemap.get(cid, cid)
        for pat in (f"{stem}.{h}.chunk.js", f"{cid}.{h}.chunk.js",
                    f"static/js/{cid}.{h}.chunk.js", f"{stem}.{h}.js", f"{cid}.{h}.js"):
            chunks.add(urljoin(base, pat))
    return sorted(chunks)


# ── scanners ─────────────────────────────────────────────────────────────────
def scan_secrets(text: str, source: str) -> list[dict]:
    out = []
    for name, rx, sev, public in SECRET_RULES:
        for m in re.finditer(rx, text):
            val = m.group(0)
            if PLACEHOLDER_RE.search(val):
                continue
            token = m.group(1) if m.groups() else val
            # entropy gate for generic high-value tokens
            if name in ("aws_secret", "algolia_admin") and entropy(token) < 3.0:
                continue
            conf = "tentative" if public else "firm"
            out.append({"type": name, "severity": sev, "confidence": conf,
                        "match": val[:120], "source": source,
                        "note": "public-by-design key — only impactful if unrestricted" if public else ""})
    return out


def mine_endpoints(text: str) -> tuple[set[str], set[str]]:
    eps, gql = set(), set()
    for m in ENDPOINT_RE.finditer(text):
        v = m.group(1)
        if _BADEXT.search(v):
            continue
        if len(v) > 2:
            eps.add(v)
    for m in GRAPHQL_RE.finditer(text):
        gql.add(m.group(0))
    return eps, gql


def dom_flows(text: str, source: str) -> list[dict]:
    flows = []
    has_src = [s for s in DOM_SOURCES if s in text]
    if not has_src:
        return flows
    for sink in DOM_SINKS:
        if sink in text:
            flows.append({"source_present": has_src[:5], "sink": sink, "file": source})
    return flows


# ── main ─────────────────────────────────────────────────────────────────────
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--js-list", required=True)
    ap.add_argument("--outdir", default=".")
    ap.add_argument("--scope", default="")
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--max", type=int, default=400, help="max JS files to fetch")
    args = ap.parse_args()

    if httpx is None:
        print("httpx required (pip install httpx)", file=sys.stderr)
        return 2
    os.makedirs(args.outdir, exist_ok=True)
    scope = re.compile(args.scope, re.I) if args.scope else None
    client = httpx.Client(verify=not args.insecure, **_CLIENT_KW)

    js_urls = [l.strip() for l in open(args.js_list) if l.strip()][: args.max]
    secrets, endpoints, graphql, sinks = [], set(), set(), []
    chunks, smaps = set(), set()

    from concurrent.futures import ThreadPoolExecutor

    def analyse(url: str, body: str) -> None:
        map_urls, inline_srcs = find_sourcemaps(url, body, args.outdir)
        for mp in map_urls:
            smaps.add(mp)
        clean = strip_inline_maps(body)
        secrets.extend(scan_secrets(clean, url))
        for i, src in enumerate(inline_srcs):
            secrets.extend(scan_secrets(src, f"{url}[inline-map#{i}]"))
            e2, g2 = mine_endpoints(src); endpoints.update(e2); graphql.update(g2)
        e, g = mine_endpoints(clean); endpoints.update(e); graphql.update(g)
        if not FRAMEWORK_RE.search(os.path.basename(urlsplit(url).path)):
            sinks.extend(dom_flows(clean, url))
        # only ENTRY bundles carry the chunk map — enumerating every chunk explodes
        # the queue with 404 guesses. Restrict to runtime/webpack/main entry files.
        if re.search(r"(webpack|runtime|main[-.]|entry)", os.path.basename(urlsplit(url).path), re.I):
            for ch in enumerate_chunks(url, body):
                if ch not in seen:
                    chunks.add(ch)

    seen: set[str] = set()
    queued: set[str] = set(js_urls)
    queue = list(js_urls)
    fetched = 0
    # concurrent BFS in waves (httpx.Client is safe for concurrent requests)
    while queue and fetched < args.max:
        wave = []
        while queue and len(wave) < 24 and fetched + len(wave) < args.max:
            u = queue.pop(0)
            if u in seen or (scope and not scope.search(u)):
                continue
            seen.add(u); wave.append(u)
        if not wave:
            continue
        with ThreadPoolExecutor(max_workers=12) as ex:
            bodies = list(ex.map(lambda u: (u, fetch(client, u)), wave))
        for url, body in bodies:
            if not body:
                continue
            fetched += 1
            analyse(url, body)
        # queue newly-enumerated chunks once each
        for ch in chunks:
            if ch not in seen and ch not in queued:
                queued.add(ch); queue.append(ch)

    # write outputs
    o = args.outdir
    _wl(os.path.join(o, "discovered_chunks.txt"), sorted(chunks))
    _wl(os.path.join(o, "sourcemaps.txt"), sorted(smaps))
    _wl(os.path.join(o, "endpoints.txt"), sorted(endpoints))
    _wl(os.path.join(o, "graphql.txt"), sorted(graphql))
    with open(os.path.join(o, "secrets.jsonl"), "w") as f:
        for s in secrets:
            f.write(json.dumps(s) + "\n")
    with open(os.path.join(o, "dom_flows.txt"), "w") as f:
        for fl in sinks:
            f.write(f"{fl['sink']:20} <= {','.join(fl['source_present'])}  [{fl['file']}]\n")
    summary = {"js_fetched": fetched, "chunks_found": len(chunks),
               "sourcemaps": len(smaps), "secrets": len(secrets),
               "endpoints": len(endpoints), "graphql": len(graphql), "dom_flows": len(sinks)}
    json.dump({"summary": summary, "secrets": secrets}, open(os.path.join(o, "findings.json"), "w"), indent=2)
    print(json.dumps(summary))
    return 0


def _wl(path, items):
    with open(path, "w") as f:
        f.write("\n".join(items) + ("\n" if items else ""))


if __name__ == "__main__":
    sys.exit(main())
