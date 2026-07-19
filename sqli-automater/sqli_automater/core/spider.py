"""Spider / Crawler — crawl a host, extract all URLs with parameters.

Features:
  - Stays within same domain (no external links)
  - Extracts GET params from URLs
  - Extracts POST params from forms
  - Extracts JSON/API endpoints from JS files
  - Respects rate limiting (configurable delay)
  - Depth-limited crawl
  - Deduplicates URLs
  - One-by-one parameter testing compatible
"""

import re
import time
import threading
from urllib.parse import urlparse, urljoin, parse_qs, urlencode, urlunparse
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field
from collections import deque


@dataclass
class CrawledParam:
    """A single injectable parameter discovered during crawl."""
    url:          str
    method:       str        # GET or POST
    param:        str        # parameter name
    param_value:  str        # original value
    param_type:   str        # url / form / json / header
    form_action:  str = ''
    content_type: str = ''
    source_page:  str = ''

    def __str__(self):
        return f"[{self.method}] {self.param} @ {self.url}"

    def to_target_url(self) -> str:
        """Return full URL with param for GET requests."""
        if self.method == 'GET':
            return self.url
        return self.form_action or self.url


@dataclass
class CrawlResult:
    """Result of a complete crawl."""
    base_url:     str
    pages_visited: int = 0
    params_found: List[CrawledParam] = field(default_factory=list)
    unique_urls:  List[str] = field(default_factory=list)
    errors:       List[str] = field(default_factory=list)
    js_endpoints: List[str] = field(default_factory=list)


class Spider:
    """
    Crawl a host and extract all injectable parameters.

    Usage:
        spider = Spider(base_url, delay=1.0, depth=3)
        result = spider.crawl()
        for param in result.params_found:
            print(param)
    """

    # Extensions to skip
    SKIP_EXTENSIONS = {
        '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp',
        '.css', '.woff', '.woff2', '.ttf', '.eot',
        '.pdf', '.zip', '.tar', '.gz', '.exe', '.dmg',
        '.mp4', '.mp3', '.avi', '.mov', '.wav',
    }

    # Common headers to test as injection points (level >= 3)
    INJECTABLE_HEADERS = ['User-Agent', 'Referer', 'X-Forwarded-For', 'X-Custom-IP']

    def __init__(self, base_url: str,
                 delay: float = 1.0,
                 depth: int = 3,
                 max_pages: int = 100,
                 cookies: str = None,
                 headers: Dict[str, str] = None,
                 proxy: str = None,
                 timeout: int = 10,
                 verbose: int = 1,
                 include_subdomains: bool = False):

        self.base_url          = base_url.rstrip('/')
        self.delay             = max(0.5, delay)   # minimum 0.5s between requests
        self.depth             = depth
        self.max_pages         = max_pages
        self.cookies           = cookies
        self.extra_headers     = headers or {}
        self.proxy             = proxy
        self.timeout           = timeout
        self.verbose           = verbose
        self.include_subdomains = include_subdomains

        parsed = urlparse(base_url)
        self.base_domain = parsed.netloc.lower()
        self.base_scheme = parsed.scheme

        # State
        self._visited:  Set[str]       = set()
        self._queue:    deque          = deque()
        self._params:   List[CrawledParam] = []
        self._lock      = threading.Lock()
        self._session   = None

    # ── Public API ─────────────────────────────────────────────────────────────

    def crawl(self) -> CrawlResult:
        """Start crawling. Returns CrawlResult with all found parameters."""
        import requests
        import urllib3
        urllib3.disable_warnings()

        self._session = requests.Session()
        self._session.verify = False
        self._session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                          'AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,*/*;q=0.9',
            'Accept-Language': 'en-US,en;q=0.5',
        })
        self._session.headers.update(self.extra_headers)

        if self.cookies:
            for item in self.cookies.split(';'):
                item = item.strip()
                if '=' in item:
                    k, v = item.split('=', 1)
                    self._session.cookies.set(k.strip(), v.strip())

        if self.proxy:
            self._session.proxies = {'http': self.proxy, 'https': self.proxy}

        # Start crawl from base URL
        self._queue.append((self.base_url, 0))
        result = CrawlResult(base_url=self.base_url)

        if self.verbose:
            print(f"[spider] Starting crawl: {self.base_url}")
            print(f"[spider] Depth={self.depth} | Max pages={self.max_pages} | Delay={self.delay}s")

        while self._queue and len(self._visited) < self.max_pages:
            url, depth = self._queue.popleft()
            norm_url = self._normalize_url(url)

            if norm_url in self._visited:
                continue
            if not self._is_same_domain(url):
                continue
            if self._should_skip(url):
                continue

            self._visited.add(norm_url)

            if self.verbose >= 2:
                print(f"  [crawl] [{len(self._visited):3d}] {url}")

            # Fetch page
            page_content, status = self._fetch(url)
            if page_content is None:
                continue

            result.pages_visited += 1
            result.unique_urls.append(url)

            # Extract params from this URL itself
            self._extract_url_params(url)

            # Parse HTML for more links and forms
            if depth < self.depth:
                new_urls = self._extract_links(page_content, url)
                for new_url in new_urls:
                    if self._normalize_url(new_url) not in self._visited:
                        self._queue.append((new_url, depth + 1))

            # Extract form params
            self._extract_form_params(page_content, url)

            # Extract JS endpoints
            js_endpoints = self._extract_js_endpoints(page_content, url)
            result.js_endpoints.extend(js_endpoints)

            # Rate limiting
            time.sleep(self.delay)

        result.params_found = self._dedupe_params(self._params)

        if self.verbose:
            print(f"\n[spider] Done! Pages: {result.pages_visited} | "
                  f"Params found: {len(result.params_found)}")

        return result

    # ── URL helpers ────────────────────────────────────────────────────────────

    def _normalize_url(self, url: str) -> str:
        """Normalize URL for deduplication (remove fragment, sort params)."""
        try:
            p = urlparse(url)
            # Remove fragment
            normalized = urlunparse((p.scheme, p.netloc, p.path, p.params, p.query, ''))
            return normalized.lower().rstrip('/')
        except Exception:
            return url.lower()

    def _is_same_domain(self, url: str) -> bool:
        """Check if URL belongs to same domain."""
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            if self.include_subdomains:
                # Allow subdomains of base domain
                base = self.base_domain
                if '.' in base:
                    root = '.' + '.'.join(base.split('.')[-2:])
                    return domain.endswith(root) or domain == base
            return domain == self.base_domain or domain == ''
        except Exception:
            return False

    def _should_skip(self, url: str) -> bool:
        """Check if URL should be skipped."""
        try:
            path = urlparse(url).path.lower()
            ext = '.' + path.rsplit('.', 1)[-1] if '.' in path.split('/')[-1] else ''
            return ext in self.SKIP_EXTENSIONS
        except Exception:
            return False

    # ── Fetch ──────────────────────────────────────────────────────────────────

    def _fetch(self, url: str) -> Tuple[Optional[str], int]:
        """Fetch a URL, return (content, status_code)."""
        try:
            r = self._session.get(url, timeout=self.timeout, allow_redirects=True)
            ct = r.headers.get('Content-Type', '')
            if 'text' in ct or 'html' in ct or 'json' in ct or 'javascript' in ct:
                return r.text, r.status_code
            return '', r.status_code
        except Exception as e:
            if self.verbose >= 2:
                print(f"  [spider] Fetch error {url}: {e}")
            return None, 0

    # ── Link extraction ────────────────────────────────────────────────────────

    def _extract_links(self, html: str, base_url: str) -> List[str]:
        """Extract all links from HTML."""
        links = []
        # href links
        for href in re.findall(r'href=["\']([^"\'#][^"\']*)["\']', html, re.I):
            full = urljoin(base_url, href)
            if self._is_same_domain(full):
                links.append(full)
        # src attributes (for JS files)
        for src in re.findall(r'src=["\']([^"\']*\.js[^"\']*)["\']', html, re.I):
            full = urljoin(base_url, src)
            if self._is_same_domain(full):
                links.append(full)
        # action attributes
        for action in re.findall(r'action=["\']([^"\']*)["\']', html, re.I):
            full = urljoin(base_url, action)
            if self._is_same_domain(full):
                links.append(full)
        return list(set(links))

    # ── URL param extraction ───────────────────────────────────────────────────

    def _extract_url_params(self, url: str):
        """Extract GET parameters from URL."""
        try:
            parsed = urlparse(url)
            if not parsed.query:
                return
            params = parse_qs(parsed.query, keep_blank_values=True)
            for param, values in params.items():
                # Build clean URL with just this param
                self._params.append(CrawledParam(
                    url=url,
                    method='GET',
                    param=param,
                    param_value=values[0] if values else '',
                    param_type='url',
                    source_page=url
                ))
                if self.verbose >= 2:
                    print(f"  [param] GET:{param} @ {url[:70]}")
        except Exception:
            pass

    # ── Form extraction ────────────────────────────────────────────────────────

    def _extract_form_params(self, html: str, page_url: str):
        """Extract form parameters from HTML."""
        # Find all forms
        for form_match in re.finditer(
            r'<form[^>]*>(.*?)</form>', html, re.DOTALL | re.IGNORECASE
        ):
            form_html = form_match.group(0)

            # Get method
            method_match = re.search(r'method=["\']?(\w+)["\']?', form_html, re.I)
            method = method_match.group(1).upper() if method_match else 'GET'

            # Get action
            action_match = re.search(r'action=["\']?([^"\'> ]+)["\']?', form_html, re.I)
            action = action_match.group(1) if action_match else page_url
            full_action = urljoin(page_url, action)

            # Get input fields
            for inp in re.finditer(
                r'<(?:input|textarea|select)[^>]*>', form_html, re.I
            ):
                tag = inp.group(0)
                # Skip non-injectable types
                type_match = re.search(r'type=["\']?(\w+)["\']?', tag, re.I)
                inp_type = type_match.group(1).lower() if type_match else 'text'
                if inp_type in ('submit', 'button', 'image', 'file', 'reset', 'checkbox', 'radio'):
                    continue

                name_match = re.search(r'name=["\']?([^"\'> ]+)["\']?', tag, re.I)
                if not name_match:
                    continue
                name = name_match.group(1)

                value_match = re.search(r'value=["\']?([^"\'> ]*)["\']?', tag, re.I)
                value = value_match.group(1) if value_match else ''

                self._params.append(CrawledParam(
                    url=full_action,
                    method=method,
                    param=name,
                    param_value=value,
                    param_type='form',
                    form_action=full_action,
                    source_page=page_url
                ))
                if self.verbose >= 2:
                    print(f"  [param] {method}:{name} @ {full_action[:70]}")

    # ── JS endpoint extraction ─────────────────────────────────────────────────

    def _extract_js_endpoints(self, content: str, page_url: str) -> List[str]:
        """Extract API endpoints from JS files."""
        endpoints = []

        # Fetch and parse .js files found in HTML
        js_urls = re.findall(r'src=["\']([^"\']*\.js[^"\']*)["\']', content, re.I)
        for js_url in js_urls[:10]:  # limit to 10 JS files
            full = urljoin(page_url, js_url)
            if not self._is_same_domain(full):
                continue
            js_content, _ = self._fetch(full)
            if js_content:
                found = self._parse_js_for_endpoints(js_content, page_url)
                endpoints.extend(found)
                # Also extract params from JS-discovered URLs
                for ep in found:
                    self._extract_url_params(urljoin(page_url, ep))

        # Also scan current page for inline JS endpoints
        endpoints.extend(self._parse_js_for_endpoints(content, page_url))
        return list(set(endpoints))

    def _parse_js_for_endpoints(self, js: str, base_url: str) -> List[str]:
        """Find API endpoint URLs in JS code."""
        endpoints = []
        # fetch('/api/...') or axios.get('/api/...')
        patterns = [
            r'(?:fetch|axios\.(?:get|post|put|delete))\s*\(\s*["\']([^"\']+)["\']',
            r'(?:url|endpoint|api_url|apiUrl)\s*[:=]\s*["\']([^"\']{5,100})["\']',
            r'(?:get|post|put|delete)\s*\(\s*["\'](/[^"\'?]+\?[^"\']+)["\']',
            r'["\'](/[a-zA-Z0-9_/-]+\?[a-zA-Z0-9_=&%+.-]+)["\']',
        ]
        for pat in patterns:
            for match in re.findall(pat, js, re.I):
                if '?' in match or match.startswith('/api') or match.startswith('/v'):
                    full = urljoin(base_url, match)
                    if self._is_same_domain(full):
                        endpoints.append(full)
        return endpoints

    # ── Deduplication ──────────────────────────────────────────────────────────

    def _dedupe_params(self, params: List[CrawledParam]) -> List[CrawledParam]:
        """Remove duplicate param entries."""
        seen = set()
        unique = []
        for p in params:
            key = f"{p.method}:{p.url}:{p.param}"
            if key not in seen:
                seen.add(key)
                unique.append(p)
        return unique

    # ── Report ─────────────────────────────────────────────────────────────────

    @staticmethod
    def print_results(result: CrawlResult):
        """Print crawl results in a clean format."""
        print(f"\n{'='*60}")
        print(f"  Spider Results — {result.base_url}")
        print(f"{'='*60}")
        print(f"  Pages crawled : {result.pages_visited}")
        print(f"  Params found  : {len(result.params_found)}")
        print(f"  JS endpoints  : {len(result.js_endpoints)}")

        if result.params_found:
            print(f"\n  {'#':<4} {'METHOD':<6} {'PARAM':<25} {'URL'}")
            print(f"  {'-'*4} {'-'*6} {'-'*25} {'-'*50}")
            for i, p in enumerate(result.params_found, 1):
                url_short = p.url[:60] + '...' if len(p.url) > 60 else p.url
                print(f"  {i:<4} {p.method:<6} {p.param:<25} {url_short}")

        if result.js_endpoints:
            print(f"\n  JS/API Endpoints:")
            for ep in result.js_endpoints[:20]:
                print(f"    {ep}")

        print(f"{'='*60}\n")
