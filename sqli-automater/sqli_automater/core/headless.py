"""Headless browser support — extract injectable params from JS-rendered pages.

Uses playwright (if installed) or falls back to requests + regex.
Install: pip install playwright && playwright install chromium
"""

from typing import Dict, List, Optional
from urllib.parse import urlparse, parse_qs, urljoin
import re


class HeadlessParamExtractor:
    """Extract parameters from JS-rendered pages via headless Chromium."""

    def __init__(self, timeout: int = 15000, proxy: str = None, verbose: int = 1):
        self.timeout = timeout
        self.proxy   = proxy
        self.verbose = verbose
        self._pw_available = self._check_playwright()

    def _check_playwright(self) -> bool:
        try:
            import playwright  # noqa
            return True
        except ImportError:
            return False

    def extract_params(self, url: str) -> Dict:
        """
        Load URL in headless browser (or requests fallback).
        Returns:
            {
              'url_params': [...],
              'form_inputs': [{'name': ..., 'type': ..., 'form_action': ...}],
              'js_fetch_urls': [...],  # URLs called via fetch/XHR
              'final_url': str,
              'rendered_html': str    # only with playwright
            }
        """
        if self._pw_available:
            return self._playwright_extract(url)
        else:
            if self.verbose:
                print("[headless] playwright not installed, using static fallback")
            return self._static_extract(url)

    # ── Playwright ────────────────────────────────────────────────────────────

    def _playwright_extract(self, url: str) -> Dict:
        from playwright.sync_api import sync_playwright

        result = {
            'url_params': [], 'form_inputs': [],
            'js_fetch_urls': [], 'final_url': url, 'rendered_html': ''
        }

        intercepted_urls = []

        with sync_playwright() as pw:
            launch_opts = {'headless': True}
            if self.proxy:
                launch_opts['proxy'] = {'server': self.proxy}

            browser = pw.chromium.launch(**launch_opts)
            context = browser.new_context()

            # Intercept network requests to find fetch/XHR endpoints
            def on_request(request):
                if request.resource_type in ('fetch', 'xhr'):
                    intercepted_urls.append(request.url)

            page = context.new_page()
            page.on('request', on_request)

            try:
                page.goto(url, timeout=self.timeout, wait_until='networkidle')
                result['final_url'] = page.url
                result['rendered_html'] = page.content()

                # URL params from final URL
                result['url_params'] = list(
                    parse_qs(urlparse(page.url).query).keys()
                )

                # Form inputs
                forms = page.query_selector_all('form')
                for form in forms:
                    action = form.get_attribute('action') or ''
                    inputs = form.query_selector_all('input,select,textarea')
                    for inp in inputs:
                        name = inp.get_attribute('name') or ''
                        typ  = inp.get_attribute('type') or 'text'
                        if name:
                            result['form_inputs'].append({
                                'name': name, 'type': typ,
                                'form_action': urljoin(page.url, action)
                            })

                # JS XHR/fetch URLs with params
                result['js_fetch_urls'] = [
                    u for u in intercepted_urls
                    if '?' in u and urlparse(u).netloc == urlparse(url).netloc
                ]

            except Exception as e:
                if self.verbose >= 2:
                    print(f"  [headless] playwright error: {e}")
            finally:
                browser.close()

        return result

    # ── Static fallback ────────────────────────────────────────────────────────

    def _static_extract(self, url: str) -> Dict:
        import urllib.request

        result = {
            'url_params': list(parse_qs(urlparse(url).query).keys()),
            'form_inputs': [], 'js_fetch_urls': [],
            'final_url': url, 'rendered_html': ''
        }

        try:
            req = urllib.request.Request(url, headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120'
            })
            with urllib.request.urlopen(req, timeout=15) as r:
                html = r.read().decode('utf-8', errors='replace')
            result['rendered_html'] = html

            # Form inputs
            for form_match in re.finditer(r'<form[^>]*action=["\']?([^"\'> ]*)["\']?[^>]*>(.*?)</form>',
                                           html, re.DOTALL | re.IGNORECASE):
                action = form_match.group(1) or ''
                form_body = form_match.group(2)
                for inp in re.finditer(r'<input[^>]*name=["\']?(\w+)["\']?[^>]*type=["\']?(\w+)["\']?',
                                        form_body, re.IGNORECASE):
                    result['form_inputs'].append({
                        'name': inp.group(1), 'type': inp.group(2),
                        'form_action': urljoin(url, action)
                    })
                # name first, type after
                for inp in re.finditer(r'<input[^>]*name=["\']?(\w+)["\']?',
                                        form_body, re.IGNORECASE):
                    name = inp.group(1)
                    if not any(f['name'] == name for f in result['form_inputs']):
                        result['form_inputs'].append({
                            'name': name, 'type': 'text',
                            'form_action': urljoin(url, action)
                        })

            # JS fetch/axios URLs with query params
            js_urls = re.findall(r'(?:fetch|axios\.(?:get|post))\s*\(\s*["\']([^"\']+\?[^"\']+)["\']',
                                  html, re.IGNORECASE)
            result['js_fetch_urls'] = js_urls

        except Exception as e:
            if self.verbose >= 2:
                print(f"  [headless] static extract error: {e}")

        return result

    def get_all_injectable(self, extracted: Dict) -> List[Dict]:
        """Flatten extracted params into injectable point descriptors."""
        points = []

        # URL params
        for param in extracted.get('url_params', []):
            points.append({'source': 'url', 'param': param,
                           'url': extracted.get('final_url', '')})

        # Form inputs
        for inp in extracted.get('form_inputs', []):
            if inp.get('type') not in ('submit', 'button', 'image', 'file', 'hidden'):
                points.append({'source': 'form', 'param': inp['name'],
                                'url': inp.get('form_action', ''),
                                'method': 'POST'})

        # XHR/fetch URLs
        for u in extracted.get('js_fetch_urls', []):
            for param in parse_qs(urlparse(u).query).keys():
                points.append({'source': 'js_fetch', 'param': param, 'url': u})

        return points
