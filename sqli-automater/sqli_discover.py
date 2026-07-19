#!/usr/bin/env python3
"""
SQLi Discovery Module - Find endpoints, forms, and parameters.

Crawls target website to discover:
- URL parameters (GET)
- Form parameters (POST)
- Cookie parameters
- Header injection points
"""

import sys
from typing import Dict, List, Set
from urllib.parse import urlparse, parse_qs, urljoin
from dataclasses import dataclass, field
from html.parser import HTMLParser

import requests


@dataclass
class Parameter:
    """Represents an injectable parameter."""
    name: str
    value: str
    param_type: str  # GET, POST, COOKIE, HEADER
    url: str
    form_action: str = ""


@dataclass
class Endpoint:
    """Represents a discovered endpoint."""
    url: str
    method: str
    parameters: List[Parameter] = field(default_factory=list)


class FormParser(HTMLParser):
    """Parse HTML to extract forms and their parameters."""

    def __init__(self):
        super().__init__()
        self.forms = []
        self.current_form = None
        self.inputs = []

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)

        if tag == 'form':
            self.current_form = {
                'action': attrs_dict.get('action', ''),
                'method': attrs_dict.get('method', 'GET').upper(),
                'inputs': []
            }

        elif tag == 'input' and self.current_form is not None:
            input_data = {
                'name': attrs_dict.get('name', ''),
                'type': attrs_dict.get('type', 'text'),
                'value': attrs_dict.get('value', '')
            }
            if input_data['name']:  # Only add if has name
                self.current_form['inputs'].append(input_data)

        elif tag == 'textarea' and self.current_form is not None:
            input_data = {
                'name': attrs_dict.get('name', ''),
                'type': 'textarea',
                'value': ''
            }
            if input_data['name']:
                self.current_form['inputs'].append(input_data)

        elif tag == 'select' and self.current_form is not None:
            input_data = {
                'name': attrs_dict.get('name', ''),
                'type': 'select',
                'value': ''
            }
            if input_data['name']:
                self.current_form['inputs'].append(input_data)

        # Extract links for crawling
        elif tag == 'a':
            href = attrs_dict.get('href', '')
            if href:
                self.inputs.append(('link', href))

    def handle_endtag(self, tag):
        if tag == 'form' and self.current_form is not None:
            self.forms.append(self.current_form)
            self.current_form = None


class SQLiDiscovery:
    """Discover injectable endpoints and parameters."""

    # Common parameter names that might be injectable
    INTERESTING_PARAMS = [
        'id', 'user', 'username', 'pass', 'password', 'email',
        'name', 'page', 'file', 'cat', 'category', 'item',
        'pid', 'uid', 'search', 'query', 'q', 'keyword',
        'sort', 'order', 'dir', 'filter', 'type', 'action',
        'cmd', 'exec', 'view', 'show', 'display', 'data',
        'table', 'column', 'field', 'row', 'num', 'number',
        'year', 'month', 'day', 'date', 'from', 'to',
        'start', 'end', 'limit', 'offset', 'count', 'max',
        'article', 'news', 'post', 'blog', 'comment', 'thread',
        'product', 'prod', 'catalog', 'sku', 'price'
    ]

    # Headers that might be injectable
    INJECTABLE_HEADERS = [
        'User-Agent', 'Referer', 'X-Forwarded-For', 'X-Real-IP',
        'Cookie', 'Accept-Language', 'Authorization'
    ]

    def __init__(self, base_url: str, timeout: int = 10, max_depth: int = 2):
        """
        Initialize discovery module.

        Args:
            base_url: Target base URL
            timeout: Request timeout
            max_depth: Maximum crawl depth
        """
        self.base_url = base_url
        self.timeout = timeout
        self.max_depth = max_depth
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })

        self.visited: Set[str] = set()
        self.endpoints: List[Endpoint] = []
        self.parameters: List[Parameter] = []

    def discover(self) -> Dict:
        """
        Main discovery method.

        Returns:
            Dictionary with discovered endpoints and parameters
        """
        print(f"[*] Discovering endpoints on {self.base_url}", file=sys.stderr)

        # Start crawling from base URL
        self._crawl(self.base_url, depth=0)

        # Deduplicate parameters
        unique_params = self._deduplicate_parameters()

        return {
            'base_url': self.base_url,
            'endpoints_found': len(self.endpoints),
            'parameters_found': len(unique_params),
            'endpoints': self.endpoints,
            'parameters': unique_params
        }

    def _crawl(self, url: str, depth: int):
        """Crawl URL and extract parameters."""
        if depth > self.max_depth:
            return

        # Normalize URL
        parsed = urlparse(url)
        normalized = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"

        if normalized in self.visited:
            return

        self.visited.add(normalized)

        try:
            resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
        except Exception as e:
            print(f"    [-] Error fetching {url}: {e}", file=sys.stderr)
            return

        # Extract GET parameters from URL
        self._extract_url_params(url)

        # Parse HTML for forms and links
        parser = FormParser()
        try:
            parser.feed(resp.text)
        except Exception:
            pass

        # Extract form parameters
        for form in parser.forms:
            self._extract_form_params(url, form)

        # Extract cookies
        self._extract_cookies(url, resp.cookies)

        # Follow links (limited depth)
        if depth < self.max_depth:
            for link_type, href in parser.inputs:
                if link_type == 'link':
                    full_url = urljoin(url, href)
                    # Only follow same-domain links
                    if urlparse(full_url).netloc == parsed.netloc:
                        self._crawl(full_url, depth + 1)

    def _extract_url_params(self, url: str):
        """Extract GET parameters from URL."""
        parsed = urlparse(url)
        params = parse_qs(parsed.query, keep_blank_values=True)

        if params:
            endpoint = Endpoint(url=url, method='GET', parameters=[])

            for name, values in params.items():
                param = Parameter(
                    name=name,
                    value=values[0] if values else '',
                    param_type='GET',
                    url=url
                )
                endpoint.parameters.append(param)
                self.parameters.append(param)

            if endpoint.parameters:
                self.endpoints.append(endpoint)
                print(f"    [+] Found GET params: {list(params.keys())}", file=sys.stderr)

    def _extract_form_params(self, page_url: str, form: Dict):
        """Extract parameters from a form."""
        action = form.get('action', '')
        method = form.get('method', 'GET')
        inputs = form.get('inputs', [])

        if not inputs:
            return

        # Resolve form action URL
        form_url = urljoin(page_url, action) if action else page_url

        endpoint = Endpoint(url=form_url, method=method, parameters=[])

        for inp in inputs:
            # Skip hidden fields with fixed values, submit buttons
            if inp['type'] in ['submit', 'button', 'image', 'reset']:
                continue

            param = Parameter(
                name=inp['name'],
                value=inp['value'],
                param_type=method,
                url=form_url,
                form_action=action
            )
            endpoint.parameters.append(param)
            self.parameters.append(param)

        if endpoint.parameters:
            self.endpoints.append(endpoint)
            param_names = [p.name for p in endpoint.parameters]
            print(f"    [+] Found {method} form: {param_names}", file=sys.stderr)

    def _extract_cookies(self, url: str, cookies):
        """Extract cookies as potential injection points."""
        for cookie in cookies:
            param = Parameter(
                name=cookie.name,
                value=cookie.value,
                param_type='COOKIE',
                url=url
            )
            self.parameters.append(param)

    def _deduplicate_parameters(self) -> List[Parameter]:
        """Remove duplicate parameters."""
        seen = set()
        unique = []

        for param in self.parameters:
            key = (param.name, param.param_type, param.url)
            if key not in seen:
                seen.add(key)
                unique.append(param)

        return unique

    def get_priority_parameters(self) -> List[Parameter]:
        """Get parameters likely to be injectable (prioritized)."""
        priority = []
        normal = []

        for param in self._deduplicate_parameters():
            if param.name.lower() in self.INTERESTING_PARAMS:
                priority.append(param)
            else:
                normal.append(param)

        return priority + normal


def discover_target(url: str) -> Dict:
    """
    Convenience function to discover target.

    Args:
        url: Target URL

    Returns:
        Discovery results dictionary
    """
    discovery = SQLiDiscovery(url)
    return discovery.discover()


if __name__ == '__main__':
    import json

    if len(sys.argv) < 2:
        print("Usage: python sqli_discover.py <URL>", file=sys.stderr)
        sys.exit(1)

    result = discover_target(sys.argv[1])
    print(json.dumps({
        'base_url': result['base_url'],
        'endpoints_found': result['endpoints_found'],
        'parameters_found': result['parameters_found'],
        'parameters': [
            {'name': p.name, 'type': p.param_type, 'url': p.url}
            for p in result['parameters']
        ]
    }, indent=2))
