"""HTTP request handling with session management and proxy support."""

import requests
import urllib3
import time
from typing import Dict, Optional, Tuple
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class Requester:
    """Handle HTTP requests with various configurations."""

    DEFAULT_HEADERS = {
        'User-Agent': ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                       '(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'),
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
        'Accept-Encoding': 'gzip, deflate',
        'Connection': 'keep-alive',
    }

    def __init__(self, proxy: str = None, timeout: int = 30, delay: float = 0,
                 retries: int = 3, verify_ssl: bool = False, follow_redirects: bool = True):
        self.proxy = proxy
        self.timeout = timeout
        self.delay = delay
        self.retries = retries
        self.verify_ssl = verify_ssl
        self.follow_redirects = follow_redirects
        self.session = self._create_session()
        self.request_count = 0
        self.last_request_time = 0

    def _create_session(self) -> requests.Session:
        """Create a configured requests session."""
        session = requests.Session()

        # Set up retry strategy
        retry_strategy = Retry(
            total=self.retries,
            backoff_factor=0.5,
            status_forcelist=[500, 502, 503, 504],
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        session.mount('http://', adapter)
        session.mount('https://', adapter)

        # Set default headers
        session.headers.update(self.DEFAULT_HEADERS)

        # Configure proxy
        if self.proxy:
            session.proxies = {
                'http': self.proxy,
                'https': self.proxy
            }

        return session

    def _respect_delay(self):
        """Ensure minimum delay between requests."""
        if self.delay > 0:
            elapsed = time.time() - self.last_request_time
            if elapsed < self.delay:
                time.sleep(self.delay - elapsed)
        self.last_request_time = time.time()

    def request(self, method: str, url: str, data: str = None,
                headers: Dict[str, str] = None, cookies: Dict[str, str] = None,
                content_type: str = None) -> Tuple[Optional[requests.Response], float]:
        """
        Make an HTTP request and return response with timing.

        Returns:
            Tuple of (Response object or None, response time in seconds)
        """
        self._respect_delay()
        self.request_count += 1

        req_headers = dict(self.session.headers)
        if headers:
            req_headers.update(headers)

        if content_type:
            req_headers['Content-Type'] = content_type
        elif data and 'Content-Type' not in req_headers:
            req_headers['Content-Type'] = 'application/x-www-form-urlencoded'

        try:
            start_time = time.time()
            response = self.session.request(
                method=method.upper(),
                url=url,
                data=data,
                headers=req_headers,
                cookies=cookies,
                timeout=self.timeout,
                verify=self.verify_ssl,
                allow_redirects=self.follow_redirects
            )
            elapsed = time.time() - start_time
            return response, elapsed

        except requests.exceptions.Timeout:
            return None, self.timeout
        except requests.exceptions.RequestException:
            return None, 0

    def get(self, url: str, headers: Dict[str, str] = None,
            cookies: Dict[str, str] = None) -> Tuple[Optional[requests.Response], float]:
        """Make a GET request."""
        return self.request('GET', url, headers=headers, cookies=cookies)

    def post(self, url: str, data: str = None, headers: Dict[str, str] = None,
             cookies: Dict[str, str] = None,
             content_type: str = None) -> Tuple[Optional[requests.Response], float]:
        """Make a POST request."""
        return self.request(
            'POST', url, data=data, headers=headers,
            cookies=cookies, content_type=content_type)

    def set_header(self, name: str, value: str):
        """Set a session header."""
        self.session.headers[name] = value

    def set_cookie(self, name: str, value: str, domain: str = None):
        """Set a session cookie."""
        self.session.cookies.set(name, value, domain=domain)

    def set_cookies_from_string(self, cookie_string: str):
        """Set cookies from a cookie header string."""
        for item in cookie_string.split(';'):
            item = item.strip()
            if '=' in item:
                name, value = item.split('=', 1)
                self.session.cookies.set(name.strip(), value.strip())

    def clear_cookies(self):
        """Clear all session cookies."""
        self.session.cookies.clear()

    def get_stats(self) -> Dict:
        """Get request statistics."""
        return {
            'total_requests': self.request_count,
            'proxy': self.proxy,
            'timeout': self.timeout,
            'delay': self.delay
        }


class RequestBuilder:
    """Build HTTP requests with injection points."""

    def __init__(self, url: str, method: str = 'GET', data: str = None,
                 headers: Dict[str, str] = None, cookies: str = None):
        self.url = url
        self.method = method.upper()
        self.data = data
        self.headers = headers or {}
        self.cookies = cookies

    def inject_url_param(self, param: str, payload: str,
                         replace: bool = False) -> 'RequestBuilder':
        """Create new builder with payload injected into URL parameter."""
        from ..utils.parser import URLParser
        parser = URLParser(self.url)

        if replace:
            new_url = parser.replace_param(param, payload)
        else:
            new_url = parser.inject_param(param, payload)

        return RequestBuilder(
            new_url, self.method, self.data, self.headers.copy(), self.cookies)

    def inject_post_param(self, param: str, payload: str,
                          replace: bool = False) -> 'RequestBuilder':
        """Create new builder with payload injected into POST parameter."""
        from ..utils.parser import URLParser

        params = URLParser.parse_post_data(self.data or '')
        original = params.get(param, '')

        if replace:
            params[param] = payload
        else:
            params[param] = original + payload

        new_data = URLParser.build_post_data(params)
        return RequestBuilder(
            self.url, self.method, new_data, self.headers.copy(), self.cookies)

    def inject_cookie(self, param: str, payload: str,
                      replace: bool = False) -> 'RequestBuilder':
        """Create new builder with payload injected into cookie."""
        from ..utils.parser import URLParser

        cookies = URLParser.parse_cookies(self.cookies or '')
        original = cookies.get(param, '')

        if replace:
            cookies[param] = payload
        else:
            cookies[param] = original + payload

        new_cookies = URLParser.build_cookie_string(cookies)
        return RequestBuilder(
            self.url, self.method, self.data, self.headers.copy(), new_cookies)

    def inject_header(self, header: str, payload: str,
                      replace: bool = False) -> 'RequestBuilder':
        """Create new builder with payload injected into header."""
        new_headers = self.headers.copy()
        original = new_headers.get(header, '')

        if replace:
            new_headers[header] = payload
        else:
            new_headers[header] = original + payload

        return RequestBuilder(
            self.url, self.method, self.data, new_headers, self.cookies)

    def build(self) -> Dict:
        """Build request configuration dictionary."""
        return {
            'url': self.url,
            'method': self.method,
            'data': self.data,
            'headers': self.headers,
            'cookies': self.cookies
        }
