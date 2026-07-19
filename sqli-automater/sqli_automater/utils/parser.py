"""URL and parameter parsing utilities."""

from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
from typing import Dict, List, Tuple, Optional
import re
import json


class URLParser:
    """Parse and manipulate URLs and parameters."""

    def __init__(self, url: str):
        self.original_url = url
        self.parsed = urlparse(url)
        self.params = self._parse_params()

    def _parse_params(self) -> Dict[str, List[str]]:
        """Parse query string parameters."""
        return parse_qs(self.parsed.query, keep_blank_values=True)

    @property
    def base_url(self) -> str:
        """Get base URL without query string."""
        return urlunparse((
            self.parsed.scheme,
            self.parsed.netloc,
            self.parsed.path,
            '', '', ''
        ))

    @property
    def scheme(self) -> str:
        return self.parsed.scheme

    @property
    def host(self) -> str:
        return self.parsed.netloc

    @property
    def path(self) -> str:
        return self.parsed.path

    def get_param_names(self) -> List[str]:
        """Get list of parameter names."""
        return list(self.params.keys())

    def get_param_value(self, name: str) -> Optional[str]:
        """Get first value for a parameter."""
        values = self.params.get(name, [])
        return values[0] if values else None

    def set_param(self, name: str, value: str) -> str:
        """Set a parameter value and return the modified URL."""
        params = dict(self.params)
        params[name] = [value]
        query = urlencode(params, doseq=True)
        return urlunparse((
            self.parsed.scheme,
            self.parsed.netloc,
            self.parsed.path,
            self.parsed.params,
            query,
            self.parsed.fragment
        ))

    def inject_param(self, name: str, payload: str) -> str:
        """Inject a payload into a parameter, appending to existing value."""
        original_value = self.get_param_value(name) or ''
        return self.set_param(name, original_value + payload)

    def replace_param(self, name: str, payload: str) -> str:
        """Replace a parameter value entirely with payload."""
        return self.set_param(name, payload)

    @staticmethod
    def parse_post_data(data: str, content_type: str = 'form') -> Dict[str, str]:
        """Parse POST data based on content type."""
        if content_type == 'json':
            try:
                return json.loads(data)
            except json.JSONDecodeError:
                return {}
        else:
            # Form URL encoded
            params = parse_qs(data, keep_blank_values=True)
            return {k: v[0] if v else '' for k, v in params.items()}

    @staticmethod
    def build_post_data(params: Dict[str, str], content_type: str = 'form') -> str:
        """Build POST data string from parameters."""
        if content_type == 'json':
            return json.dumps(params)
        else:
            return urlencode(params)

    @staticmethod
    def parse_cookies(cookie_string: str) -> Dict[str, str]:
        """Parse cookie string into dictionary."""
        cookies = {}
        if cookie_string:
            for item in cookie_string.split(';'):
                item = item.strip()
                if '=' in item:
                    key, value = item.split('=', 1)
                    cookies[key.strip()] = value.strip()
        return cookies

    @staticmethod
    def build_cookie_string(cookies: Dict[str, str]) -> str:
        """Build cookie string from dictionary."""
        return '; '.join(f'{k}={v}' for k, v in cookies.items())

    @staticmethod
    def extract_injectable_points(url: str, data: str = None,
                                   cookies: str = None,
                                   headers: Dict[str, str] = None) -> List[Dict]:
        """Extract all potential injection points."""
        points = []

        # URL parameters
        parser = URLParser(url)
        for param in parser.get_param_names():
            points.append({
                'type': 'GET',
                'parameter': param,
                'value': parser.get_param_value(param),
                'location': 'url'
            })

        # POST data
        if data:
            post_params = URLParser.parse_post_data(data)
            for param, value in post_params.items():
                points.append({
                    'type': 'POST',
                    'parameter': param,
                    'value': value,
                    'location': 'body'
                })

        # Cookies
        if cookies:
            cookie_params = URLParser.parse_cookies(cookies)
            for param, value in cookie_params.items():
                points.append({
                    'type': 'COOKIE',
                    'parameter': param,
                    'value': value,
                    'location': 'cookie'
                })

        # Headers
        if headers:
            injectable_headers = ['User-Agent', 'Referer', 'X-Forwarded-For',
                                 'X-Real-IP', 'Accept-Language']
            for header in injectable_headers:
                if header in headers:
                    points.append({
                        'type': 'HEADER',
                        'parameter': header,
                        'value': headers[header],
                        'location': 'header'
                    })

        return points
