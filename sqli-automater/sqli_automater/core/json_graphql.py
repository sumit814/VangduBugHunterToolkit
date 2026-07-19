"""JSON and GraphQL injection support.

Handles:
  - JSON body parameter injection (nested keys via dot-path)
  - GraphQL query variable injection
  - GraphQL introspection to discover injectable fields
"""

import json
import re
from typing import Dict, List, Optional, Tuple, Any


# ── JSON injection ─────────────────────────────────────────────────────────────

class JSONInjector:
    """Inject payloads into JSON request bodies."""

    def get_injection_points(self, body: str) -> List[Dict]:
        """
        Return list of injectable params from JSON body.
        Each entry: {path: "a.b.c", original_value: ..., type: "json"}
        """
        try:
            obj = json.loads(body)
        except (json.JSONDecodeError, TypeError):
            return []
        points = []
        self._walk(obj, '', points)
        return points

    def _walk(self, node: Any, prefix: str, points: list):
        if isinstance(node, dict):
            for k, v in node.items():
                path = f"{prefix}.{k}" if prefix else k
                if isinstance(v, (str, int, float)) and not isinstance(v, bool):
                    points.append({'path': path, 'original_value': v, 'type': 'json'})
                elif isinstance(v, (dict, list)):
                    self._walk(v, path, points)
        elif isinstance(node, list):
            for i, item in enumerate(node):
                self._walk(item, f"{prefix}[{i}]", points)

    def inject(self, body: str, path: str, payload: str) -> str:
        """
        Return new JSON body string with payload at dot-path.
        """
        try:
            obj = json.loads(body)
        except (json.JSONDecodeError, TypeError):
            return body
        obj = self._set_path(obj, path, payload)
        return json.dumps(obj)

    def _set_path(self, obj: Any, path: str, value: Any) -> Any:
        parts = re.split(r'\.|\[(\d+)\]', path)
        parts = [p for p in parts if p is not None and p != '']
        cur = obj
        for i, part in enumerate(parts[:-1]):
            if isinstance(cur, dict):
                cur = cur.setdefault(part, {})
            elif isinstance(cur, list):
                cur = cur[int(part)]
        last = parts[-1]
        if isinstance(cur, dict):
            cur[last] = value
        elif isinstance(cur, list):
            cur[int(last)] = value
        return obj


# ── GraphQL injection ──────────────────────────────────────────────────────────

class GraphQLInjector:
    """Inject SQLi payloads into GraphQL query variables."""

    INTROSPECTION_QUERY = '''{"query":"{__schema{types{name fields{name args{name type{name kind ofType{name kind}}}}}}}"}'''

    def is_graphql(self, body: str, content_type: str = '') -> bool:
        """Check if request body is a GraphQL request."""
        if 'graphql' in content_type.lower():
            return True
        try:
            obj = json.loads(body)
            return 'query' in obj or 'mutation' in obj
        except Exception:
            return False

    def get_injection_points(self, body: str) -> List[Dict]:
        """
        Extract injectable variables from GraphQL request.
        Returns list of {path, original_value, type:'graphql'} dicts.
        """
        try:
            obj = json.loads(body)
        except Exception:
            return []

        points = []
        variables = obj.get('variables') or {}
        if isinstance(variables, dict):
            ji = JSONInjector()
            raw_points = ji.get_injection_points(json.dumps(variables))
            for p in raw_points:
                p['type'] = 'graphql'
                p['graphql_path'] = 'variables.' + p['path']
            points.extend(raw_points)

        # Also check for inline args in query string
        query = obj.get('query', '')
        inline = self._extract_inline_args(query)
        for arg in inline:
            points.append({'path': arg, 'original_value': '', 'type': 'graphql_inline'})

        return points

    def inject_variable(self, body: str, var_path: str, payload: str) -> str:
        """Inject payload into a GraphQL variable."""
        try:
            obj = json.loads(body)
        except Exception:
            return body

        if 'variables' not in obj or not obj['variables']:
            obj['variables'] = {}

        ji = JSONInjector()
        new_vars = ji.inject(json.dumps(obj['variables']), var_path, payload)
        obj['variables'] = json.loads(new_vars)
        return json.dumps(obj)

    def build_introspection_request(self) -> str:
        """Return introspection query to discover schema."""
        return self.INTROSPECTION_QUERY

    def parse_introspection(self, response_text: str) -> List[str]:
        """Extract field names from introspection response."""
        try:
            obj = json.loads(response_text)
            fields = []
            for typ in obj.get('data', {}).get('__schema', {}).get('types', []):
                for field in (typ.get('fields') or []):
                    fields.append(f"{typ['name']}.{field['name']}")
            return fields
        except Exception:
            return []

    def _extract_inline_args(self, query: str) -> List[str]:
        """Find argument names in inline GraphQL query."""
        return re.findall(r'(\w+)\s*:\s*"[^"]*"', query)


# ── Unified API ────────────────────────────────────────────────────────────────

def detect_body_type(body: str, content_type: str = '') -> str:
    """Return 'json', 'graphql', 'xml', or 'form'."""
    ct = content_type.lower()
    if not body:
        return 'form'
    if 'graphql' in ct:
        return 'graphql'
    try:
        obj = json.loads(body)
        if isinstance(obj, dict) and ('query' in obj or 'mutation' in obj):
            return 'graphql'
        return 'json'
    except Exception:
        pass
    if body.strip().startswith('<'):
        return 'xml'
    return 'form'
