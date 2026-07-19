"""
JSON-aware differential utilities for the ``api_idor`` technique.

REST/JSON APIs rarely echo the whole HTML page an IDOR probe swapped an id in;
they return a structured body whose *shape* barely changes between two records
while a handful of id-like fields flip. Byte-level similarity (SequenceMatcher
on the raw text) is fooled by that: two different users' JSON look ~identical,
and two renders of the *same* record look different because of volatile keys
(``csrf``, ``updatedAt``, ``traceId`` …).

This helper works on the parsed object instead:

  * :func:`json_id_fields` surfaces the ``(json_path, value)`` pairs worth
    mutating (``id``, ``userId``, ``*_id``, ``email`` …) so the technique knows
    what to swap and where.
  * :func:`set_json_path` rewrites one of those paths without mutating the
    original object (probe-safe).
  * :func:`json_similarity` scores structural + value agreement in ``0..1`` while
    ignoring the volatile keys in :data:`VOLATILE_KEYS`, giving the differential
    engine a JSON-native signal.
  * :func:`json_reflects` deep-searches for a known identity value (an attacker's
    email / id showing up in a victim record, or vice-versa).

Pure stdlib (``json`` only) — this module is a helper, NOT a Technique.
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional

# Keys whose values are noise for a same-vs-different-record decision: they
# change on every render regardless of which object was fetched. Compared
# case-insensitively and also matched as substrings (e.g. ``X-CSRF-Token``).
VOLATILE_KEYS: frozenset[str] = frozenset({
    "csrf", "token", "timestamp", "createdat", "updatedat", "nonce",
    "requestid", "traceid", "expires", "iat", "exp",
})

# id-like key names worth mutating. Exact names first; ``*_id`` / ``*Id`` and
# reference-ish suffixes are matched by pattern in :func:`_is_id_key`.
_ID_KEYS: frozenset[str] = frozenset({
    "id", "userid", "user_id", "accountid", "orderid", "ownerid",
    "uuid", "guid", "email",
})

_ID_SUFFIX_RE = re.compile(r".+(_id|id)$", re.I)


def parse_json(body: Optional[str]) -> Optional[Any]:
    """Parse ``body`` as JSON, returning ``None`` on anything that isn't.

    Best-effort and never raises: empty/binary/HTML bodies just yield ``None``.
    """
    if not body:
        return None
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return None


def _is_volatile_key(key: str) -> bool:
    k = key.lower()
    return any(v in k for v in VOLATILE_KEYS)


def _is_id_key(key: str) -> bool:
    k = key.lower()
    if k in _ID_KEYS:
        return True
    # ``*_id`` / ``*Id`` (orderId, order_id) but not the volatile ``requestId``.
    if _is_volatile_key(key):
        return False
    return bool(_ID_SUFFIX_RE.match(k))


def json_id_fields(obj: Any) -> list[tuple[str, Any]]:
    """Collect ``(json_path, value)`` pairs for every id-like scalar in ``obj``.

    Paths use dotted keys and ``[i]`` indices (e.g. ``data.items[0].userId``)
    so :func:`set_json_path` can round-trip them. Only scalar (str/int) values
    are returned — those are what an IDOR probe can actually swap.
    """
    out: list[tuple[str, Any]] = []

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                child = f"{path}.{key}" if path else str(key)
                if _is_id_key(key) and isinstance(val, (str, int)) and not isinstance(val, bool):
                    out.append((child, val))
                walk(val, child)
        elif isinstance(node, list):
            for i, val in enumerate(node):
                walk(val, f"{path}[{i}]")

    walk(obj, "")
    return out


def _split_path(path: str) -> list[Any]:
    """Split a dotted/indexed path into a list of str keys and int indices."""
    tokens: list[Any] = []
    for part in path.split("."):
        if not part:
            continue
        m = re.match(r"^([^\[\]]*)((?:\[\d+\])*)$", part)
        if not m:
            tokens.append(part)
            continue
        name, idx = m.group(1), m.group(2)
        if name:
            tokens.append(name)
        for num in re.findall(r"\[(\d+)\]", idx):
            tokens.append(int(num))
    return tokens


def set_json_path(obj: Any, path: str, value: Any) -> Any:
    """Return a deep copy of ``obj`` with ``path`` set to ``value``.

    The original object is never mutated (probe-safe). If the path doesn't
    resolve, a copy of ``obj`` is returned unchanged.
    """
    try:
        root = json.loads(json.dumps(obj))
    except (TypeError, ValueError):
        return obj

    tokens = _split_path(path)
    if not tokens:
        return root

    node = root
    try:
        for tok in tokens[:-1]:
            node = node[tok]
        node[tokens[-1]] = value
    except (KeyError, IndexError, TypeError):
        return root
    return root


def json_similarity(a_obj: Any, b_obj: Any) -> float:
    """Structural + value similarity of two JSON objects in ``0..1``.

    Volatile keys (:data:`VOLATILE_KEYS`) are ignored on both sides so two
    renders of the *same* record score ~1.0 despite differing timestamps/tokens,
    while genuinely different records score lower. The score is the fraction of
    agreeing leaves over the union of leaf paths.
    """
    a_leaves = _leaves(a_obj)
    b_leaves = _leaves(b_obj)
    if not a_leaves and not b_leaves:
        return 1.0
    keys = set(a_leaves) | set(b_leaves)
    if not keys:
        return 1.0
    agree = 0
    for k in keys:
        if k in a_leaves and k in b_leaves and a_leaves[k] == b_leaves[k]:
            agree += 1
    return agree / len(keys)


def _leaves(obj: Any) -> dict[str, Any]:
    """Flatten ``obj`` to ``{path: scalar}`` skipping volatile keys."""
    out: dict[str, Any] = {}

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                if _is_volatile_key(key):
                    continue
                walk(val, f"{path}.{key}" if path else str(key))
        elif isinstance(node, list):
            for i, val in enumerate(node):
                walk(val, f"{path}[{i}]")
        else:
            out[path] = node

    walk(obj, "")
    return out


def json_reflects(obj: Any, value: Any) -> bool:
    """Deep-search ``obj`` for ``value`` (case-insensitive substring for strings).

    Used to spot an identity value (attacker email/id) surfacing inside another
    principal's record — a strong IDOR/data-leak signal.
    """
    if value is None or value == "":
        return False
    needle = str(value).strip().lower()
    if not needle:
        return False

    def walk(node: Any) -> bool:
        if isinstance(node, dict):
            return any(walk(v) for v in node.values())
        if isinstance(node, list):
            return any(walk(v) for v in node)
        if isinstance(node, bool):
            return False
        hay = str(node).lower()
        return needle == hay or (len(needle) >= 3 and needle in hay)

    return walk(obj)
