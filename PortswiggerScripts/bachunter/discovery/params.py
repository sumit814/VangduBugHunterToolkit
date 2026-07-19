"""
Parameter mining — flag the request parameters most likely to gate access.

Access-control bugs almost always hang off a handful of param names: object
identifiers (``id``, ``userid``, ``orderid``), ownership hints
(``account``, ``profileid``) and privilege toggles (``role``, ``isadmin``).
``ParamMiner`` scans every :class:`Endpoint` and records which of its params
(query or body) look sensitive, so downstream techniques can focus their
tampering on the params that matter instead of fuzzing everything.

This module only *enriches* endpoints — it never makes requests and never
raises; it is safe to run over a noisy, half-parsed endpoint list.
"""
from __future__ import annotations

from urllib.parse import urlsplit, parse_qsl

from ..core.models import Endpoint

# Substrings that mark a parameter as access-control relevant. Matching is
# case-insensitive and substring-based, so ``id`` also catches ``orderId`` and
# ``customer_id``. Other modules import this constant directly.
SENSITIVE_PARAMS: tuple[str, ...] = (
    "id",
    "uid",
    "userid",
    "user_id",
    "user",
    "account",
    "accountid",
    "acct",
    "pid",
    "oid",
    "orderid",
    "order_id",
    "docid",
    "doc",
    "file",
    "filename",
    "path",
    "customerid",
    "profileid",
    "role",
    "roleid",
    "admin",
    "isadmin",
    "is_admin",
    "privilege",
    "level",
    "group",
    "groupid",
    "access",
)


class ParamMiner:
    """Tags endpoint params that are likely to control access.

    Stateless across targets — call :meth:`enrich` with whatever endpoint list
    the crawler produced; it mutates each :class:`Endpoint` in place.
    """

    name = "param-miner"
    description = "Flags sensitive (id/owner/privilege) params on each endpoint."

    #: Exposed on the instance too, for callers that already hold a ParamMiner.
    sensitive_params = SENSITIVE_PARAMS

    @classmethod
    def is_sensitive(cls, name: str) -> bool:
        """True if ``name`` contains a known sensitive token (case-insensitive)."""
        if not name:
            return False
        low = name.lower()
        return any(token in low for token in SENSITIVE_PARAMS)

    def enrich(self, endpoints: list[Endpoint]) -> None:
        """Populate ``endpoint.interesting_params`` for every endpoint in place.

        Considers both declared params (``endpoint.params``) and any params
        carried in the URL query string. Best-effort: a malformed URL on one
        endpoint never aborts the pass.
        """
        for ep in endpoints:
            try:
                self._enrich_one(ep)
            except Exception:
                # Never let one bad endpoint sink the whole enrichment pass.
                continue

    def _enrich_one(self, ep: Endpoint) -> None:
        names: list[str] = []
        seen: set[str] = set()

        def _add(raw: str) -> None:
            if not raw:
                return
            if raw in seen:
                return
            seen.add(raw)
            if self.is_sensitive(raw):
                names.append(raw)

        # Declared params (query or body) first — these are the canonical names.
        for pname in ep.params:
            _add(pname)

        # Then anything riding in the URL's query string that wasn't declared.
        try:
            query = urlsplit(ep.url).query
        except Exception:
            query = ""
        for pname, _ in parse_qsl(query, keep_blank_values=True):
            _add(pname)

        ep.interesting_params = names
