"""Raw JWT/JWS codec.

We deliberately do NOT use PyJWT for producing tokens: PyJWT refuses unsafe
operations (alg=none, HS-signing with a public key, arbitrary headers) which are
exactly the operations we need for exploitation. Everything here is built from
base64url + cryptography primitives so we control every byte.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.asymmetric.ec import ECDSA
from cryptography.exceptions import InvalidSignature


# --------------------------------------------------------------------------- #
# base64url helpers                                                            #
# --------------------------------------------------------------------------- #
def b64url_encode(data: bytes) -> str:
    """base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str | bytes) -> bytes:
    """base64url decode, tolerant of missing padding."""
    if isinstance(data, str):
        data = data.encode("ascii")
    pad = b"=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def json_b64(obj: Any) -> str:
    # compact, deterministic separators — matches how most servers emit tokens
    return b64url_encode(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


# --------------------------------------------------------------------------- #
# hash map                                                                     #
# --------------------------------------------------------------------------- #
_HASHLIB = {"256": hashlib.sha256, "384": hashlib.sha384, "512": hashlib.sha512}
_HAZMAT = {"256": hashes.SHA256(), "384": hashes.SHA384(), "512": hashes.SHA512()}


def _alg_bits(alg: str) -> str:
    return alg[-3:]


# --------------------------------------------------------------------------- #
# signing                                                                      #
# --------------------------------------------------------------------------- #
def sign(signing_input: bytes, alg: str, key: Any) -> bytes:
    """Produce a signature over ``signing_input`` for ``alg``.

    key semantics:
      HS*  -> bytes (the shared secret)
      RS*/PS* -> rsa.RSAPrivateKey
      ES*  -> ec.EllipticCurvePrivateKey
      none -> ignored
    """
    alg = alg.strip()
    if alg.lower() == "none":
        return b""

    fam, bits = alg[:2], _alg_bits(alg)

    if fam == "HS":
        if isinstance(key, str):
            key = key.encode("utf-8")
        return hmac.new(key, signing_input, _HASHLIB[bits]).digest()

    if fam == "RS":
        return key.sign(signing_input, padding.PKCS1v15(), _HAZMAT[bits])

    if fam == "PS":
        return key.sign(
            signing_input,
            padding.PSS(mgf=padding.MGF1(_HAZMAT[bits]), salt_length=padding.PSS.MAX_LENGTH),
            _HAZMAT[bits],
        )

    if fam == "ES":
        der = key.sign(signing_input, ECDSA(_HAZMAT[bits]))
        r, s = utils.decode_dss_signature(der)
        size = (key.curve.key_size + 7) // 8
        return r.to_bytes(size, "big") + s.to_bytes(size, "big")

    raise ValueError(f"unsupported alg for signing: {alg}")


def verify(signing_input: bytes, signature: bytes, alg: str, key: Any) -> bool:
    """Best-effort local verification (used by tests, not by the server)."""
    fam, bits = alg[:2], _alg_bits(alg)
    try:
        if alg.lower() == "none":
            return signature == b""
        if fam == "HS":
            expected = sign(signing_input, alg, key)
            return hmac.compare_digest(expected, signature)
        if fam == "RS":
            key.verify(signature, signing_input, padding.PKCS1v15(), _HAZMAT[bits])
            return True
        if fam == "ES":
            size = len(signature) // 2
            r = int.from_bytes(signature[:size], "big")
            s = int.from_bytes(signature[size:], "big")
            key.verify(utils.encode_dss_signature(r, s), signing_input, ECDSA(_HAZMAT[bits]))
            return True
    except InvalidSignature:
        return False
    except Exception:
        return False
    return False


# --------------------------------------------------------------------------- #
# JWT object                                                                   #
# --------------------------------------------------------------------------- #
@dataclass
class JWT:
    header: dict[str, Any]
    payload: dict[str, Any]
    signature: bytes = b""
    # keep the exact original encoded segments so we can round-trip losslessly
    raw: str | None = field(default=None, repr=False)

    # ---- parsing -------------------------------------------------------- #
    @classmethod
    def parse(cls, token: str) -> "JWT":
        token = token.strip()
        parts = token.split(".")
        if len(parts) not in (2, 3):
            raise ValueError(f"not a JWT (expected 2-3 dot segments, got {len(parts)})")
        header = json.loads(b64url_decode(parts[0]))
        payload = json.loads(b64url_decode(parts[1]))
        sig = b64url_decode(parts[2]) if len(parts) == 3 and parts[2] else b""
        return cls(header=header, payload=payload, signature=sig, raw=token)

    @property
    def alg(self) -> str:
        return self.header.get("alg", "")

    def signing_input(self) -> bytes:
        return f"{json_b64(self.header)}.{json_b64(self.payload)}".encode("ascii")

    # ---- serialising ---------------------------------------------------- #
    def serialize(self) -> str:
        """Serialize using the current header/payload and stored signature."""
        return f"{json_b64(self.header)}.{json_b64(self.payload)}.{b64url_encode(self.signature)}"

    def resign(self, alg: str | None = None, key: Any = None) -> str:
        """Set header['alg'] (if given), sign, and return the token string."""
        if alg is not None:
            self.header["alg"] = alg
        use_alg = self.header.get("alg", "")
        self.signature = sign(self.signing_input(), use_alg, key)
        return self.serialize()

    def with_claims(self, **claims: Any) -> "JWT":
        """Return a shallow copy with payload claims overridden."""
        new_payload = dict(self.payload)
        new_payload.update(claims)
        return JWT(header=dict(self.header), payload=new_payload, signature=self.signature)


def decode_only(token: str) -> tuple[dict, dict, bytes]:
    """Convenience: (header, payload, signature_bytes)."""
    j = JWT.parse(token)
    return j.header, j.payload, j.signature
