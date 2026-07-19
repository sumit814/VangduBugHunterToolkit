"""Key generation and JWK / JWKS <-> PEM conversion helpers."""
from __future__ import annotations

import uuid
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from .jwt_codec import b64url_decode, b64url_encode


# --------------------------------------------------------------------------- #
# generation                                                                   #
# --------------------------------------------------------------------------- #
def gen_rsa(bits: int = 2048) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def gen_ec(curve: ec.EllipticCurve | None = None) -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(curve or ec.SECP256R1())


def new_kid() -> str:
    # uuid4 without touching random state the harness forbids in workflow scripts;
    # here (real runtime) uuid4 is fine.
    return str(uuid.uuid4())


# --------------------------------------------------------------------------- #
# int <-> b64url                                                               #
# --------------------------------------------------------------------------- #
def _int_to_b64(n: int) -> str:
    length = (n.bit_length() + 7) // 8
    return b64url_encode(n.to_bytes(length, "big"))


def _b64_to_int(s: str) -> int:
    return int.from_bytes(b64url_decode(s), "big")


# --------------------------------------------------------------------------- #
# RSA public JWK <-> key                                                       #
# --------------------------------------------------------------------------- #
def rsa_public_jwk(pub: rsa.RSAPublicKey, kid: str | None = None) -> dict[str, Any]:
    numbers = pub.public_numbers()
    jwk = {
        "kty": "RSA",
        "e": _int_to_b64(numbers.e),
        "n": _int_to_b64(numbers.n),
        "kid": kid or new_kid(),
        "alg": "RS256",
        "use": "sig",
    }
    return jwk


def jwk_to_rsa_public(jwk: dict[str, Any]) -> rsa.RSAPublicKey:
    n = _b64_to_int(jwk["n"])
    e = _b64_to_int(jwk["e"])
    return rsa.RSAPublicNumbers(e, n).public_key()


def rsa_public_from_nums(n: int, e: int) -> rsa.RSAPublicKey:
    return rsa.RSAPublicNumbers(e, n).public_key()


# --------------------------------------------------------------------------- #
# PEM helpers                                                                  #
# --------------------------------------------------------------------------- #
def public_pem_spki(pub: rsa.RSAPublicKey | ec.EllipticCurvePublicKey) -> bytes:
    """X.509 SubjectPublicKeyInfo PEM — the format PortSwigger's algo-confusion
    labs expect when you use the public key AS the HMAC secret."""
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_pem_pkcs1(pub: rsa.RSAPublicKey) -> bytes:
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.PKCS1,
    )


def private_pem(priv) -> bytes:
    return priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_private_pem(data: bytes | str):
    if isinstance(data, str):
        data = data.encode()
    return serialization.load_pem_private_key(data, password=None)


def load_public_pem(data: bytes | str):
    if isinstance(data, str):
        data = data.encode()
    return serialization.load_pem_public_key(data)


# --------------------------------------------------------------------------- #
# JWKS document                                                                #
# --------------------------------------------------------------------------- #
def jwks_document(*jwks: dict[str, Any]) -> dict[str, Any]:
    return {"keys": list(jwks)}


def pem_variants(pub: rsa.RSAPublicKey) -> list[tuple[str, bytes]]:
    """Every plausible byte-exact representation of the public key that a
    vulnerable server might be feeding into HMAC. Byte-exactness is THE thing
    that makes algorithm-confusion work or fail."""
    spki = public_pem_spki(pub)
    pkcs1 = public_pem_pkcs1(pub)
    out: list[tuple[str, bytes]] = []
    for name, pem in (("spki", spki), ("pkcs1", pkcs1)):
        out.append((f"{name}+lf", pem))                       # as emitted (ends with \n)
        out.append((f"{name}+no-lf", pem.rstrip(b"\n")))      # trailing newline stripped
        out.append((f"{name}+crlf", pem.replace(b"\n", b"\r\n")))
    return out
