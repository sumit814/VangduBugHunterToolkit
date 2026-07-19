# JWT Attack Techniques — reference

This maps every technique the tool implements to how it works, how the tool
**detects it on a real target** (not just labs), and sources. Detection is
differential: the tool learns the "accepted" vs "rejected" response shape, then
sends a token a correct server MUST reject — if the server accepts it, that is
the vulnerability.

## Sources
- PortSwigger Web Security Academy — JWT: https://portswigger.net/web-security/jwt
- PortSwigger — Algorithm confusion: https://portswigger.net/web-security/jwt/algorithm-confusion
- ticarpi/jwt_tool wiki (attack taxonomy): https://github.com/ticarpi/jwt_tool/wiki
- portswigger/sig2n & the rsa_sign2n technique (recover RSA pubkey from 2 JWTs)
- RFC 7515 (JWS), RFC 7517 (JWK), RFC 7519 (JWT)
- Auth0 — "Critical vulnerabilities in JSON Web Token libraries" (alg confusion origin)

---

## A. Signature not verified
**Bug:** server decodes the JWT but never checks the signature.
**Detection:** send a token with byte-identical claims but a corrupted signature.
Accepted ⇒ the server verifies nothing (this is the tool's *accept-all guard*: if
it fires, all crypto-specific probes are suppressed to avoid misleading findings).
**Lab:** JWT authentication bypass via unverified signature.

## B. alg=none
**Bug:** server honours `"alg":"none"` and accepts an unsigned token.
**Detection:** forge `{alg:none}` header, empty signature segment; also case
variants (`None`/`NONE`/`nOnE`) because some libs only block the exact string.
**Lab:** JWT authentication bypass via flawed signature verification.

## C. Weak HMAC secret
**Bug:** HS256 signed with a guessable secret.
**Detection/exploit:** crack `header.payload` + signature against a wordlist
(hashcat mode 16500 if present, else built-in HMAC brute force). A successful
crack is cryptographic proof by itself — the tool reports it *confirmed* without
even needing the differential oracle, then can re-sign arbitrary tokens.
**Lab:** JWT authentication bypass via weak signing key. Wordlist:
PortSwigger `jwt.secrets.list`.

## D. jwk header injection
**Bug:** server trusts a public key embedded in the token's own `jwk` header.
**Detection/exploit:** generate an RSA keypair, embed our public key as `jwk`,
sign with our private key. Accepted ⇒ server trusts attacker-supplied keys.
**Lab:** JWT authentication bypass via jwk header injection.

## E. jku header injection
**Bug:** server fetches verification keys from a URL in the token's `jku` header.
**Detection/exploit:** host a JWKS containing our public key at an
attacker-controlled URL (built-in server, or the PortSwigger exploit server via
`--exploit-server`), point `jku` at it, sign with our private key. The tool also
uses the JWKS fetch as an **out-of-band confirmation**: if the target actually
requests our JWKS, the finding is upgraded to *confirmed*.
**Lab:** JWT authentication bypass via jku header injection.

## F. kid header path traversal / injection
**Bug:** `kid` is used as a filename (or SQL value) to load the key.
**Detection/exploit:** point `kid` at `/dev/null` (⇒ empty key) and HS256-sign
with an empty secret; also SQLi/LFI `kid` variants that return an attacker-known
key. Accepted ⇒ traversal/injection into key selection.
**Lab:** JWT authentication bypass via kid header path traversal.

## G. Algorithm confusion — public key exposed
**Bug:** server verifies RS256 with an RSA public key but, if given an HS256
token, feeds that same public-key material into HMAC verification.
**Detection/exploit:** fetch the public key from common JWKS endpoints
(`/jwks.json`, `/.well-known/jwks.json`, …), convert JWK→PEM, then forge an
HS256 token using the **PEM bytes as the HMAC secret**. Byte-exactness is
everything, so the tool tries multiple encodings (SPKI vs PKCS1 × LF/no-LF/CRLF).
**Lab:** JWT authentication bypass via algorithm confusion.

## H. Algorithm confusion — no exposed key (sig2n)
**Bug:** same as G, but the public key is not published.
**Detection/exploit:** recover the RSA modulus from **two** RS256 tokens signed
by the same key. For each `(signature s, PKCS#1-v1.5 encoded message m)` pair,
`n | (sᵉ − m)`; with two pairs, `n | gcd(s1ᵉ − m1, s2ᵉ − m2)`. The tool brute
forces key length + exponent, strips small cofactors, validates each candidate
`n` by `pow(s, e, n) == m`, then runs attack G with each recovered key.
> **Important:** hash the *original* `header.payload` bytes as sent, never a
> re-encoded copy — re-encoding changes JSON spacing and breaks the maths.
> `e=65537` requires big-integer exponentiation of a ~16 MB number; install
> **gmpy2** (near-instant) — pure Python takes ~60 s/token and is skipped by
> default unless forced.
**Lab:** JWT authentication bypass via algorithm confusion with no exposed key.

---

## Extras (beyond the 8 labs)
- **empty-secret** — HS signed with a blank / single-space key.
- **signature-strip** — empty or removed signature segment.
- **x5c / x5u** self-signed cert injection (header pointers, same idea as jwk/jku).
- **exp/nbf tampering & replay** — decode flags expired/again-usable tokens.
