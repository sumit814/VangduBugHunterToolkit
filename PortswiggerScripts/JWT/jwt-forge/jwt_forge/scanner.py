"""Real-world JWT scanner — the sqlmap/dalfox-style engine.

Given a captured request (with a JWT somewhere in it), it:
  1. locates the token,
  2. calibrates accepted-vs-rejected baselines (differential oracle),
  3. mints a forged token per technique that KEEPS the identity claims but that
     a correct server must reject,
  4. reports each token the server wrongly accepts as a finding.

No target-specific "success string" is needed. The vulnerability signal is
"server accepted a token it should have rejected".
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from .attacks import ALL_ATTACKS, Context
from .differential import Differential
from .findings import Finding, ScanReport
from .http_target import TargetRequest
from .jwt_codec import JWT

# per-attack metadata for reporting
_META: dict[str, dict[str, str]] = {
    "unverified-signature": dict(sev="high", title="Signature not verified",
        fix="Always verify the JWS signature server-side; reject invalid signatures."),
    "alg-none": dict(sev="high", title="Unsigned token accepted (alg=none)",
        fix="Reject alg=none; require a signed token with an allow-listed algorithm."),
    "weak-secret": dict(sev="critical", title="Weak HMAC signing key (cracked)",
        fix="Use a long, random secret (>=256-bit) from a secure source."),
    "empty-secret": dict(sev="critical", title="Trivial/blank HMAC secret accepted",
        fix="Never use empty/guessable HMAC secrets."),
    "kid-traversal": dict(sev="high", title="kid header path traversal / injection",
        fix="Treat kid as an opaque key id; never use it as a filesystem path or SQL value."),
    "jwk-injection": dict(sev="high", title="Attacker JWK trusted from token header",
        fix="Ignore the token's embedded jwk; verify against pinned server keys only."),
    "jku-injection": dict(sev="high", title="Attacker jku (JWKS URL) trusted",
        fix="Do not fetch keys from a token-supplied jku; pin an allow-list of key URLs."),
    "algo-confusion": dict(sev="critical", title="Algorithm confusion (RS256->HS256)",
        fix="Bind each key to one algorithm; never feed an RSA public key into HMAC verify."),
    "algo-confusion-no-key": dict(sev="critical", title="Algorithm confusion (key recovered from tokens)",
        fix="Bind each key to one algorithm; rotate keys; never HMAC-verify with an RSA key."),
    "signature-strip": dict(sev="high", title="Stripped/empty signature accepted",
        fix="Require a present, valid signature for every request."),
}


@dataclass
class ScanOptions:
    proxy: str | None = None
    verify_tls: bool = True
    wordlist: str | None = None
    token_override: str | None = None
    second_token: str | None = None       # for algorithm-confusion-no-key
    exploit_server_url: str | None = None  # host jku JWKS somewhere target-reachable
    oob_wait: float = 2.0                  # seconds to wait for a jku callback
    verbose: bool = False


def _client(opts: ScanOptions) -> httpx.Client:
    kw: dict[str, Any] = {"timeout": 30, "verify": opts.verify_tls, "follow_redirects": False}
    if opts.proxy:
        kw["proxy"] = opts.proxy
    return httpx.Client(**kw)


def scan(target: TargetRequest, opts: ScanOptions, log=lambda *_: None) -> ScanReport:
    client = _client(opts)
    report = ScanReport(target=target.url)

    token = target.locate_token(opts.token_override)
    if not token:
        report.notes.append("No JWT found in the request (cookie/header/body). "
                            "Pass --token to point at it explicitly.")
        client.close()
        return report
    report.token_location = target.token_where
    try:
        jwt = JWT.parse(token)
    except Exception as e:  # noqa: BLE001
        report.notes.append(f"Value at {target.token_where} is not a parseable JWT: {e}")
        client.close()
        return report
    report.alg = jwt.alg
    log(f"[*] JWT found in {target.token_where}; alg={jwt.alg!r}, claims={list(jwt.payload)}")

    # 1) calibrate differential oracle
    diff = Differential(target, client, token)
    base = diff.calibrate()
    report.baselines_distinguishable = base.distinguishable
    log(f"[*] baseline accepted: HTTP {base.positive.status} len={base.positive.length} | "
        f"rejected: HTTP {base.negative.status} len={base.negative.length}")
    if not base.distinguishable:
        report.notes.append(
            "Accepted and rejected responses look identical on this endpoint — findings "
            "here are TENTATIVE. Point --request at an endpoint that behaves differently "
            "for authenticated vs anonymous users (e.g. an account/admin page).")

    # 1b) accept-all guard: a token with byte-identical claims but a corrupted
    # signature. If the server accepts THAT, it verifies nothing — every crypto
    # probe below would "pass" meaninglessly, so we report once and stop to keep
    # false positives out (this is what separates a real scanner from noise).
    control = _corrupt_sig(token)
    if control != token:
        try:
            accepted, reason = diff.classify(target.send(client, control))
        except Exception:  # noqa: BLE001
            accepted, reason = False, ""
        if accepted:
            conf = "confirmed" if base.distinguishable else "tentative"
            report.add(_finding("unverified-signature", conf,
                                "Server accepted a token whose signature was corrupted while "
                                f"the claims were left byte-identical ({reason}). Signatures are "
                                "not being verified, so ANY forged token is accepted.",
                                "corrupted-signature token accepted", control))
            report.notes.append("Accept-all detected: crypto-specific probes (weak secret, "
                                "algorithm confusion, jwk/jku/kid) were skipped — they would "
                                "all trivially 'pass' and mislead. Fix signature verification first.")
            client.close()
            return report

    # 2) context for the attack modules (detection mode: keep claims)
    ctx = Context(
        base_url=_origin(target.url),
        client=client,
        tamper_claims={},  # detection: identity preserved
        extra_tokens=[opts.second_token] if opts.second_token else [],
        exploit_server_url=opts.exploit_server_url,
        wordlist=opts.wordlist,
        log=log,
    )

    # 3) run every applicable technique
    for attack in ALL_ATTACKS:
        try:
            if not attack.applicable(jwt, ctx):
                continue
        except Exception as e:  # noqa: BLE001
            log(f"[{attack.name}] applicable() error: {e}")
            continue
        log(f"[*] probing {attack.name}")
        try:
            candidates = attack.forge(jwt, ctx)
        except Exception as e:  # noqa: BLE001
            log(f"[{attack.name}] forge() error: {e}")
            continue

        # weak-secret: a successful crack is a cryptographic proof by itself
        if attack.name == "weak-secret" and candidates:
            secret_note = candidates[0].note
            report.add(_finding(attack.name, "confirmed",
                                f"HMAC secret recovered from wordlist ({secret_note}). "
                                "An attacker can mint arbitrary valid tokens.",
                                "offline crack succeeded", candidates[0].token))
            continue

        hit = False
        for cand in candidates:
            if cand.token == token:
                continue  # identical to the real token -> not a probe
            try:
                resp = target.send(client, cand.token)
            except Exception as e:  # noqa: BLE001
                log(f"[{attack.name}] send error: {e}")
                continue
            accepted, reason = diff.classify(resp)
            if not accepted:
                continue

            # OOB confirmation for jku
            confidence = "firm" if base.distinguishable else "tentative"
            extra = ""
            if attack.name == "jku-injection" and ctx.oob_servers:
                time.sleep(opts.oob_wait)
                if any(s.was_fetched() for s in ctx.oob_servers):
                    confidence = "confirmed"
                    extra = " (target fetched attacker JWKS — OOB confirmed)"
                else:
                    extra = " (no OOB callback observed; target may not reach your host — " \
                            "use --exploit-server for an in-scope URL)"

            log(f"[+] {attack.name} ACCEPTED — {reason}{extra}")
            report.add(_finding(attack.name, confidence,
                                f"Server accepted a forged token. {reason}.{extra} "
                                f"Probe: {cand.note}.",
                                f"accepted forged token vs rejected baseline", cand.token))
            hit = True
            break
        if not hit:
            log(f"[-] {attack.name}: not accepted")

    # stop any OOB servers
    for s in ctx.oob_servers:
        try:
            s.stop()
        except Exception:
            pass
    client.close()
    return report


def _corrupt_sig(token: str) -> str:
    """Keep header+payload byte-identical; flip the signature so it's invalid."""
    parts = token.split(".")
    if len(parts) < 3 or not parts[2]:
        # no signature to corrupt (e.g. alg=none already) -> append junk sig
        return ".".join(parts[:2]) + ".Zm9yZ2Vk"
    sig = parts[2]
    flipped = ("B" if sig[0] != "B" else "C") + sig[1:]
    return f"{parts[0]}.{parts[1]}.{flipped}"


def _finding(attack: str, confidence: str, detail: str, evidence: str, token: str) -> Finding:
    m = _META.get(attack, dict(sev="medium", title=attack, fix=""))
    return Finding(attack=attack, title=m["title"], severity=m["sev"],
                   confidence=confidence, detail=detail, evidence=evidence,
                   forged_token=token, remediation=m.get("fix", ""))


def _origin(url: str) -> str:
    # scheme://host[:port]
    from urllib.parse import urlsplit
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"
