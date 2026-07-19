"""
Engine — orchestrates a full BAC assessment:

  scan mode:  discover endpoints -> log in each role -> run every technique
              -> dedupe/rank -> emit JSON+HTML report
  lab  mode:  hand off to the PortSwigger auto-solver
  auto mode:  sniff the target; if it's a Web Security Academy lab, solve it,
              otherwise fall back to a scan.

The engine is deliberately resilient: one failing module never aborts the run.
"""
from __future__ import annotations

import traceback
from dataclasses import dataclass
from typing import Optional

from .core.config import Config
from .core.models import Role, Finding
from .core.session import SessionManager
from .core.base import ScanContext
from .core.vault import Vault, Account

from .discovery.crawler import Crawler
from .discovery.wordlist import ForcedBrowse
from .discovery.params import ParamMiner

from .techniques.idor import IdorTechnique
from .techniques.priv_esc import PrivEscTechnique
from .techniques.mass_assignment import MassAssignmentTechnique
from .techniques.header_bypass import HeaderBypassTechnique
from .techniques.method_tamper import MethodTamperTechnique
from .techniques.multistep import MultiStepTechnique
from .techniques.referer import RefererTechnique
from .techniques.api_idor import ApiIdorTechnique
from .techniques.graphql import GraphqlTechnique
from .techniques.cookie_jwt import CookieJwtTamperTechnique
from .techniques.param_pollution import ParamPollutionTechnique
from .techniques.verb_fuzz import VerbFuzzTechnique
from .techniques.auth_drop_universal import UniversalAuthDropTechnique
from .techniques.open_redirect import OpenRedirectTechnique

from .reporting import report as reporting
from .labs import portswigger


TECHNIQUES = [
    # Core BAC
    IdorTechnique, PrivEscTechnique, MassAssignmentTechnique,
    HeaderBypassTechnique, MethodTamperTechnique, MultiStepTechnique,
    RefererTechnique,
    # API-layer
    ApiIdorTechnique, GraphqlTechnique,
    # Advanced
    CookieJwtTamperTechnique, ParamPollutionTechnique, VerbFuzzTechnique,
    UniversalAuthDropTechnique,
    # Redirect / chain-to-ATO
    OpenRedirectTechnique,
]

_ROLE_MAP = {"admin": Role.ADMIN, "user": Role.USER, "user2": Role.SECOND_USER}


class _RoleScopedSessions:
    """Wrap a SessionManager so the crawler (which asks for Role.USER) is
    served a chosen role's client instead. Lets us crawl from the admin
    identity to discover privileged links without touching the crawler."""

    def __init__(self, sm: "SessionManager", as_role: Role):
        self._sm = sm
        self._as = as_role

    def client_for(self, role):
        if role in (Role.USER, Role.ANON):
            return self._sm.client_for(self._as)
        return self._sm.client_for(role)

    def is_authenticated(self, role):
        if role == Role.USER:
            return self._as == Role.ANON or self._sm.is_authenticated(self._as)
        return self._sm.is_authenticated(role)

    def available_roles(self):
        return self._sm.available_roles()

    def __getattr__(self, item):
        return getattr(self._sm, item)


@dataclass
class EngineResult:
    mode: str
    target: str
    findings: list[Finding]
    report_paths: dict
    lab_result: Optional[portswigger.SolveResult] = None


class Engine:
    def __init__(self, cfg: Config, vault: Optional[Vault] = None, log=print):
        self.cfg = cfg
        self.vault = vault or Vault()
        self.log = log

    # ----- mode routing -----------------------------------------------
    def run(self) -> EngineResult:
        mode = self.cfg.mode
        if mode == "auto":
            mode = "lab" if self._looks_like_lab() else "scan"
            self.log(f"[auto] detected mode: {mode}")
        if mode == "lab":
            return self._run_lab()
        if mode == "replay" or self.cfg.capture_file:
            return self._run_replay()
        return self._run_scan()

    def _looks_like_lab(self) -> bool:
        from .labs import portswigger_probe as probe
        # Host check first (cheap, no request).
        if probe.is_academy_host(self.cfg.target):
            return True
        # Fallback: fetch once and sniff the body for the Academy lab widget /
        # title fingerprints (handles mirrors and custom CNAMEs).
        try:
            from .core.http import HttpClient
            ex = HttpClient(verify_tls=self.cfg.verify_tls,
                            user_agent=self.cfg.user_agent).get(self.cfg.target)
            return probe.is_academy_host(self.cfg.target, ex.body or "")
        except Exception:
            return False

    # ----- lab mode ---------------------------------------------------
    def _run_lab(self) -> EngineResult:
        self.log("[lab] solving PortSwigger BAC lab ...")
        res = portswigger.solve(self.cfg.target, throttle=self.cfg.throttle,
                                proxy=self.cfg.proxy, user_agent=self.cfg.user_agent)
        self.log(str(res))
        return EngineResult("lab", self.cfg.target, [], {}, lab_result=res)

    # ----- scan mode --------------------------------------------------
    def _collect_sessions(self) -> SessionManager:
        sm = SessionManager(
            self.cfg.target, verify_tls=self.cfg.verify_tls,
            throttle=self.cfg.throttle, proxy=self.cfg.proxy,
            user_agent=self.cfg.user_agent, safe_mode=self.cfg.safe_mode,
        )
        sm.discover_login()
        accounts = self.vault.ensure_accounts(self.cfg.target, self.cfg.roles)
        for role_str, account in accounts.items():
            role = _ROLE_MAP.get(role_str)
            if not role:
                continue
            ms = sm.login(role, account)
            self.log(f"[session] {role_str}: "
                     f"{'authenticated' if ms.authenticated else 'NOT authenticated'}")
        return sm

    def _discover(self, sm: SessionManager):
        endpoints = []
        # Crawl from EVERY authenticated identity, not just the default one:
        # an admin session exposes privileged links (delete/upgrade/promote)
        # that a low-priv crawl never sees — and those are exactly the URLs we
        # then replay as the low-priv identity. (This is the Autorize pattern.)
        crawler = Crawler()
        # Crawl from every identity. Crucially this includes SECOND_USER (B):
        # B's own crawl surfaces B's private object references (orders, account,
        # docs) which the IDOR module then tries to reach FROM A's session —
        # the strongest cross-account horizontal test.
        for role in (Role.ADMIN, Role.USER, Role.SECOND_USER, Role.ANON):
            if sm.client_for(role) is None:
                continue
            if role != Role.ANON and not sm.is_authenticated(role):
                continue
            try:
                # Temporarily make this role the crawl identity.
                found = crawler.crawl(self.cfg.target, _RoleScopedSessions(sm, role),
                                      self.cfg.max_endpoints, self.cfg.crawl_depth)
                # Tag which identity discovered each endpoint — the IDOR module
                # uses this to know an object reference belongs to B.
                for ep in found:
                    ep.discovered_by = role.value
                endpoints += found
            except Exception as e:
                self.log(f"[discovery] crawl as {role.value} failed: {e}")
        # Forced-browse enumerates a path wordlist — that reads like "scraping"
        # to strict programs, so skip it in safe mode (crawl + JS + sitemap still
        # give broad, legitimate coverage).
        if not self.cfg.safe_mode:
            try:
                endpoints += ForcedBrowse().discover(self.cfg.target, sm)
            except Exception as e:
                self.log(f"[discovery] forced-browse failed: {e}")
        else:
            self.log("[discovery] safe-mode: skipping forced-browse wordlist "
                     "(no scraping-style enumeration)")

        # Dedupe by Endpoint.key().
        seen, unique = set(), []
        for ep in endpoints:
            k = ep.key()
            if k not in seen:
                seen.add(k)
                unique.append(ep)
        try:
            ParamMiner().enrich(unique)
        except Exception as e:
            self.log(f"[discovery] param-mining failed: {e}")

        # Inject identity values into id-like endpoints so IDOR has a concrete
        # "other user" to pivot to even if no link exposed one.
        unique = self._seed_identity_params(unique, sm)

        # Crawlers only see GET links, but state-changing actions
        # (delete/upgrade/promote/confirm) are usually POSTed. Generate POST
        # variants of action-like GET endpoints so method-tamper and multistep
        # have a canonical request to reason about. Skipped in safe mode — those
        # variants exist only to exercise state-changing techniques.
        if not self.cfg.safe_mode:
            unique = self._generate_action_variants(unique)

        self.log(f"[discovery] {len(unique)} unique endpoints "
                 f"({sum(1 for e in unique if e.interesting_params)} with sensitive params)")
        return unique[: self.cfg.max_endpoints]

    _ACTION_HINTS = (
        "delete", "remove", "upgrade", "promote", "demote", "grant", "revoke",
        "ban", "block", "disable", "enable", "approve", "reject", "confirm",
        "role", "admin/", "/admin",
    )

    def _generate_action_variants(self, endpoints):
        """Add POST variants of GET action endpoints, and seed multi-step
        confirm params, so verb-tamper / multistep modules have a canonical
        privileged request to test."""
        from .core.models import Endpoint
        have = {e.key() for e in endpoints}
        extra = []
        for ep in endpoints:
            url_l = ep.url.lower()
            is_action = any(h in url_l for h in self._ACTION_HINTS)
            if not is_action:
                continue
            # POST mirror of a GET action.
            if ep.method.upper() == "GET":
                clone = Endpoint(
                    method="POST", url=ep.url, params=dict(ep.params),
                    body=ep.body, content_type=ep.content_type,
                    source="action-variant",
                    interesting_params=list(ep.interesting_params),
                )
                if clone.key() not in have:
                    have.add(clone.key())
                    extra.append(clone)
            # Multi-step: add a 'confirmed=true' variant for confirm/promote flows.
            if any(h in url_l for h in ("promote", "confirm", "upgrade")):
                params = {**ep.params, "confirmed": "true", "action": "upgrade"}
                clone = Endpoint(
                    method="POST", url=ep.url, params=params,
                    source="multistep-variant",
                    interesting_params=list(ep.interesting_params),
                )
                if clone.key() not in have:
                    have.add(clone.key())
                    extra.append(clone)
        return endpoints + extra

    def _seed_identity_params(self, endpoints, sm):
        """For endpoints whose interesting_params include an id-like field,
        ensure the param carries a real identity value so techniques can pivot."""
        from .core.models import Endpoint
        accounts = self.vault.get_accounts(self.cfg.target)
        identities = [a.username for a in accounts.values()]
        # PortSwigger labs convention: carlos is the canonical victim.
        for guess in ("carlos", "administrator", "admin"):
            if guess not in identities:
                identities.append(guess)
        id_names = {"id", "uid", "userid", "user_id", "user", "account",
                    "profileid", "customerid"}
        extra = []
        for ep in endpoints:
            id_param = next((p for p in ep.params if p.lower() in id_names), None)
            if not id_param and ep.interesting_params:
                id_param = next((p for p in ep.interesting_params
                                 if p.lower() in id_names), None)
            if not id_param:
                continue
            for ident in identities:
                if ep.params.get(id_param) == ident:
                    continue
                clone = Endpoint(
                    method=ep.method, url=ep.url,
                    params={**ep.params, id_param: ident},
                    body=ep.body, content_type=ep.content_type,
                    source="identity-seed",
                    interesting_params=list(ep.interesting_params) or [id_param],
                )
                extra.append(clone)
        return endpoints + extra

    def _run_scan(self) -> EngineResult:
        self.log(f"[scan] target: {self.cfg.target}")
        sm = self._collect_sessions()
        endpoints = self._discover(sm)

        ctx = ScanContext(
            base_url=self.cfg.target, sessions=sm, endpoints=endpoints,
            success_markers=list(self.cfg.success_markers), verbose=self.cfg.verbose,
        )
        # Seed identities for IDOR. Include our own accounts AND any identity
        # values that surfaced during discovery (e.g. a 'carlos' username found
        # in a link or seeded into an id param) so horizontal-access modules
        # have a concrete "other user" to pivot to.
        accounts = self.vault.get_accounts(self.cfg.target)
        identities = {r: a.username for r, a in accounts.items()}
        id_names = {"id", "uid", "userid", "user_id", "user", "username",
                    "account", "profileid", "customerid", "orderid", "order_id",
                    "docid", "doc", "fileid", "invoiceid", "ticketid"}
        own = set(identities.values())

        # Object references B (SECOND_USER) discovered are the gold standard:
        # A will try to reach exactly these. Collect their id-values first.
        b_objects: set[str] = set()
        discovered: set[str] = set()
        for ep in endpoints:
            for pname, pval in ep.params.items():
                if pname.lower() not in id_names or not pval:
                    continue
                discovered.add(pval)
                if ep.discovered_by == Role.SECOND_USER.value:
                    b_objects.add(pval)

        # Priority order for "the other user's objects": things only B saw,
        # then any discovered non-self username, then discovered numeric/opaque ids.
        victims_named = sorted(v for v in (discovered - own) if not v.isdigit())
        victims_all = sorted((b_objects | (discovered - own)),
                             key=lambda v: (v not in b_objects, v))
        if victims_all:
            existing = identities.get("user2")
            merged = ([existing] if isinstance(existing, str) else list(existing or []))
            for v in victims_all:
                if v not in merged:
                    merged.append(v)
            identities["user2"] = merged
        ctx.shared["identities"] = identities
        ctx.shared["victim_candidates"] = victims_named
        ctx.shared["b_objects"] = sorted(b_objects)

        techniques = TECHNIQUES
        if self.cfg.safe_mode:
            techniques = [t for t in TECHNIQUES if getattr(t, "read_only", False)]
            skipped = [t.name for t in TECHNIQUES if not getattr(t, "read_only", False)]
            self.log(f"[safe-mode] read-only techniques only "
                     f"({len(techniques)} run, skipped state-changing: {', '.join(skipped)})")

        findings: list[Finding] = []
        for tech_cls in techniques:
            tech = tech_cls()
            try:
                produced = list(tech.run(ctx))
                findings.extend(produced)
                self.log(f"[technique] {tech.name}: {len(produced)} finding(s)")
            except Exception as e:
                self.log(f"[technique] {tech.name} crashed: {e}")
                if self.cfg.verbose:
                    self.log(traceback.format_exc())

        paths = reporting.emit(findings, self.cfg.target, self.cfg.out_dir)
        self.log(f"[report] {paths['count']} finding(s) -> {paths['json']} | {paths['html']}")
        return EngineResult("scan", self.cfg.target, paths["findings"], paths)

    @staticmethod
    def _object_ref(c) -> Optional[str]:
        """Return a concrete object identifier the captured request targets — a
        numeric id / UUID / long token in the URL path or params — or None for a
        bare (non-object) endpoint. Used to judge whether a state-changing replay
        acts on a SPECIFIC object (high signal) vs just creates the caller's own."""
        import re as _re
        from urllib.parse import urlsplit, parse_qs
        sp = urlsplit(c.url)
        segs = [s for s in sp.path.split("/") if s]
        uuid = _re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", _re.I)
        # Priority 1: a UUID segment.
        for seg in segs:
            if uuid.match(seg):
                return seg
        # Priority 2: a purely numeric id (>=2 digits).
        for seg in segs:
            if seg.isdigit() and len(seg) >= 2:
                return seg
        # Priority 3: a long opaque token that actually LOOKS like an id — it
        # must contain a digit (real ids do) so we don't match plain words like
        # "appointments" / "dashboard".
        for seg in segs:
            if len(seg) >= 8 and _re.fullmatch(r"[A-Za-z0-9_\-]+", seg) \
                    and any(ch.isdigit() for ch in seg):
                return seg
        # Query params carrying an id value.
        for vals in parse_qs(sp.query).values():
            v = vals[0] if vals else ""
            if uuid.match(v) or (v.isdigit() and len(v) >= 2):
                return v
        # A form / JSON body id.
        if c.body:
            m = _re.search(r'"?id"?\s*[:=]\s*"?(\d{2,}|[0-9a-f]{8}-[0-9a-f-]{8,})', c.body, _re.I)
            if m:
                return m.group(1)
        return None

    # ----- replay mode (the Autorize workflow) ------------------------
    def _run_replay(self) -> EngineResult:
        """Replay captured traffic (browsed as Account A) as every lower-privilege
        identity (B / anon) and diff each response against A's recorded baseline.

        This tests the app's REAL surface — exactly the requests it makes in
        practice — which is where genuine IDOR/BAC bounties live. Access-control
        knowledge is not needed: we only reason about the difference between what
        A saw and what B/anon see for the identical request."""
        from .core.capture import load_captures
        from .core.differential import compare, Verdict, _looks_denied
        from .core.models import Finding, Severity, Confidence

        path = self.cfg.capture_file
        self.log(f"[replay] loading captured traffic: {path}")
        try:
            text = open(path, "r", encoding="utf-8", errors="replace").read()
        except Exception as e:
            self.log(f"[replay] cannot read capture file: {e}")
            return EngineResult("replay", self.cfg.target, [], {"count": 0, "findings": []})

        captures = load_captures(text)
        # Keep only requests to the target host, drop static assets, dedupe.
        from urllib.parse import urlsplit
        target_host = (urlsplit(self.cfg.target).hostname or "").lower()
        seen, requests = set(), []
        for c in captures:
            host = (urlsplit(c.url).hostname or "").lower()
            if target_host and host and host != target_host:
                continue
            if c.looks_static():
                continue
            if c.key() in seen:
                continue
            seen.add(c.key())
            requests.append(c)
        self.log(f"[replay] {len(requests)} unique in-scope requests "
                 f"(from {len(captures)} captured)")

        # Log in the low-privilege identities we will replay AS.
        sm = self._collect_sessions()
        markers = list(self.cfg.success_markers)

        # The identities to replay as: a second account (B) if available, and anon.
        replay_roles = []
        if sm.is_authenticated(Role.SECOND_USER):
            replay_roles.append(("Account B", Role.SECOND_USER))
        replay_roles.append(("anonymous", Role.ANON))

        # Optional fresh Account-A baseline: if A (user) is authenticated we
        # re-fetch each request live as A (more reliable than the recorded body,
        # which may be stale). Otherwise we fall back to the captured response.
        a_client = sm.client_for(Role.USER) if sm.is_authenticated(Role.USER) else None
        if a_client:
            self.log("[replay] using live Account-A session as fresh baseline")
        else:
            self.log("[replay] using recorded responses as Account-A baseline")

        findings: list[Finding] = []
        REM = ("Enforce an object-level authorization check on the server for "
               "every request: verify the authenticated principal owns (or may "
               "access) the referenced object before returning it.")
        REM_WRITE = ("Enforce object-level authorization on EVERY state-changing "
                     "action: before deleting / updating / revoking an object, "
                     "verify the authenticated user is permitted to modify THAT "
                     "specific object server-side. Never trust the client to "
                     "scope the action.")
        _STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
        if self.cfg.safe_mode:
            self.log("[replay] safe-mode ON: state-changing requests are blocked "
                     "(read-only diff only)")

        for c in requests:
            headers = c.replay_headers()
            method = c.method.upper()

            # ---------- state-changing (delete/revoke/update) test ----------
            # Can a lower-priv identity perform A's OWN captured action on A's
            # object? We do NOT replay it as A (that would repeat the delete);
            # we only fire it as B/anon and check accepted-vs-denied. This runs
            # only on the exact requests YOU captured on YOUR object — never a
            # blind spray. In --safe mode the HTTP layer blocks these entirely.
            if method in _STATE_CHANGING:
                obj = self._object_ref(c)
                for label, role in replay_roles:
                    client = sm.client_for(role)
                    if client is None:
                        continue
                    p = urlsplit(c.url).path
                    self.log(f"[replay] {method} {p} as {label} "
                             f"(on your captured object{': '+obj if obj else ''})")
                    test = client.request(method, c.url, headers=headers,
                                          data=c.body, allow_redirects=False,
                                          role=role.value)
                    if test is None or test.error or test.status == 0:
                        continue                      # blocked/failed — no harm
                    if _looks_denied(test) or not (200 <= test.status < 400):
                        continue                      # good: the write was rejected
                    # Accepted. Strong only when it targets a specific object.
                    conf = Confidence.FIRM if obj else Confidence.TENTATIVE
                    sev = Severity.HIGH if obj else Severity.MEDIUM
                    verb = {"DELETE": "delete", "PUT": "modify", "PATCH": "modify",
                            "POST": "act on"}.get(method, "modify")
                    findings.append(Finding(
                        title=(f"BAC (state-changing): {label} can {verb} "
                               f"{p}" + (f" (object {obj})" if obj else "")),
                        technique="replay-action",
                        severity=sev, confidence=conf, url=c.url,
                        detail=(f"A {method} request Account A used on "
                                f"{'its object '+obj if obj else 'this endpoint'} was "
                                f"replayed as {label} and ACCEPTED (status "
                                f"{test.status}, not denied). A lower-privilege "
                                f"identity can {verb} "
                                f"{'another user’s object' if obj else 'via this action'} "
                                f"— horizontal privilege escalation through a "
                                f"state-changing action. Verify against a freshly "
                                f"created object you own before reporting."),
                        remediation=REM_WRITE,
                        evidence=[test],
                        extra={"replayed_as": label, "method": method,
                               "object": obj, "status": test.status,
                               "poc": test.as_curl()},
                    ))
                    self.log(f"[replay] ACTION-BAC: {label} {method} ACCEPTED "
                             f"(status {test.status}) — verify manually")
                continue

            # ---------- idempotent (read) test: baseline + diff ----------
            if a_client is not None:
                base = a_client.request(method, c.url, headers=headers,
                                        data=c.body, allow_redirects=False,
                                        role=Role.USER.value)
            else:
                from .core.models import HttpExchange
                base = HttpExchange(method=method, url=c.url,
                                    status=c.resp_status, body=c.resp_body,
                                    response_headers=c.resp_headers,
                                    role="captured-A")
            if base.status == 0 or base.status >= 400:
                continue

            for label, role in replay_roles:
                client = sm.client_for(role)
                if client is None:
                    continue
                test = client.request(method, c.url, headers=headers,
                                      data=c.body, allow_redirects=False,
                                      role=role.value)
                diff = compare(base, test, success_markers=markers)
                if diff.verdict != Verdict.MISSING_AC:
                    continue
                path_only = urlsplit(c.url).path
                sev = Severity.HIGH if label == "anonymous" else Severity.MEDIUM
                findings.append(Finding(
                    title=f"Broken access control: {label} can access "
                          f"{method} {path_only}",
                    technique="replay-autorize",
                    severity=sev,
                    confidence=diff.confidence,
                    url=c.url,
                    detail=(f"A request captured as Account A was replayed as "
                            f"{label}; the response was equivalent to A's "
                            f"({diff.reason}). The server did not enforce an "
                            f"access-control check for this request — {label} "
                            f"obtained data/functionality that should require "
                            f"A's privileges."),
                    remediation=REM,
                    evidence=[base, test],
                    extra={
                        "replayed_as": label,
                        "similarity": round(diff.similarity, 3),
                        "baseline": "live-A" if a_client else "recorded-A",
                        "poc": test.as_curl(),
                    },
                ))
                self.log(f"[replay] BAC: {label} -> {method} {path_only} "
                         f"({diff.confidence.label()})")

        paths = reporting.emit(findings, self.cfg.target, self.cfg.out_dir)
        self.log(f"[report] {paths['count']} finding(s) -> {paths['json']} | {paths['html']}")
        return EngineResult("replay", self.cfg.target, paths["findings"], paths)
