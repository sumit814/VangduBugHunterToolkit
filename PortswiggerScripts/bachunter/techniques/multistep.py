"""
Multi-step process access-control technique.

Many privileged actions are split across a wizard: a setup step, a review
step, and a final *confirm*/commit step. Developers frequently guard the
early steps (you can't even see the form unless you're an admin) but forget
to re-check authorization on the LAST step — the one that actually mutates
state. An attacker who knows the shape of the confirmation request can POST
it directly, skipping every earlier (guarded) step.

Heuristic, in three moves:

  1. Group discovered endpoints into candidate flows — same path prefix, with
     ordered *step markers* (``step=1``/``step=2``, ``/step1`` ``/step2``,
     ``confirm``/``commit``/``finish``, ``action=`` sequences).
  2. For each flow, treat the highest-ordered / confirm-like endpoint as the
     privileged FINAL step. Establish ground truth by replaying it as ADMIN.
  3. Replay that SAME final step as USER (and ANON) *directly*, without doing
     the earlier setup steps. If the low-priv identity reaches it (differential
     says MISSING_AC, a success_marker matches, or state visibly changes) the
     final step is missing access control.

This module is heuristic: there is no way to be sure the earlier steps were
truly required without driving the full flow, so confidence stays TENTATIVE
unless a success_marker fires (then the differential engine promotes it).
"""
from __future__ import annotations

import re
from typing import Iterable, Optional
from urllib.parse import urlsplit

from ..core.base import ScanContext, Technique
from ..core.differential import Verdict
from ..core.models import (
    Confidence,
    Endpoint,
    Finding,
    HttpExchange,
    Role,
    Severity,
)

# Words that mark the COMMITTING / final step of a flow. Higher in the list is
# not "more final" — presence is what matters, ordering is handled separately.
_CONFIRM_MARKERS = (
    "confirm", "commit", "finish", "complete", "finalize", "finalise",
    "submit", "checkout", "place-order", "placeorder", "apply", "execute",
    "approve", "process", "purchase", "pay",
)
# Words that mark an EARLY / setup step we expect to be skipped.
_SETUP_MARKERS = (
    "start", "begin", "step1", "step-1", "review", "select", "choose",
    "details", "cart", "setup",
)
# Param names commonly used to carry the step index.
_STEP_PARAMS = ("step", "stage", "phase", "page", "action", "wizard")


def _path(url: str) -> str:
    return urlsplit(url).path.rstrip("/") or "/"


def _prefix(url: str) -> str:
    """The path with its last segment dropped — a flow's shared root."""
    p = _path(url)
    if "/" not in p.strip("/"):
        return p
    return p.rsplit("/", 1)[0] or "/"


def _step_rank(ep: Endpoint) -> Optional[int]:
    """Best-effort numeric ordering for a step. Higher == closer to the end.

    Returns None when the endpoint shows no step signal at all.
    """
    blob = " ".join(
        [_path(ep.url)]
        + [f"{k}={v}" for k, v in ep.params.items()]
        + ([ep.body] if ep.body else [])
    ).lower()

    # Explicit step=N / stepN gives the cleanest ordering.
    for sp in _STEP_PARAMS:
        m = re.search(rf"{sp}[=/_-]?(\d+)", blob)
        if m:
            return int(m.group(1)) * 10
    m = re.search(r"step[\s_/-]?(\d+)", blob)
    if m:
        return int(m.group(1)) * 10

    # Confirm-like words sit at the end; setup-like words sit at the start.
    if any(w in blob for w in _CONFIRM_MARKERS):
        return 9000
    if any(w in blob for w in _SETUP_MARKERS):
        return 1
    return None


def _looks_final(ep: Endpoint) -> bool:
    blob = (_path(ep.url) + " " + " ".join(ep.params) + " " +
            (ep.body or "")).lower()
    return any(w in blob for w in _CONFIRM_MARKERS)


class MultiStepTechnique(Technique):
    """Detect missing access control on a single step of a multi-step flow."""

    name = "multistep-process"
    description = (
        "Skip the guarded setup steps of a multi-step flow and invoke the "
        "final/confirm step directly as a low-privilege user."
    )
    category = "access-control"

    def run(self, ctx: ScanContext) -> Iterable[Finding]:
        roles = ctx.roles_present()
        # We need an ADMIN ground truth and at least one low-priv identity.
        if Role.ADMIN not in roles:
            return
        low_roles = [r for r in (Role.USER, Role.SECOND_USER, Role.ANON)
                     if r in roles]
        if not low_roles:
            return

        admin = ctx.sessions.client_for(Role.ADMIN)
        if admin is None:
            return

        for flow_root, final_step in self._candidate_final_steps(ctx.endpoints):
            try:
                yield from self._probe_final_step(
                    ctx, admin, low_roles, flow_root, final_step
                )
            except Exception as exc:  # never raise out of run()
                if ctx.verbose:
                    print(f"[multistep] {final_step.key()} errored: {exc}")
                continue

    # ----- flow detection ---------------------------------------------
    def _candidate_final_steps(
        self, endpoints: list[Endpoint]
    ) -> list[tuple[str, Endpoint]]:
        """Group endpoints into flows and pick the final step of each.

        Returns (flow_root, final_step_endpoint) pairs, de-duplicated.
        """
        groups: dict[str, list[Endpoint]] = {}
        for ep in endpoints:
            rank = _step_rank(ep)
            if rank is None:
                continue
            groups.setdefault(_prefix(ep.url), []).append(ep)

        out: list[tuple[str, Endpoint]] = []
        seen: set[str] = set()
        for root, members in groups.items():
            # A real multi-step flow shows >1 step OR an explicit confirm step.
            finals = [e for e in members if _looks_final(e)]
            multistep = len(members) > 1 or finals
            if not multistep:
                continue
            # Prefer an explicit confirm-like step; else the highest-ranked one.
            if finals:
                # A state-changing verb on the confirm step is the juiciest.
                finals.sort(key=lambda e: (e.method.upper() != "GET",), reverse=True)
                final = finals[0]
            else:
                final = max(members, key=lambda e: _step_rank(e) or 0)
            k = final.key()
            if k in seen:
                continue
            seen.add(k)
            out.append((root, final))
        return out

    # ----- probing -----------------------------------------------------
    def _probe_final_step(
        self,
        ctx: ScanContext,
        admin,
        low_roles: list[Role],
        flow_root: str,
        final: Endpoint,
    ) -> Iterable[Finding]:
        # 1) ADMIN ground truth: hit the final step directly.
        priv = self._invoke(admin, final, Role.ADMIN)
        if priv is None or priv.error or priv.status == 0:
            return  # no usable baseline

        for role in low_roles:
            client = ctx.sessions.client_for(role)
            if client is None:
                continue
            test = self._invoke(client, final, role)
            if test is None:
                continue

            diff = ctx.diff(priv, test)
            if diff.verdict is not Verdict.MISSING_AC:
                continue

            # Differential promotes to CERTAIN/FIRM when a success_marker or a
            # near-identical body fires; otherwise this stays TENTATIVE because
            # we cannot prove the skipped steps were genuinely required.
            confidence = diff.confidence
            if confidence < Confidence.FIRM:
                confidence = Confidence.TENTATIVE

            step_label = self._describe_step(final)
            yield Finding(
                title=f"Missing access control on final step of multi-step flow "
                      f"({role.value} can {final.method} {_path(final.url)})",
                technique=self.name,
                severity=Severity.HIGH,
                confidence=confidence,
                url=final.url,
                detail=(
                    f"The {role.value} identity invoked the {step_label} of the "
                    f"flow rooted at '{flow_root}' DIRECTLY, without performing "
                    f"the earlier setup steps that normally precede it. The "
                    f"low-privilege response matched the ADMIN ground-truth "
                    f"baseline: {diff.reason} "
                    f"(similarity={diff.similarity:.2f}). The committing step "
                    f"'{_path(final.url)}' therefore appears to lack its own "
                    f"authorization check — an attacker can skip the guarded "
                    f"earlier steps and trigger the privileged action."
                ),
                remediation=(
                    "Enforce authorization on EVERY step of a multi-step flow, "
                    "especially the final state-changing/confirm step. Do not "
                    "rely on the user having passed through guarded earlier "
                    "steps; re-verify the caller's role and that the flow's "
                    "server-side state was legitimately established before "
                    "committing the action."
                ),
                evidence=[priv, test],
                extra={
                    "flow_root": flow_root,
                    "final_step": final.key(),
                    "low_priv_role": role.value,
                    "verdict": diff.verdict.value,
                    "similarity": round(diff.similarity, 3),
                },
            )

    # ----- helpers -----------------------------------------------------
    def _invoke(
        self, client, ep: Endpoint, role: Role
    ) -> Optional[HttpExchange]:
        """Replay an endpoint through one identity. Best-effort, never raises."""
        try:
            method = (ep.method or "GET").upper()
            kwargs: dict = {"role": role.value, "allow_redirects": False}
            if method == "GET":
                if ep.params:
                    kwargs["params"] = ep.params
            else:
                if ep.body is not None:
                    kwargs["data"] = ep.body
                    if ep.content_type:
                        kwargs["headers"] = {"Content-Type": ep.content_type}
                elif ep.params:
                    kwargs["data"] = ep.params
            return client.request(method, ep.url, **kwargs)
        except Exception:
            return None

    @staticmethod
    def _describe_step(ep: Endpoint) -> str:
        if _looks_final(ep):
            return "confirm/commit step"
        rank = _step_rank(ep)
        if rank and rank >= 10 and rank < 9000:
            return f"final ordered step (~step {rank // 10})"
        return "final step"
