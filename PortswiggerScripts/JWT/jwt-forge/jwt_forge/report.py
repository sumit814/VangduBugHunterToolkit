"""Markdown + JSON reporting."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class AttemptRecord:
    attack: str
    note: str
    success: bool
    status: int
    matched: str | None = None


@dataclass
class RunReport:
    target: str
    protected_path: str
    original_header: dict[str, Any] = field(default_factory=dict)
    original_payload: dict[str, Any] = field(default_factory=dict)
    attempts: list[AttemptRecord] = field(default_factory=list)
    winning_attack: str | None = None
    winning_token: str | None = None
    solved: bool = False
    evidence_snippet: str = ""

    # -- serialisers ------------------------------------------------------ #
    def to_json(self) -> str:
        d = asdict(self)
        return json.dumps(d, indent=2, default=str)

    def to_markdown(self) -> str:
        lines = [
            f"# jwt-forge report — {self.target}",
            "",
            f"- **Protected path:** `{self.protected_path}`",
            f"- **Result:** {'✅ EXPLOITED' if self.winning_attack else '❌ not exploited'}",
        ]
        if self.winning_attack:
            lines += [
                f"- **Winning attack:** `{self.winning_attack}`",
                f"- **Solved banner seen:** {self.solved}",
            ]
        lines += [
            "",
            "## Original token",
            "```json",
            json.dumps({"header": self.original_header, "payload": self.original_payload}, indent=2),
            "```",
            "",
            "## Attempts",
            "",
            "| Attack | Note | Status | Success | Matched |",
            "|--------|------|--------|---------|---------|",
        ]
        for a in self.attempts:
            lines.append(
                f"| {a.attack} | {a.note} | {a.status} | {'yes' if a.success else 'no'} "
                f"| {a.matched or ''} |"
            )
        if self.winning_token:
            lines += ["", "## Winning token", "```", self.winning_token, "```"]
        if self.evidence_snippet:
            lines += ["", "## Evidence (response snippet)", "```", self.evidence_snippet, "```"]
        lines += [
            "",
            "## Remediation",
            "- Verify the JWT signature with a fixed, server-side algorithm allowlist "
            "(never trust the token's `alg`).",
            "- Reject `alg=none`; never accept unsigned tokens.",
            "- Use a strong, high-entropy signing secret for HMAC.",
            "- Ignore attacker-supplied `jwk`, `jku`, `kid`, `x5c`, `x5u` header pointers; "
            "pin trusted keys.",
            "- Separate asymmetric verification keys from any HMAC key path "
            "(prevents algorithm confusion).",
        ]
        return "\n".join(lines)
