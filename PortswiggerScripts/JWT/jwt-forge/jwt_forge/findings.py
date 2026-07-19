"""Finding model + scan report (sqlmap/dalfox-style output)."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass
class Finding:
    attack: str
    title: str
    severity: str          # critical|high|medium|low|info
    confidence: str        # confirmed|firm|tentative
    detail: str
    evidence: str
    forged_token: str = ""
    remediation: str = ""


@dataclass
class ScanReport:
    target: str
    token_location: str = ""
    alg: str = ""
    baselines_distinguishable: bool = True
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, f: Finding) -> None:
        self.findings.append(f)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: SEVERITY.get(f.severity, 0), reverse=True)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, default=str)

    def to_markdown(self) -> str:
        lines = [
            f"# jwt-forge scan — {self.target}",
            "",
            f"- **Token location:** {self.token_location}",
            f"- **Algorithm:** `{self.alg}`",
            f"- **Baselines distinguishable:** {self.baselines_distinguishable}",
            f"- **Findings:** {len(self.findings)}",
            "",
        ]
        if self.notes:
            lines += ["## Notes", *[f"- {n}" for n in self.notes], ""]
        if not self.findings:
            lines += ["No JWT vulnerabilities detected with the current probes.", ""]
        for f in self.sorted_findings():
            lines += [
                f"## [{f.severity.upper()}] {f.title}  ({f.confidence})",
                f"- **Attack:** `{f.attack}`",
                f"- **Detail:** {f.detail}",
                f"- **Evidence:** {f.evidence}",
            ]
            if f.forged_token:
                lines += ["- **Forged token:**", "```", f.forged_token, "```"]
            if f.remediation:
                lines += [f"- **Fix:** {f.remediation}"]
            lines.append("")
        return "\n".join(lines)
