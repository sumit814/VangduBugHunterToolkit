"""
Base classes + shared context that every technique and discovery module
plugs into. THIS FILE IS THE CONTRACT — technique authors implement `Technique`.
"""
from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Iterable, Optional

from .models import Endpoint, Finding, Role
from .session import SessionManager
from .differential import compare, DiffResult, Verdict


@dataclass
class ScanContext:
    """Everything a technique needs to do its job. Passed to every module."""
    base_url: str
    sessions: SessionManager
    endpoints: list[Endpoint] = field(default_factory=list)
    # Markers that prove privileged content was reached (e.g. lab oracle text,
    # an admin-only button label). Techniques may add to this.
    success_markers: list[str] = field(default_factory=list)
    # Free-form shared scratch space between modules (e.g. leaked IDs).
    shared: dict = field(default_factory=dict)
    verbose: bool = False

    # --- convenience helpers techniques can lean on -------------------
    def roles_present(self) -> list[Role]:
        return self.sessions.available_roles()

    def diff(self, priv, test) -> DiffResult:
        return compare(priv, test, success_markers=self.success_markers)


class Technique(abc.ABC):
    """Base class for every access-control test module.

    Implementers MUST set `name`/`description` and implement `run`, yielding
    Finding objects. Keep modules stateless across targets — all state lives
    in the ScanContext passed to run().
    """

    name: str = "unnamed"
    description: str = ""
    # Severity hint for the category (individual findings may override).
    category: str = "access-control"
    # Whether this technique only READS (safe on production). Techniques that
    # send state-changing requests MUST leave this False so `--safe` skips them.
    # Default False = excluded from safe mode until explicitly reviewed/marked.
    read_only: bool = False

    @abc.abstractmethod
    def run(self, ctx: ScanContext) -> Iterable[Finding]:
        """Probe the target and yield Findings. Never raise on a single bad
        request — log and continue; the engine relies on best-effort coverage."""
        raise NotImplementedError

    # Small shared utilities --------------------------------------------
    @staticmethod
    def _verdict_to_confidence(diff: DiffResult):
        return diff.confidence

    def __repr__(self) -> str:
        return f"<Technique {self.name}>"
