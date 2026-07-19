"""Data model for a single job posting."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from typing import Optional


# Category constants
SOC = "SOC"      # Blue team
VAPT = "VAPT"    # Red team
OTHER = "OTHER"


@dataclass
class JobPosting:
    title: str
    company: str
    location: str
    url: str
    source: str                      # linkedin / greenhouse / lever / remoteok
    category: str = OTHER            # SOC / VAPT / OTHER
    description: str = ""
    posted_at: str = ""              # human-readable date string if available
    age_seconds: Optional[int] = None
    emails: list[str] = field(default_factory=list)
    company_type: str = ""           # "Startup" / "MNC" / "" (unknown)
    score: int = 0
    score_breakdown: dict = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Stable ID for dedup + 'seen' tracking.

        Based on company + normalized title, NOT the URL, because the same
        job is often reposted at different URLs.
        """
        key = f"{self.company.strip().lower()}|{self.title.strip().lower()}"
        return hashlib.sha1(key.encode("utf-8")).hexdigest()

    def to_row(self) -> dict:
        d = asdict(self)
        d["emails"] = ", ".join(self.emails)
        d.pop("score_breakdown", None)
        d.pop("description", None)
        return d
