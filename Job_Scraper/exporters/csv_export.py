"""CSV exporter — one flat file, all categories, sorted by score."""

from __future__ import annotations

import csv
from pathlib import Path

import config
from core.models import JobPosting

FIELDS = ["score", "category", "title", "company", "company_type",
          "location", "emails", "posted_at", "source", "url"]


def export(jobs: list[JobPosting], path: str) -> str:
    Path(config.OUTPUT_DIR).mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        for j in sorted(jobs, key=lambda x: x.score, reverse=True):
            row = j.to_row()
            writer.writerow({k: row.get(k, "") for k in FIELDS})
    return path
