"""
SQLite store of every job we've ever seen — with full data.

Two jobs this does:
  1. filter_new(): tells us which jobs are NEW this run (and saves them),
     so the 30-min loop / Telegram only surfaces fresh listings.
  2. load_all(): rebuilds the full set of every job ever seen, so we can
     always write a MASTER file with the complete list (not just today's new
     ones). This is why you never see "only 8 jobs" — the master always has
     everything.

Enrichment (description/emails/score) is computed once when a job is new and
stored here, so it's never recomputed.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import config
from core.models import JobPosting

_COLS = ("fingerprint", "title", "company", "location", "url", "source",
         "category", "company_type", "emails", "posted_at", "score",
         "first_seen")


def _connect() -> sqlite3.Connection:
    Path(config.OUTPUT_DIR).mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS seen (
            fingerprint  TEXT PRIMARY KEY,
            title        TEXT,
            company      TEXT,
            location     TEXT,
            url          TEXT,
            source       TEXT,
            category     TEXT,
            company_type TEXT,
            emails       TEXT,
            posted_at    TEXT,
            score        INTEGER,
            first_seen   REAL
        )
        """
    )
    return conn


def _row_from(job: JobPosting, now: float) -> tuple:
    return (
        job.fingerprint, job.title, job.company, job.location, job.url,
        job.source, job.category, job.company_type,
        json.dumps(job.emails), job.posted_at, job.score, now,
    )


def filter_new(jobs: list[JobPosting]) -> list[JobPosting]:
    """Return only jobs not already in the DB. (Does NOT save yet — call
    save() after enrichment so we persist the fully-scored versions.)"""
    conn = _connect()
    known = {r[0] for r in conn.execute("SELECT fingerprint FROM seen")}
    conn.close()
    return [j for j in jobs if j.fingerprint not in known]


def save(jobs: list[JobPosting]) -> None:
    """Persist (insert or update) the given jobs with full data."""
    conn = _connect()
    now = time.time()
    placeholders = ",".join("?" * len(_COLS))
    with conn:
        for j in jobs:
            conn.execute(
                f"INSERT OR REPLACE INTO seen ({','.join(_COLS)}) "
                f"VALUES ({placeholders})",
                _row_from(j, now),
            )
    conn.close()


def load_all() -> list[JobPosting]:
    """Rebuild every job ever seen as JobPosting objects (for the master file)."""
    conn = _connect()
    rows = conn.execute(
        "SELECT title,company,location,url,source,category,company_type,"
        "emails,posted_at,score FROM seen"
    ).fetchall()
    conn.close()
    out = []
    for (title, company, location, url, source, category, ctype,
         emails, posted_at, score) in rows:
        try:
            email_list = json.loads(emails) if emails else []
        except (json.JSONDecodeError, TypeError):
            email_list = []
        j = JobPosting(
            title=title or "", company=company or "", location=location or "",
            url=url or "", source=source or "", category=category or "OTHER",
            posted_at=posted_at or "",
        )
        j.company_type = ctype or ""
        j.emails = email_list
        j.score = score or 0
        out.append(j)
    return out


def total_seen() -> int:
    conn = _connect()
    n = conn.execute("SELECT COUNT(*) FROM seen").fetchone()[0]
    conn.close()
    return n
