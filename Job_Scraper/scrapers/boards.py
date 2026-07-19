"""
Company job-board scrapers using OFFICIAL public JSON APIs.

These are stable, documented-ish endpoints used by the companies' own
careers pages, so they won't break like HTML scraping does:

  Greenhouse:  https://boards-api.greenhouse.io/v1/boards/<slug>/jobs?content=true
  Lever:       https://api.lever.co/v0/postings/<slug>?mode=json
  RemoteOK:    https://remoteok.com/api   (single global feed)

We keep only postings whose title looks security-relevant; categorisation
into SOC vs VAPT happens later in the pipeline.
"""

from __future__ import annotations

from html import unescape
import re

import config
from core.models import JobPosting
from scrapers.http import get

GREENHOUSE_URL = "https://boards-api.greenhouse.io/v1/boards/{slug}/jobs"
LEVER_URL = "https://api.lever.co/v0/postings/{slug}"
REMOTEOK_URL = "https://remoteok.com/api"
ASHBY_URL = "https://api.ashbyhq.com/posting-api/job-board/{slug}"
JOBICY_URL = "https://jobicy.com/api/v2/remote-jobs"
REMOTIVE_URL = "https://remotive.com/api/remote-jobs"

# Quick relevance gate so we don't import a company's entire job board.
_SECURITY_HINT = re.compile(
    r"\b(security|soc|siem|vapt|penetration|pentest|vulnerab|red team|"
    r"blue team|incident|threat|cyber|infosec|appsec)\b",
    re.IGNORECASE,
)


def _strip_html(text: str) -> str:
    return unescape(re.sub(r"<[^>]+>", " ", text or "")).strip()


def greenhouse(slug: str) -> list[JobPosting]:
    data = get(GREENHOUSE_URL.format(slug=slug),
               params={"content": "true"}, expect="json")
    if not data or "jobs" not in data:
        return []
    out = []
    for j in data["jobs"]:
        title = j.get("title", "")
        if not _SECURITY_HINT.search(title):
            continue
        out.append(JobPosting(
            title=title,
            company=slug,
            location=(j.get("location") or {}).get("name", ""),
            url=j.get("absolute_url", ""),
            source="greenhouse",
            description=_strip_html(j.get("content", ""))[:5000],
            posted_at=j.get("updated_at", ""),
        ))
    return out


def lever(slug: str) -> list[JobPosting]:
    data = get(LEVER_URL.format(slug=slug),
               params={"mode": "json"}, expect="json")
    if not isinstance(data, list):
        return []
    out = []
    for j in data:
        title = j.get("text", "")
        if not _SECURITY_HINT.search(title):
            continue
        cats = j.get("categories", {}) or {}
        out.append(JobPosting(
            title=title,
            company=slug,
            location=cats.get("location", ""),
            url=j.get("hostedUrl", ""),
            source="lever",
            description=_strip_html(j.get("descriptionPlain", ""))[:5000],
            posted_at=str(j.get("createdAt", "")),
        ))
    return out


def ashby(slug: str) -> list[JobPosting]:
    data = get(ASHBY_URL.format(slug=slug), expect="json")
    if not data or "jobs" not in data:
        return []
    out = []
    for j in data["jobs"]:
        title = j.get("title", "")
        if not _SECURITY_HINT.search(title):
            continue
        out.append(JobPosting(
            title=title,
            company=slug,
            location=j.get("location", "") or "",
            url=j.get("jobUrl", "") or j.get("applyUrl", ""),
            source="ashby",
            description=_strip_html(j.get("descriptionHtml", ""))[:5000],
            posted_at=j.get("publishedAt", ""),
        ))
    return out


def jobicy() -> list[JobPosting]:
    data = get(JOBICY_URL, params={"tag": "security", "count": 50},
               expect="json")
    if not data or "jobs" not in data:
        return []
    out = []
    for j in data["jobs"]:
        title = j.get("jobTitle", "")
        if not _SECURITY_HINT.search(title):
            continue
        out.append(JobPosting(
            title=title,
            company=j.get("companyName", ""),
            location=j.get("jobGeo", "") or "Remote",
            url=j.get("url", ""),
            source="jobicy",
            description=_strip_html(j.get("jobExcerpt", ""))[:5000],
            posted_at=j.get("pubDate", ""),
        ))
    return out


def remotive() -> list[JobPosting]:
    data = get(REMOTIVE_URL, params={"search": "security"}, expect="json")
    if not data or "jobs" not in data:
        return []
    out = []
    for j in data["jobs"]:
        title = j.get("title", "")
        if not _SECURITY_HINT.search(title):
            continue
        out.append(JobPosting(
            title=title,
            company=j.get("company_name", ""),
            location=j.get("candidate_required_location", "") or "Remote",
            url=j.get("url", ""),
            source="remotive",
            description=_strip_html(j.get("description", ""))[:5000],
            posted_at=j.get("publication_date", ""),
        ))
    return out


def remoteok() -> list[JobPosting]:
    data = get(REMOTEOK_URL, expect="json")
    if not isinstance(data, list):
        return []
    out = []
    for j in data:
        # First element is a legal/notice object, skip anything without position
        title = j.get("position") or j.get("title") or ""
        if not title or not _SECURITY_HINT.search(title):
            continue
        out.append(JobPosting(
            title=title,
            company=j.get("company", ""),
            location=j.get("location", "") or "Remote",
            url=j.get("url", ""),
            source="remoteok",
            description=_strip_html(j.get("description", ""))[:5000],
            posted_at=j.get("date", ""),
        ))
    return out
