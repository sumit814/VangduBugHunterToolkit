"""
LinkedIn scraper using the PUBLIC guest jobs API.

This is the unauthenticated endpoint LinkedIn itself uses to render the
"see more jobs" list for logged-out visitors. No login, no token, no ToS
gymnastics around your personal account. It returns server-rendered HTML
job cards which we parse with BeautifulSoup.

Endpoint:
  https://www.linkedin.com/jobs-guest/jobs/api/seeMoreJobPostings/search
Params we use:
  keywords, location, start (pagination offset), f_TPR (time filter)
"""

from __future__ import annotations

import re
from bs4 import BeautifulSoup

import config
from core.models import JobPosting
from scrapers.http import get

SEARCH_URL = (
    "https://www.linkedin.com/jobs-guest/jobs/api/seeMoreJobPostings/search"
)

# Map a posting-age string ("2 days ago") to rough seconds, for recency.
_AGE_UNITS = {
    "minute": 60, "hour": 3600, "day": 86400,
    "week": 604800, "month": 2592000,
}


def _age_to_seconds(text: str) -> int | None:
    m = re.search(r"(\d+)\s+(minute|hour|day|week|month)", text.lower())
    if not m:
        return None
    return int(m.group(1)) * _AGE_UNITS[m.group(2)]


def _parse_cards(html: str) -> list[JobPosting]:
    soup = BeautifulSoup(html, "lxml")
    jobs: list[JobPosting] = []
    for card in soup.select("li"):
        title_el = card.select_one("h3.base-search-card__title")
        company_el = card.select_one("h4.base-search-card__subtitle a") \
            or card.select_one("h4.base-search-card__subtitle")
        loc_el = card.select_one(".job-search-card__location")
        link_el = card.select_one("a.base-card__full-link") \
            or card.select_one("a.base-search-card__title-link")
        date_el = card.select_one("time")

        if not (title_el and link_el):
            continue

        posted = date_el.get("datetime", "") if date_el else ""
        age_text = date_el.get_text(strip=True) if date_el else ""

        jobs.append(JobPosting(
            title=title_el.get_text(strip=True),
            company=company_el.get_text(strip=True) if company_el else "",
            location=loc_el.get_text(strip=True) if loc_el else "",
            url=link_el.get("href", "").split("?")[0],
            source="linkedin",
            posted_at=posted or age_text,
            age_seconds=_age_to_seconds(age_text),
        ))
    return jobs


def _base_params(keyword: str, location: str) -> dict:
    """Build LinkedIn query params including the configured server-side filters."""
    params = {"keywords": keyword, "location": location}
    # Experience level: f_E accepts comma-joined codes (1=intern..6=exec)
    levels = getattr(config, "LINKEDIN_EXPERIENCE_LEVELS", None)
    if levels:
        params["f_E"] = ",".join(levels)
    # Time-posted filter (e.g. r1209600 = last 14 days)
    tpr = getattr(config, "LINKEDIN_TIME_FILTER", None)
    if tpr:
        params["f_TPR"] = tpr
    # Workplace type: 1=on-site 2=remote 3=hybrid
    wt = getattr(config, "LINKEDIN_WORKPLACE_TYPES", None)
    if wt:
        params["f_WT"] = ",".join(wt)
    return params


def search(keyword: str, location: str, remote: bool = False) -> list[JobPosting]:
    """Run one keyword/location search across configured pages, with filters.

    When remote=True, forces the remote workplace filter (f_WT=2) regardless
    of the global setting — used for a dedicated remote sweep.
    """
    results: list[JobPosting] = []
    for page in range(config.PAGES_PER_QUERY):
        params = _base_params(keyword, location)
        if remote:
            params["f_WT"] = "2"
        params["start"] = page * 25
        html = get(SEARCH_URL, params=params, expect="text")
        if not html or "base-search-card" not in html:
            break
        page_jobs = _parse_cards(html)
        if not page_jobs:
            break
        results.extend(page_jobs)
    return results


def fetch_description(url: str) -> str:
    """Fetch a single job's full description text (used for email/skill mining).

    Uses the public guest job-view page. Best-effort: returns "" on failure.
    """
    html = get(url, expect="text")
    if not html:
        return ""
    soup = BeautifulSoup(html, "lxml")
    box = soup.select_one(".show-more-less-html__markup") \
        or soup.select_one(".description__text")
    return box.get_text(" ", strip=True) if box else ""
