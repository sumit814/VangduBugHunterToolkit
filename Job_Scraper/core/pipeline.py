"""
Processing pipeline: categorize -> extract emails -> score.

Pure functions over JobPosting objects. No network here except optional
description enrichment which the caller decides to do.
"""

from __future__ import annotations

import re

import config
from core.models import JobPosting, SOC, VAPT, OTHER

EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")

# Keyword sets that decide SOC vs VAPT from a title/description.
_SOC_TERMS = re.compile(
    r"\b(soc|security operations|siem|incident|blue team|monitoring|"
    r"threat detection|splunk|qradar|sentinel|log analysis)\b", re.I)
_VAPT_TERMS = re.compile(
    r"\b(vapt|penetration|pentest|red team|offensive|exploit|"
    r"vulnerability assessment|bug bounty|ethical hack|appsec|"
    r"application security)\b", re.I)


# Generic security roles that aren't explicitly SOC or VAPT. These default to
# SOC (blue team = the broad defensive bucket and the primary target). VAPT is
# only assigned when offensive/pentest terms clearly appear.
_GENERIC_SECURITY = re.compile(
    r"\b(security analyst|cyber\s?security|information security|infosec|"
    r"security engineer|security operations|security specialist|"
    r"security associate|security consultant|security officer|"
    r"cyber defen|grc|security)\b", re.I)


# A job is kept only if it shows a genuine security signal. Broad keyword
# searches (e.g. "Security Engineer", "API Security") drag in DevOps / backend /
# sales / design roles — this gate filters that noise while keeping real
# security work, including tool-named roles (EDR, XDR, Zscaler, CrowdStrike…).
_RELEVANCE = re.compile(
    r"\b("
    r"soc|siem|vapt|pentest|penetration|cyber\s?security|cybersecurity|"
    r"information security|infosec|security analyst|security operations|"
    r"security engineer|security consultant|security researcher|"
    r"security specialist|security associate|security architect|"
    r"threat|incident response|vulnerab|red team|blue team|purple team|"
    r"malware|forensic|grc|appsec|application security|ethical hack|"
    r"exploit|offensive security|cyber defen|"
    r"splunk|qradar|sentinel|crowdstrike|edr|xdr|mdr|zscaler|"
    r"firewall|ids|ips|soc analyst|cissp|ceh|oscp|comptia security"
    r")\b", re.I)


def is_relevant(job: JobPosting) -> bool:
    """True if the job genuinely looks security-related (title or description)."""
    if _RELEVANCE.search(job.title):
        return True
    # Fall back to description only if we actually have one (enriched jobs).
    if job.description and _RELEVANCE.search(job.description):
        return True
    return False


def categorize(job: JobPosting) -> str:
    text = f"{job.title} {job.description}".lower()
    soc = len(_SOC_TERMS.findall(text))
    vapt = len(_VAPT_TERMS.findall(text))
    if vapt > soc:
        return VAPT
    if soc > 0:
        return SOC
    # Title-only fallback for sparse posts (no description)
    if _VAPT_TERMS.search(job.title):
        return VAPT
    if _SOC_TERMS.search(job.title):
        return SOC
    # Generic security role with no clear SOC/VAPT signal -> default to SOC
    if _GENERIC_SECURITY.search(job.title) or _GENERIC_SECURITY.search(text):
        return SOC
    return OTHER


def is_mnc(company: str) -> bool:
    c = f" {company.strip().lower()} "
    return any(m in c for m in config.MNC_COMPANIES)


def is_startup(company: str) -> bool:
    """Heuristic: not a known MNC, and name hints at a small/cyber firm."""
    if not company.strip():
        return False
    if is_mnc(company):
        return False
    c = company.lower()
    return any(tok in c for tok in config.STARTUP_HINT_TOKENS)


def title_priority(job: JobPosting) -> int:
    """Cheap pre-enrichment ranking from the title alone.

    Used to decide which jobs to spend (limited) enrichment budget on first:
    fresher-friendly security titles win.
    """
    t = job.title.lower()
    score = 0
    if _SOC_TERMS.search(t) or _VAPT_TERMS.search(t):
        score += 2
    if any(w in t for w in config.FRESHER_SIGNALS):
        score += 2
    if any(w in t for w in config.SENIOR_SIGNALS):
        score -= 2
    return score


def extract_emails(text: str) -> list[str]:
    found = []
    for e in EMAIL_RE.findall(text or ""):
        e = e.lower().rstrip(".")
        # Drop obvious noise / image-tracking style addresses
        if e.endswith((".png", ".jpg", ".gif")):
            continue
        if e not in found:
            found.append(e)
    return found


def _contains_any(text: str, words) -> int:
    t = text.lower()
    return sum(1 for w in words if w in t)


def score(job: JobPosting) -> JobPosting:
    """Compute 0-100 priority score with a breakdown."""
    text = f"{job.title} {job.description}"
    w = config.WEIGHTS
    bd: dict[str, int] = {}

    # 1. Fresher-friendly (penalize senior)
    fresher_hits = _contains_any(text, config.FRESHER_SIGNALS)
    senior_hits = _contains_any(text, config.SENIOR_SIGNALS)
    if senior_hits and not fresher_hits:
        bd["fresher_friendly"] = 0
    else:
        ratio = min(fresher_hits, 3) / 3
        bd["fresher_friendly"] = round(w["fresher_friendly"] * ratio)

    # 2. Skill match vs YOUR profile
    skill_hits = _contains_any(text, config.PROFILE_SKILLS)
    bd["skill_match"] = round(
        w["skill_match"] * min(skill_hits, 6) / 6)

    # 3. Recency
    if job.age_seconds is None:
        bd["recency"] = round(w["recency"] * 0.5)  # unknown -> neutral
    else:
        frac = max(0.0, 1 - job.age_seconds / config.MAX_AGE_SECONDS)
        bd["recency"] = round(w["recency"] * frac)

    # 4. Has a contact email
    bd["has_contact"] = w["has_contact"] if job.emails else 0

    # 5. Startup bonus — your priority (faster selection than big MNCs).
    #    Full points for a clear startup, zero for a known MNC, half otherwise.
    if is_mnc(job.company):
        bd["startup_bonus"] = 0
    elif is_startup(job.company):
        bd["startup_bonus"] = w["startup_bonus"]
    else:
        bd["startup_bonus"] = round(w["startup_bonus"] * 0.5)

    job.company_type = (
        "MNC" if is_mnc(job.company)
        else "Startup" if is_startup(job.company)
        else ""
    )
    job.score_breakdown = bd
    job.score = sum(bd.values())
    return job


def dedupe(jobs: list[JobPosting]) -> list[JobPosting]:
    """Keep one job per fingerprint, preferring the higher-scored / emailed one."""
    best: dict[str, JobPosting] = {}
    for j in jobs:
        fp = j.fingerprint
        cur = best.get(fp)
        if cur is None:
            best[fp] = j
            continue
        # Prefer one with emails, then higher score
        if (len(j.emails), j.score) > (len(cur.emails), cur.score):
            best[fp] = j
    return list(best.values())
