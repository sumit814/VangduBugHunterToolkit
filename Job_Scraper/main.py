#!/usr/bin/env python3
"""
Job Scraper — SOC (blue team) + VAPT (red team) job hunter.

Pulls fresh jobs from LinkedIn (public guest API) plus official company
board APIs (Greenhouse / Lever / RemoteOK), categorizes them into SOC vs
VAPT, scores each 0-100 for how well it fits a fresher security profile,
extracts any contact emails, removes duplicates, tracks what you've
already seen, and writes a color-coded Excel + CSV of only the NEW jobs.

Usage:
    python main.py --once            # run a single pass
    python main.py --watch           # run forever, every 30 min (config)
    python main.py --once --no-enrich # skip per-job description fetch (faster)
    python main.py --all             # export ALL seen jobs, not just new
"""

from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime

import config
from core import pipeline, store
from core.models import SOC, VAPT
from scrapers import linkedin_jobs, boards
from exporters import excel, csv_export
from notifications import telegram, gmail


def _log(msg: str) -> None:
    print(f"[{datetime.now():%H:%M:%S}] {msg}", flush=True)


def collect() -> list:
    """Run every configured source and return raw JobPosting list."""
    jobs = []
    all_keywords = config.SOC_KEYWORDS + config.VAPT_KEYWORDS

    # --- LinkedIn ---
    # Full keyword set on the country search (broadest), then a focused
    # keyword subset across each city (keeps total request count sane while
    # still catching city-tagged postings).
    primary_loc = config.LOCATIONS[0]
    city_locs = config.LOCATIONS[1:]
    city_keywords = [config.SOC_KEYWORDS[0], config.VAPT_KEYWORDS[0],
                     "Cyber Security Analyst", "SOC Analyst L1"]

    n0 = 0
    for kw in all_keywords:
        found = linkedin_jobs.search(kw, primary_loc)
        n0 += len(found)
        jobs.extend(found)
    _log(f"  linkedin @ {primary_loc}: {n0} (from {len(all_keywords)} keywords)")

    for loc in city_locs:
        n = 0
        for kw in city_keywords:
            found = linkedin_jobs.search(kw, loc)
            n += len(found)
            jobs.extend(found)
        _log(f"  linkedin @ {loc}: {n}")

    # --- Dedicated REMOTE sweep (India remote, apply from anywhere) ---
    if getattr(config, "ENABLE_REMOTE_SWEEP", False):
        nr = 0
        for kw in all_keywords:
            found = linkedin_jobs.search(kw, primary_loc, remote=True)
            nr += len(found)
            jobs.extend(found)
        _log(f"  linkedin @ {primary_loc} [REMOTE]: {nr}")

    # --- Company boards (official JSON APIs) ---
    for slug in config.GREENHOUSE_BOARDS:
        found = boards.greenhouse(slug)
        if found:
            _log(f"  greenhouse '{slug}': {len(found)}")
        jobs.extend(found)
    for slug in config.LEVER_BOARDS:
        found = boards.lever(slug)
        if found:
            _log(f"  lever '{slug}': {len(found)}")
        jobs.extend(found)
    for slug in getattr(config, "ASHBY_BOARDS", []):
        found = boards.ashby(slug)
        if found:
            _log(f"  ashby '{slug}': {len(found)}")
        jobs.extend(found)

    # --- Remote aggregators (official free JSON APIs) ---
    if config.ENABLE_REMOTEOK:
        found = boards.remoteok()
        if found:
            _log(f"  remoteok: {len(found)}")
        jobs.extend(found)
    if getattr(config, "ENABLE_JOBICY", False):
        found = boards.jobicy()
        if found:
            _log(f"  jobicy: {len(found)}")
        jobs.extend(found)
    if getattr(config, "ENABLE_REMOTIVE", False):
        found = boards.remotive()
        if found:
            _log(f"  remotive: {len(found)}")
        jobs.extend(found)

    return jobs


def enrich_and_score(jobs: list, enrich: bool) -> None:
    """Enrich (optional, capped), extract emails, score — in place.

    Enrichment is the slow step, so we only run it on this (already
    new-filtered) set, and cap it so a full pass stays under the loop
    interval. Highest-priority titles get enriched first.
    """
    if enrich:
        candidates = [j for j in jobs
                      if j.source == "linkedin" and not j.description]
        # Enrich the most promising titles first (fresher/SOC/VAPT signal).
        candidates.sort(key=lambda j: pipeline.title_priority(j), reverse=True)
        capped = candidates[:config.MAX_ENRICH_PER_RUN]
        if capped:
            _log(f"  enriching {len(capped)} job descriptions "
                 f"(of {len(candidates)} new)...")
        for j in capped:
            j.description = linkedin_jobs.fetch_description(j.url)

    for j in jobs:
        j.emails = pipeline.extract_emails(f"{j.description}")
        j.category = pipeline.categorize(j)
        pipeline.score(j)


def _maybe_startups_only(jobs: list, startups_only: bool) -> list:
    if not startups_only:
        return jobs
    return [j for j in jobs if j.company_type != "MNC"]


def run_once(enrich: bool, startups_only: bool = False) -> int:
    started = time.time()
    _log("Collecting jobs from all sources...")
    raw = collect()
    _log(f"Raw postings collected: {len(raw)}")

    # Cheap categorize + dedupe BEFORE the expensive enrich step.
    for j in raw:
        j.category = pipeline.categorize(j)
    processed = pipeline.dedupe(raw)

    # Relevance gate: drop non-security noise that broad keywords drag in
    # (DevOps/backend/sales/design roles). Keeps real security work only.
    before = len(processed)
    processed = [j for j in processed if pipeline.is_relevant(j)]
    _log(f"After dedupe: {before} -> relevant: {len(processed)} "
         f"(dropped {before - len(processed)} non-security)")

    # NEW jobs this run = ones we've never seen. Enrich + score ONLY these
    # (cheap), then persist them with full data.
    new_jobs = store.filter_new(processed)
    enrich_and_score(new_jobs, enrich)
    store.save(new_jobs)
    _log(f"NEW this run: {len(new_jobs)}  "
         f"(total ever seen: {store.total_seen()})")

    # The MASTER list = every job ever seen, fully scored. This is what makes
    # the export always complete, not just today's handful.
    all_jobs = store.load_all()
    all_jobs = _maybe_startups_only(all_jobs, startups_only)
    new_jobs = _maybe_startups_only(new_jobs, startups_only)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    # Master: full ranked list (overwrites a stable filename + a timestamped one)
    excel.export(all_jobs, f"{config.OUTPUT_DIR}/ALL_jobs_latest.xlsx")
    csv_export.export(all_jobs, f"{config.OUTPUT_DIR}/ALL_jobs_latest.csv")
    # New-only snapshot for this run
    if new_jobs:
        excel.export(new_jobs, f"{config.OUTPUT_DIR}/new_jobs_{stamp}.xlsx")

    def _stats(js):
        return (sum(1 for j in js if j.category == SOC),
                sum(1 for j in js if j.category == VAPT),
                sum(1 for j in js if j.company_type == "Startup"),
                sum(1 for j in js if j.emails))

    a_soc, a_vapt, a_start, a_mail = _stats(all_jobs)
    _log(f"MASTER -> output/ALL_jobs_latest.xlsx  "
         f"({len(all_jobs)} jobs | SOC {a_soc} | VAPT {a_vapt} | "
         f"startups {a_start} | with email {a_mail})")
    _log(f"Run took {time.time()-started:.0f}s")

    # Print top 8 from the master so you always see a full board
    top = sorted(all_jobs, key=lambda x: x.score, reverse=True)[:8]
    if top:
        _log("Top picks (overall):")
        for j in top:
            mail = f" <{j.emails[0]}>" if j.emails else ""
            ctype = j.company_type or "-"
            print(f"     [{j.score:3}] {j.category:4} {ctype:7}| "
                  f"{j.title[:40]:40} | {j.company[:20]:20}{mail}")

    # Push only the NEW jobs to Telegram (so you're not spammed with old ones)
    if telegram.enabled() and new_jobs:
        if telegram.notify_new_jobs(new_jobs):
            _log(f"Sent {min(len(new_jobs),10)} new jobs to Telegram.")

    return len(new_jobs)


def main() -> None:
    ap = argparse.ArgumentParser(description="SOC/VAPT job scraper")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="single pass (default)")
    mode.add_argument("--watch", action="store_true",
                      help=f"loop every {config.WATCH_INTERVAL_MINUTES} min")
    ap.add_argument("--no-enrich", action="store_true",
                    help="skip per-job description fetch (faster, fewer emails)")
    ap.add_argument("--startups", action="store_true",
                    help="exclude big MNCs from the exported list")
    args = ap.parse_args()

    enrich = not args.no_enrich

    if args.watch:
        _log(f"Watch mode: every {config.WATCH_INTERVAL_MINUTES} min. Ctrl+C to stop.")
        try:
            while True:
                run_once(enrich, args.startups)
                _log(f"Sleeping {config.WATCH_INTERVAL_MINUTES} min...\n")
                time.sleep(config.WATCH_INTERVAL_MINUTES * 60)
        except KeyboardInterrupt:
            _log("Stopped.")
            sys.exit(0)
    else:
        run_once(enrich, args.startups)


if __name__ == "__main__":
    main()
