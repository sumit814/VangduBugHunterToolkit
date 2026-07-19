# Job Scraper — SOC (Blue Team) & VAPT (Red Team)

A reliable, industry-style job hunter for entry-level cybersecurity roles.
It pulls **fresh** jobs from multiple real sources, splits them into **SOC**
and **VAPT** buckets, scores each one for how well it fits a fresher security
profile, extracts any contact emails, removes duplicates, and remembers what
you've already seen so each run shows you **only the new jobs**.

It can run once, or run forever and re-check **every 30 minutes**.

---

## Why this is built the way it is (honest design notes)

Job sites fall into two groups:

| Works reliably (used here) | Breaks / risky (deliberately NOT used) |
|---|---|
| **LinkedIn public guest API** — no login, server-rendered job cards | LinkedIn *feed posts* — needs login, gets accounts banned |
| **Greenhouse / Lever** official board JSON APIs | Naukri / Indeed / Foundit — heavy anti-bot, scrapers die in days |
| **RemoteOK** official JSON feed | Instagram — login required, against ToS |

This tool only uses **official / public endpoints**, so it keeps working
long-term instead of breaking in a week. New reliable sources can be added
as small modules under `scrapers/` without touching the rest.

> **Reality check:** this tool finds and organizes jobs so you can apply fast.
> Getting hired still depends on you applying + interviewing — but you'll never
> waste time *hunting*; the fresh, ranked list is handed to you.

---

## Install

```bash
cd Job_Scraper
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

## Run

```bash
# one pass (default)
./venv/bin/python main.py --once

# run forever, re-check every 30 minutes (Telegram-pushes only NEW jobs)
./venv/bin/python main.py --watch

# exclude big MNCs — startups / small firms only (faster selection)
./venv/bin/python main.py --once --startups

# faster pass without fetching each job's full description
./venv/bin/python main.py --once --no-enrich
```

### Output files (this fixes the "I only see 8 jobs" confusion)

Every run writes, into `output/`:

| File | Contents |
|---|---|
| **`ALL_jobs_latest.xlsx`** | **The MASTER list — every job ever found (200+).** Open this one. |
| `ALL_jobs_latest.csv` | Same, as CSV. |
| `new_jobs_<timestamp>.xlsx` | Only the jobs that are NEW in this run. |

Each Excel has three sheets — **SOC (Blue Team)**, **VAPT (Red Team)**,
**Other** — sorted best-first and color-coded (green ≥75, yellow ≥55,
orange ≥35). A **Type** column tags each row **Startup** or **MNC**.

> Why two kinds of file: the tool remembers every job in a local database,
> so the master always shows the full board. The `new_jobs_*` file and the
> Telegram push only show fresh listings, so you're never re-reading the
> same jobs in the 30-minute loop.

### Sources it pulls from (all official / public — won't break or get you banned)

- **LinkedIn** public guest API — **47 SOC + VAPT keywords**, with
  **entry-level / internship / associate** filters, across **India + 8 major
  cities + a dedicated remote sweep**, last 14 days. (~1,400 raw hits/run.)
- **Greenhouse / Lever / Ashby** company boards — verified live cyber boards:
  Druva, CloudSEK, Zscaler, Rubrik, BishopFox, Saviynt, Astra, Cloudflare,
  GitLab, Elastic, Sumo Logic, Vanta. Add your own slugs in `config.py`.
- **Jobicy / Remotive / RemoteOK** — remote security-job aggregator APIs.

### Relevance gate (why the list stays clean despite 47 keywords)

Broad keywords like "Security Engineer" drag in DevOps / backend / sales /
design roles. A **relevance gate** drops anything whose title/description has
no genuine security signal — so you get more *real* security jobs, not noise.
A typical run collects ~1,400 raw → ~530 unique → ~240 clean security jobs.

> **Not included on purpose:** Naukri, Indeed, Glassdoor, Twitter/X, Instagram.
> They require login or use aggressive anti-bot blocking; scraping them breaks
> within days, risks account bans, and violates their ToS — which also makes a
> tool that does it unsellable. See "Selling this" below.

---

## Telegram notifications (new jobs pushed to your phone)

1. Create a bot with [@BotFather](https://t.me/BotFather) → copy its token.
2. Put the token in `.env`:  `TELEGRAM_BOT_TOKEN=...`
3. Open your bot in Telegram and **send it any message** (e.g. `hi`).
4. Detect & save your chat ID automatically:
   ```bash
   ./venv/bin/python -m notifications.telegram --chat-id
   ```
5. Test it:
   ```bash
   ./venv/bin/python -m notifications.telegram --test
   ```

From then on, every `--once` / `--watch` run pushes the new jobs (top 10 by
score, with Apply links and any HR email) straight to your chat. If Telegram
isn't configured, the scraper just skips it — everything else still works.

> ⚠️ **Security:** never commit `.env` (it's gitignored). If a token ever
> leaks, revoke it in @BotFather (`/revoke`) and paste the new one in `.env`.

---

## Configure (everything is in `config.py`)

- `SOC_KEYWORDS` / `VAPT_KEYWORDS` — the searches that run. Add more to widen the net.
- `LOCATIONS` — e.g. `["India"]`, or add `"Remote"`, `"Bengaluru"`.
- `GREENHOUSE_BOARDS` / `LEVER_BOARDS` — add a company slug from its careers URL
  (`greenhouse.io/<slug>` or `jobs.lever.co/<slug>`) to track that company directly.
- `PROFILE_SKILLS` — your skills; more matches = higher score.
- `FRESHER_SIGNALS` / `SENIOR_SIGNALS` — tune the fresher-friendliness scoring.
- `WEIGHTS` — how the 0-100 score is split (must total 100).
- `WATCH_INTERVAL_MINUTES` — loop interval (default 30).

---

## How the score works (0–100)

| Component | Max | Meaning |
|---|---|---|
| Fresher-friendly | 28 | role mentions fresher/intern/L1; senior roles lose this |
| Skill match | 25 | how many of *your* skills appear in the job description |
| Recency | 15 | newer posts score higher |
| Has contact email | 10 | an email was found in the post |
| Startup bonus | 22 | startup / small firm (MNC = 0) → your priority |

---

## Project layout

```
Job_Scraper/
├── main.py              # CLI: --once / --watch / --startups / --no-enrich
├── config.py            # ALL tuning lives here
├── core/
│   ├── models.py        # JobPosting dataclass + fingerprint
│   ├── pipeline.py      # categorize, startup-detect, emails, score, dedupe
│   └── store.py         # SQLite of ALL jobs -> master file + "only new"
├── scrapers/
│   ├── http.py          # shared retrying HTTP client
│   ├── linkedin_jobs.py # public guest jobs API (+ filters) + descriptions
│   └── boards.py        # Greenhouse / Lever / Ashby / Jobicy / Remotive / RemoteOK
├── exporters/
│   ├── excel.py         # 3-sheet color-coded workbook + Type column
│   └── csv_export.py    # flat CSV
├── notifications/
│   └── telegram.py      # push new jobs to your phone
└── output/              # generated files + seen_jobs.db
```

---

## Selling this / making it a product (honest guidance)

The engineering here is product-grade, but before charging money know the
one real constraint: **scraping LinkedIn / Glassdoor / Naukri and reselling
the data violates their Terms of Service.** A sellable version should:

- Rely on **legal sources**: the company-board APIs (Greenhouse/Lever/Ashby),
  the remote aggregators (Jobicy/Remotive/RemoteOK), and official partner
  feeds. These are the parts you can safely build a paid product on.
- Treat LinkedIn as a *personal-use convenience* (the user runs it for their
  own search), not as a data source you redistribute.
- Sell the **value-add**, not the raw listings: scoring, SOC/VAPT split,
  startup targeting, dedup, Telegram alerts, application tracking.

If you want to go commercial, the clean path is a SaaS where each user
connects their own sources / runs their own searches, and you charge for the
intelligence layer. I can help design that when you're ready.

## Roadmap (easy to add next)

- Auto-generated personalized application email per job (you already have the
  message templates).
- Email/Google-Sheets export alongside Telegram.
- A simple web dashboard over `seen_jobs.db`.

Built to be extended, not thrown away.
