"""
Central configuration for the Job Scraper.

Edit THIS file to change what gets scraped, how jobs are scored, and your
own profile keywords. Nothing else needs touching for day-to-day tuning.
"""

# ---------------------------------------------------------------------------
# 1. SEARCH KEYWORDS  (two categories: SOC = blue team, VAPT = red team)
# ---------------------------------------------------------------------------
# Each string becomes a separate search query against every source.
# More keywords = wider net = more jobs (and more runtime).

# SOC / Blue Team — defensive, monitoring, detection, response roles.
SOC_KEYWORDS = [
    "SOC Analyst",
    "SOC Analyst L1",
    "SOC Analyst L2",
    "SOC L1",
    "Security Operations Center Analyst",
    "Security Operations Analyst",
    "Cyber Security Analyst",
    "Information Security Analyst",
    "Incident Response Analyst",
    "Incident Response",
    "Threat Detection Analyst",
    "Threat Hunting",
    "Threat Intelligence Analyst",
    "SIEM Analyst",
    "SIEM Engineer",
    "Splunk Analyst",
    "QRadar Analyst",
    "Sentinel Analyst",
    "Blue Team Analyst",
    "Security Monitoring Analyst",
    "Cyber Defense Analyst",
    "Security Analyst Fresher",
    "Cyber Security Intern",
    "Security Operations Intern",
    "GRC Analyst",
    "Security Engineer",
]

# VAPT / Red Team — offensive, pentest, exploitation, app/cloud security.
VAPT_KEYWORDS = [
    "VAPT",
    "VAPT Analyst",
    "Penetration Tester",
    "Penetration Testing",
    "Vulnerability Assessment",
    "Vulnerability Analyst",
    "Security Researcher",
    "Red Team",
    "Red Team Operator",
    "Ethical Hacker",
    "Application Security Engineer",
    "Application Security Analyst",
    "Web Application Penetration",
    "Network Penetration Tester",
    "API Security",
    "Cloud Security Engineer",
    "Offensive Security",
    "Exploit Developer",
    "Bug Bounty",
    "Security Consultant Penetration",
    "Security Consultant VAPT",
]

# ---------------------------------------------------------------------------
# 2. LOCATIONS  (each becomes a separate LinkedIn search → wider coverage)
# ---------------------------------------------------------------------------
# More cities = more jobs. India-wide PLUS major tech hubs catches city-tagged
# postings that the country-level search misses.
LOCATIONS = [
    "India",
    "Bengaluru, Karnataka, India",
    "Hyderabad, Telangana, India",
    "Pune, Maharashtra, India",
    "Mumbai, Maharashtra, India",
    "Noida, Uttar Pradesh, India",
    "Gurugram, Haryana, India",
    "Chennai, Tamil Nadu, India",
    "Delhi, India",
]

# Only keep jobs posted within this many hours (recency filter).
MAX_AGE_SECONDS = 14 * 24 * 3600   # 14 days

# --- LinkedIn server-side filters (huge quality boost for freshers) ---
# Experience levels to pull. LinkedIn codes:
#   1=Internship 2=Entry level 3=Associate 4=Mid-Senior 5=Director 6=Executive
# We focus on the fresher-friendly bands.
LINKEDIN_EXPERIENCE_LEVELS = ["1", "2", "3"]   # intern, entry, associate

# Time filter applied at LinkedIn (r<seconds>). Keeps results fresh.
LINKEDIN_TIME_FILTER = "r1209600"   # last 14 days

# Workplace types to include: 1=On-site 2=Remote 3=Hybrid (empty = all)
LINKEDIN_WORKPLACE_TYPES = []   # [] = all; e.g. ["2","3"] for remote+hybrid

# Run an extra dedicated REMOTE sweep (India remote jobs you can apply to from
# anywhere). Adds more openings on top of the location searches.
ENABLE_REMOTE_SWEEP = True

# ---------------------------------------------------------------------------
# 3. COMPANY BOARDS  (official Greenhouse / Lever / Ashby APIs — stable)
# ---------------------------------------------------------------------------
# Each is a company "slug" from its careers URL. These are cyber / security
# companies and security-heavy startups that hire freshers/juniors. Add your
# own freely — find the slug in the careers page URL.
#   greenhouse.io/<slug>  |  jobs.lever.co/<slug>  |  jobs.ashbyhq.com/<slug>
# NOTE: every slug below was VERIFIED to return live jobs (companies change
# ATS providers often, so dead slugs were removed). To add one, open the
# company's careers page and check which URL its jobs load from.
GREENHOUSE_BOARDS = [
    # India / India-heavy cyber & data-security companies
    "druva", "cloudsek", "zscaler", "rubrik", "bishopfox",
    # Global security firms that hire in India / remote
    "cloudflare", "gitlab", "elastic", "sumologic",
]
LEVER_BOARDS = [
    "saviynt",          # large India presence (Bengaluru)
]
ASHBY_BOARDS = [
    "astra",            # Astra Security (India)
    "vanta", "ramp",    # global, India/remote roles
]

# Pull remote security jobs from these free, official aggregator APIs.
ENABLE_REMOTEOK = True
ENABLE_JOBICY = True       # jobicy.com security-tagged remote jobs
ENABLE_REMOTIVE = True     # remotive.com security search (light coverage)

# ---------------------------------------------------------------------------
# 4. YOUR PROFILE  (drives the resume-match part of the score)
# ---------------------------------------------------------------------------
PROFILE_SKILLS = [
    "soc", "wireshark", "scapy", "python", "sql", "networking", "network",
    "incident", "siem", "fastapi", "honeypot", "monitoring", "triage",
    "log analysis", "blue team", "linux", "tcp", "packet",
]

# Words that signal a fresher-friendly role (boosts score).
FRESHER_SIGNALS = [
    "fresher", "entry level", "entry-level", "0-1", "0-2", "trainee",
    "intern", "internship", "graduate", "junior", "l1", "associate",
]

# Words that signal a SENIOR role you probably can't get yet (lowers score).
SENIOR_SIGNALS = [
    "senior", "lead", "manager", "architect", "principal", "head of",
    "5+ years", "6+ years", "7+ years", "8+ years", "10+ years",
    "sme", "specialist iv", "staff",
]

# ---------------------------------------------------------------------------
# 5. STARTUP FOCUS  (you want startups — faster selection than big MNCs)
# ---------------------------------------------------------------------------
# Big enterprises / service giants: heavy competition, slow hiring. These get
# demoted in scoring (and dropped entirely when you run with --startups).
MNC_COMPANIES = [
    "tcs", "tata consultancy", "wipro", "infosys", "accenture", "cognizant",
    "hcl", "hcltech", "ibm", "deloitte", "capgemini", "tech mahindra",
    "ey", "ernst", "pwc", "kpmg", "genpact", "dxc", "ltimindtree", "mindtree",
    "amazon", "microsoft", "google", "oracle", "sap", "cisco", "dell",
    "hp ", "hewlett", "samsung", "qualcomm", "nokia", "ericsson",
    "jpmorgan", "jp morgan", "morgan stanley", "goldman", "barclays",
    "wells fargo", "citi", "hsbc", "standard chartered", "optum",
    "honeywell", "bosch", "siemens", "philips", "ntt", "atos", "mphasis",
    "persistent", "coforge", "birlasoft", "hexaware", "zensar",
]

# Tokens in a company name that hint "this is a startup / small firm" →
# boosted, because freshers get hired faster there.
STARTUP_HINT_TOKENS = [
    "labs", "technologies", "tech", "security", "cyber", "soft", "systems",
    "solutions", "infotech", "innovations", "consulting", "services",
    "pvt", "private limited", "llp", "ai", "io", "secure", "defence",
    "sec", "guard", "shield", "ventures", "digital",
]

# ---------------------------------------------------------------------------
# 6. SCORING WEIGHTS  (must sum to 100)
# ---------------------------------------------------------------------------
WEIGHTS = {
    "fresher_friendly": 28,   # role is for freshers / entry level
    "skill_match": 25,        # how many of YOUR skills appear in the JD
    "recency": 15,            # posted recently
    "has_contact": 10,        # an email was found in the post
    "startup_bonus": 22,      # startup / small company (your priority)
}

# ---------------------------------------------------------------------------
# 6. NETWORK / RUNTIME
# ---------------------------------------------------------------------------
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)
REQUEST_TIMEOUT = 20          # seconds per HTTP request
REQUEST_RETRIES = 3
PAGES_PER_QUERY = 2           # LinkedIn returns ~25 jobs/page
POLITE_DELAY = 1.0            # seconds between requests (be a good citizen)

# Enrichment = fetching each job's full description (for emails + scoring).
# It's the slow part. We only enrich the most relevant jobs each run so a
# full pass stays well under the 30-min loop interval. Enrichment is also
# only spent on NEW jobs (already-seen ones are skipped before this).
MAX_ENRICH_PER_RUN = 80

WATCH_INTERVAL_MINUTES = 30   # how often --watch re-runs

OUTPUT_DIR = "output"
DB_PATH = "output/seen_jobs.db"
