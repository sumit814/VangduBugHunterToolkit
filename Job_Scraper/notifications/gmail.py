"""
Gmail SMTP — two jobs:

  1. send_report(...)      -> emails YOU a summary of new jobs + the Excel file.
  2. send_application(...) -> emails a recruiter your application (use carefully).

Setup (one time):
  1. Turn ON 2-Step Verification:  https://myaccount.google.com/security
  2. Create an App Password:        https://myaccount.google.com/apppasswords
     (16 chars, e.g. "abcdefghijklmnop" — remove spaces)
  3. Put these in .env:
        SMTP_USER=youraddress@gmail.com
        SMTP_PASS=your16charapppassword
        REPORT_TO=youraddress@gmail.com      (where reports land; defaults to SMTP_USER)

Your normal Gmail password will NOT work — Gmail requires an App Password.

Quick tests:
  python -m notifications.gmail --test        # verify login works
  python -m notifications.gmail --report      # email yourself the latest jobs
"""

from __future__ import annotations

import os
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def _cfg() -> dict:
    return {
        "host": os.getenv("SMTP_HOST", "smtp.gmail.com"),
        "port": int(os.getenv("SMTP_PORT", "587")),
        "user": os.getenv("SMTP_USER", "").strip(),
        "pwd": os.getenv("SMTP_PASS", "").strip(),
        "report_to": (os.getenv("REPORT_TO") or os.getenv("SMTP_USER") or "").strip(),
    }


def enabled() -> bool:
    c = _cfg()
    return bool(c["user"] and c["pwd"])


def _send(msg: EmailMessage) -> bool:
    """Open a TLS connection, log in, send. Returns True on success."""
    c = _cfg()
    if not (c["user"] and c["pwd"]):
        print("    [gmail] SMTP_USER / SMTP_PASS not set in .env — skipping")
        return False
    try:
        ctx = ssl.create_default_context()
        with smtplib.SMTP(c["host"], c["port"], timeout=30) as server:
            server.starttls(context=ctx)
            server.login(c["user"], c["pwd"])
            server.send_message(msg)
        return True
    except smtplib.SMTPAuthenticationError:
        print("    [gmail] LOGIN FAILED. Use a Gmail *App Password* (not your "
              "normal password), and make sure 2-Step Verification is ON.")
        return False
    except Exception as exc:  # noqa: BLE001 - surface any SMTP/network error
        print(f"    [gmail] send failed: {exc}")
        return False


# ---------------------------------------------------------------------------
# 1. Report email (to yourself)
# ---------------------------------------------------------------------------
def send_report(jobs: list, attachment_path: str | None = None) -> bool:
    """Email yourself a summary of the given jobs, optionally attaching a file."""
    c = _cfg()
    if not enabled() or not c["report_to"]:
        return False
    if not jobs:
        return False

    top = sorted(jobs, key=lambda x: x.score, reverse=True)[:25]
    lines = ["Top new security jobs:\n"]
    for j in top:
        mail = f"  <{j.emails[0]}>" if getattr(j, "emails", None) else ""
        ctype = getattr(j, "company_type", "") or "-"
        lines.append(f"[{j.score:3}] {j.category:4} {ctype:7} | {j.title}")
        lines.append(f"        {j.company} — {j.location}{mail}")
        lines.append(f"        {j.url}")
    body = "\n".join(lines)

    msg = EmailMessage()
    msg["Subject"] = f"Job Scraper — {len(jobs)} new security jobs"
    msg["From"] = c["user"]
    msg["To"] = c["report_to"]
    msg.set_content(body)

    if attachment_path and Path(attachment_path).exists():
        data = Path(attachment_path).read_bytes()
        msg.add_attachment(
            data,
            maintype="application",
            subtype="vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            filename=Path(attachment_path).name,
        )
    return _send(msg)


# ---------------------------------------------------------------------------
# 2. Application email (to a recruiter) — use carefully
# ---------------------------------------------------------------------------
def send_application(to_email: str, subject: str, body: str,
                     resume_path: str | None = None,
                     cc_self: bool = True) -> bool:
    """Send a job application email to a recruiter.

    SAFETY: sends to exactly one address you pass in. Always CCs you (cc_self)
    so you have a record. Attaches your resume if a path is given. This does
    NOT mass-email — you call it per job, deliberately.
    """
    c = _cfg()
    if not enabled():
        return False
    if not to_email or "@" not in to_email:
        print("    [gmail] invalid recipient — not sending")
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = c["user"]
    msg["To"] = to_email
    if cc_self and c["report_to"]:
        msg["Cc"] = c["report_to"]
    msg.set_content(body)

    if resume_path and Path(resume_path).exists():
        data = Path(resume_path).read_bytes()
        msg.add_attachment(
            data, maintype="application", subtype="pdf",
            filename=Path(resume_path).name,
        )
    elif resume_path:
        print(f"    [gmail] resume not found at {resume_path} — sending without it")

    return _send(msg)


# ---------------------------------------------------------------------------
# CLI helpers
# ---------------------------------------------------------------------------
def _test_login() -> None:
    c = _cfg()
    if not (c["user"] and c["pwd"]):
        print("Set SMTP_USER and SMTP_PASS in .env first.")
        return
    msg = EmailMessage()
    msg["Subject"] = "Job Scraper — SMTP test"
    msg["From"] = c["user"]
    msg["To"] = c["report_to"] or c["user"]
    msg.set_content("If you got this, Gmail SMTP is configured correctly. ✅")
    print("Sent test email." if _send(msg) else "Test failed — see message above.")


def _report_cli() -> None:
    import glob
    from core import store
    jobs = store.load_all()
    xlsx = "output/ALL_jobs_latest.xlsx"
    if not Path(xlsx).exists():
        files = sorted(glob.glob("output/*.xlsx"))
        xlsx = files[-1] if files else None
    ok = send_report(jobs, xlsx)
    print(f"Report emailed ({len(jobs)} jobs, attached {xlsx})." if ok
          else "Report not sent — check .env settings.")


if __name__ == "__main__":
    import sys
    if "--test" in sys.argv:
        _test_login()
    elif "--report" in sys.argv:
        _report_cli()
    else:
        print("Usage: python -m notifications.gmail [--test | --report]")
