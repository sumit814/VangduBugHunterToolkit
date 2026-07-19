"""
Telegram notifier — pushes new jobs to your chat.

Reads TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID from the environment (.env).
If either is missing, notifications are silently skipped so the scraper
still works without Telegram configured.

Helper:
    python -m notifications.telegram --chat-id
        Detects your chat ID (send the bot a message first), prints it,
        and offers to save it into .env.
"""

from __future__ import annotations

import os
import time
import requests
from dotenv import load_dotenv

load_dotenv()

API = "https://api.telegram.org/bot{token}/{method}"


def _token() -> str | None:
    return os.getenv("TELEGRAM_BOT_TOKEN") or None


def _chat_id() -> str | None:
    return os.getenv("TELEGRAM_CHAT_ID") or None


def enabled() -> bool:
    return bool(_token() and _chat_id())


def _send(text: str) -> bool:
    token, chat = _token(), _chat_id()
    if not (token and chat):
        return False
    try:
        r = requests.post(
            API.format(token=token, method="sendMessage"),
            json={
                "chat_id": chat,
                "text": text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            },
            timeout=20,
        )
        return r.status_code == 200
    except requests.RequestException:
        return False


def _esc(s: str) -> str:
    return (s or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def notify_new_jobs(jobs: list, top_n: int = 10) -> bool:
    """Send a summary + the top N new jobs. Returns True if sent."""
    if not enabled() or not jobs:
        return False

    soc = sum(1 for j in jobs if j.category == "SOC")
    vapt = sum(1 for j in jobs if j.category == "VAPT")
    header = (f"🛡️ <b>{len(jobs)} new jobs</b>  "
              f"(SOC: {soc} | VAPT: {vapt})")
    _send(header)

    top = sorted(jobs, key=lambda x: x.score, reverse=True)[:top_n]
    for j in top:
        tag = "🔵 SOC" if j.category == "SOC" else (
            "🔴 VAPT" if j.category == "VAPT" else "⚪ OTHER")
        mail = f"\n✉️ {_esc(j.emails[0])}" if j.emails else ""
        msg = (f"<b>[{j.score}] {tag}</b>\n"
               f"<b>{_esc(j.title)}</b>\n"
               f"🏢 {_esc(j.company)}  📍 {_esc(j.location)}"
               f"{mail}\n"
               f'<a href="{_esc(j.url)}">Open / Apply →</a>')
        _send(msg)
        time.sleep(0.4)  # stay under Telegram rate limits
    return True


def _detect_chat_id() -> None:
    token = _token()
    if not token:
        print("No TELEGRAM_BOT_TOKEN in .env"); return
    r = requests.get(API.format(token=token, method="getUpdates"), timeout=20)
    data = r.json()
    updates = data.get("result", [])
    if not updates:
        print("No messages yet. Open Telegram, send your bot any message, "
              "then run this again.")
        return
    chat = updates[-1]["message"]["chat"]
    cid = str(chat["id"])
    name = chat.get("first_name") or chat.get("title") or ""
    print(f"Detected chat: {name}  ->  chat_id = {cid}")

    # Offer to write it into .env
    env_path = ".env"
    try:
        lines = open(env_path).read().splitlines()
    except FileNotFoundError:
        lines = []
    out, found = [], False
    for ln in lines:
        if ln.startswith("TELEGRAM_CHAT_ID="):
            out.append(f"TELEGRAM_CHAT_ID={cid}"); found = True
        else:
            out.append(ln)
    if not found:
        out.append(f"TELEGRAM_CHAT_ID={cid}")
    open(env_path, "w").write("\n".join(out) + "\n")
    print(f"Saved chat_id to {env_path}. Telegram notifications are ready.")


if __name__ == "__main__":
    import sys
    if "--chat-id" in sys.argv:
        _detect_chat_id()
    elif "--test" in sys.argv:
        ok = _send("✅ Job_Nikalo_bot is connected and working.")
        print("Sent test message." if ok else
              "Failed — check TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in .env")
    else:
        print("Usage: python -m notifications.telegram [--chat-id | --test]")
