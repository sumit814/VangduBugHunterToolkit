"""
Credential vault — interactively collect test accounts once, store them
encrypted on disk, and reuse on later runs without re-prompting.

Design goals:
  - The tester provides accounts ONCE; we never ask again unless they ask us to.
  - Credentials are encrypted at rest (Fernet / AES-128-CBC + HMAC).
  - The encryption key is derived from a machine-local key file (0600),
    so the vault is useless if copied off the box without that key.

This is for AUTHORIZED testing only. The vault is a convenience, not a
secret-management product — treat the key file like an SSH private key.
"""
from __future__ import annotations

import base64
import getpass
import json
import os
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken

# All vault state lives under ~/.bachunter (per-user, outside the repo).
VAULT_DIR = Path(os.environ.get("BACHUNTER_HOME", Path.home() / ".bachunter"))
KEY_FILE = VAULT_DIR / "vault.key"
DATA_FILE = VAULT_DIR / "credentials.enc"


@dataclass
class Account:
    """One test account. `role` maps to models.Role values."""
    role: str            # "admin" | "user" | "user2"
    username: str
    password: str
    label: str = ""      # optional human note, e.g. "wiener"

    def redacted(self) -> dict:
        d = asdict(self)
        d["password"] = "***" if self.password else ""
        return d


def _ensure_dir() -> None:
    VAULT_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(VAULT_DIR, 0o700)
    except OSError:
        pass


def _load_or_create_key() -> bytes:
    _ensure_dir()
    if KEY_FILE.exists():
        return KEY_FILE.read_bytes()
    key = Fernet.generate_key()
    KEY_FILE.write_bytes(key)
    try:
        os.chmod(KEY_FILE, 0o600)
    except OSError:
        pass
    return key


class Vault:
    """Encrypted, per-target account store.

    Accounts are namespaced by `target` (the lab/host base URL) so one vault
    can hold creds for many engagements without collisions.
    """

    def __init__(self) -> None:
        self._fernet = Fernet(_load_or_create_key())
        self._db: dict[str, dict[str, dict]] = self._read()

    # ----- persistence -------------------------------------------------
    def _read(self) -> dict:
        if not DATA_FILE.exists():
            return {}
        try:
            raw = self._fernet.decrypt(DATA_FILE.read_bytes())
            return json.loads(raw.decode("utf-8"))
        except (InvalidToken, ValueError, json.JSONDecodeError):
            # Corrupt or key-mismatch — start fresh rather than crash.
            return {}

    def _write(self) -> None:
        _ensure_dir()
        blob = self._fernet.encrypt(json.dumps(self._db).encode("utf-8"))
        DATA_FILE.write_bytes(blob)
        try:
            os.chmod(DATA_FILE, 0o600)
        except OSError:
            pass

    # ----- API ---------------------------------------------------------
    def get_accounts(self, target: str) -> dict[str, Account]:
        raw = self._db.get(target, {})
        return {role: Account(**data) for role, data in raw.items()}

    def set_account(self, target: str, account: Account) -> None:
        self._db.setdefault(target, {})[account.role] = asdict(account)
        self._write()

    def has_accounts(self, target: str, roles: list[str]) -> bool:
        have = self._db.get(target, {})
        return all(r in have for r in roles)

    def forget(self, target: str) -> None:
        self._db.pop(target, None)
        self._write()

    # ----- interactive prompt -----------------------------------------
    def ensure_accounts(
        self,
        target: str,
        roles: list[str],
        prompt_fn=None,
    ) -> dict[str, Account]:
        """Return accounts for `target`, prompting for any that are missing.

        roles: list of role strings we need, e.g. ["admin", "user"].
        prompt_fn: optional callable(role)->Account for non-interactive/testing.
        """
        accounts = self.get_accounts(target)
        for role in roles:
            if role in accounts:
                continue
            account = prompt_fn(role) if prompt_fn else self._prompt(target, role)
            if account is not None:
                self.set_account(target, account)
                accounts[role] = account
        return accounts

    # Tester-friendly descriptions of each role, so the prompt reads like a
    # human walkthrough instead of internal role slugs.
    ROLE_HELP = {
        "user": ("Account A (low-privilege victim/attacker #1)",
                 "the primary test account — most horizontal IDOR is tested FROM here"),
        "user2": ("Account B (a SECOND low-privilege account)",
                  "used as the 'other user' — A will try to access B's data. "
                  "Create a separate normal account for this."),
        "admin": ("Admin account (high-privilege)",
                  "OPTIONAL — only needed for vertical privilege-escalation tests. "
                  "Leave blank if the app has no admin you control."),
    }

    @classmethod
    def _prompt(cls, target: str, role: str) -> Optional[Account]:
        title, hint = cls.ROLE_HELP.get(
            role, (f"'{role}' account", "a test account for this role"))
        print(f"\n[vault] {title}")
        print(f"        {hint}")
        print(f"        for {target}")
        print("        (leave username blank to skip this account)")
        username = input(f"  → {role} username: ").strip()
        if not username:
            return None
        password = getpass.getpass(f"  → {role} password: ")
        label = input(f"  → {role} label/note (optional, e.g. 'wiener'): ").strip()
        return Account(role=role, username=username, password=password, label=label)
