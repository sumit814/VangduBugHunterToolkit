"""OOB (out-of-band) collaborator abstraction.

Two backends:
  * interactsh  — auto-started, auto-polled (fully automated confirmation)
  * burp        — user pastes a Burp Collaborator domain; we inject unique
                  markers and print the correlation map for manual checking
Every injection gets a unique marker (a short hex id). We inject
`http://<marker>.<collab-domain>` so that when the target fetches it, the DNS/HTTP
interaction lands on the collaborator with the marker as a subdomain — letting us
map the callback back to the exact injection point that fired.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
import uuid


class OOB:
    def __init__(self, domain: str, backend: str, proc=None, logfile: str | None = None):
        self.domain = domain.strip().rstrip("/")
        self.backend = backend
        self.proc = proc
        self.logfile = logfile
        self.markers: dict[str, dict] = {}   # marker -> {url, where, payload}

    # ---- payload construction ------------------------------------------ #
    def new_marker(self, meta: dict) -> tuple[str, str]:
        """Return (marker, oob_host) for a fresh injection."""
        marker = uuid.uuid4().hex[:12]
        self.markers[marker] = meta
        return marker, f"{marker}.{self.domain}"

    # ---- polling -------------------------------------------------------- #
    def poll_hits(self) -> set[str]:
        """Return the set of markers seen at the collaborator so far."""
        seen: set[str] = set()
        if self.backend == "interactsh" and self.logfile and os.path.exists(self.logfile):
            for line in open(self.logfile, errors="ignore"):
                for m in self.markers:
                    if m in line:
                        seen.add(m)
        return seen

    def stop(self):
        if self.proc:
            try:
                self.proc.terminate()
            except Exception:
                pass


def start_interactsh(server: str = "oast.pro", workdir: str = ".") -> OOB | None:
    """Launch interactsh-client, capture its payload domain + interaction log."""
    payload_file = os.path.join(workdir, "interactsh_payload.txt")
    logfile = os.path.join(workdir, "interactsh_interactions.log")
    for f in (payload_file, logfile):
        try:
            os.remove(f)
        except OSError:
            pass
    try:
        proc = subprocess.Popen(
            ["interactsh-client", "-ps", "-psf", payload_file,
             "-json", "-o", logfile, "-s", server],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        return None
    # wait for the payload domain to be written
    for _ in range(20):
        time.sleep(0.5)
        if os.path.exists(payload_file):
            dom = open(payload_file).read().strip().splitlines()
            if dom and dom[0]:
                return OOB(dom[0], "interactsh", proc=proc, logfile=logfile)
    proc.terminate()
    return None


def make_oob(collab: str | None, workdir: str, log=print) -> OOB | None:
    """Resolve an OOB channel: explicit Burp domain, or auto interactsh."""
    if collab:
        collab = re.sub(r"^https?://", "", collab).strip("/")
        log(f"[oob] using collaborator domain: {collab} (manual polling)")
        return OOB(collab, "burp")
    log("[oob] no collaborator given — starting interactsh-client ...")
    oob = start_interactsh(workdir=workdir)
    if oob:
        log(f"[oob] interactsh ready: *.{oob.domain} (auto-polled)")
    else:
        log("[oob] could not start interactsh — SSRF OOB confirmation disabled")
    return oob
