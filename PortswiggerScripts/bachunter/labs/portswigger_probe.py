"""
PortSwigger Web Security Academy — live-target detection hardening.

This is a *helper* module: it complements ``labs/portswigger.py`` (the solvers)
by parsing the real markup the Academy serves, so the solver can key off what is
actually on the page instead of hard-coded assumptions. Everything here is pure,
side-effect-free string/DOM inspection (the one exception, JS scraping, takes an
injected ``fetch_fn`` so *we* never own the HTTP), which keeps it trivially
unit-testable against captured HTML and resilient to the CSRF/session nuances we
hit on the live boxes.

The lab header is an iframe-less banner PortSwigger injects into every page:

    <div class='widgetcontainer-lab-status is-notsolved'>
        <span>LAB</span>
        <p>Not solved</p>
        <span class='lab-status-icon'></span>
    </div>

and the human-readable lab title lives in an ``<h2>`` inside a title container.
When the lab is solved the container class flips ``is-notsolved`` -> ``is-solved``
and the ``<p>`` reads "Solved". We read both, tolerantly.
"""
from __future__ import annotations

import re
from typing import Callable, Optional
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup


# Host that unambiguously identifies a live Academy instance.
_ACADEMY_HOST = "web-security-academy.net"

# Body fingerprints that mark a page as an Academy lab even off the canonical
# host (mirrors, cached copies, custom CNAMEs pointed at a lab).
_ACADEMY_BODY_MARKERS = (
    "web security academy",
    "widgetcontainer-lab-status",
    "is-notsolved",
    "'academylabheader'",
    "academylabheader",
)

# The lab-status widget container class and the solved/not-solved state classes.
_STATUS_CONTAINER_CLASS = "widgetcontainer-lab-status"
_SOLVED_CLASS = "is-solved"
_NOTSOLVED_CLASS = "is-notsolved"

# Canonical solution endpoint PortSwigger uses when a lab wants a submitted
# answer (e.g. a stolen API key). We only fall back to this when the HTML does
# not spell out its own form.
_DEFAULT_SUBMIT_ACTION = "/submitSolution"
_DEFAULT_SUBMIT_FIELD = "answer"

# Words that flag a <form> as the "submit solution / answer" form.
_SUBMIT_FORM_RE = re.compile(r"submit\s*solution|submitsolution|answer", re.I)


def detect_lab_widget(html: str) -> dict:
    """Parse PortSwigger's lab header widget out of a page.

    Returns a dict with:
      ``is_lab``       -- True if the lab-status widget is present at all.
      ``is_solved``    -- True only when the widget's state class is ``is-solved``
                          (and not ``is-notsolved``); None-safe False otherwise.
      ``lab_name``     -- the human title from the header ``<h2>`` if present.
      ``status_class`` -- the raw state class we matched (``is-solved`` /
                          ``is-notsolved``), or None.

    Robust to attribute ordering and to the widget being rendered with either
    single or double quotes. Never raises."""
    out = {
        "is_lab": False,
        "is_solved": False,
        "lab_name": None,
        "status_class": None,
    }
    if not html:
        return out

    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        return _detect_lab_widget_regex(html, out)

    container = soup.find(
        class_=lambda c: bool(c) and _STATUS_CONTAINER_CLASS in c
    )
    if container is not None:
        out["is_lab"] = True
        classes = container.get("class") or []
        if isinstance(classes, str):
            classes = classes.split()
        if _SOLVED_CLASS in classes and _NOTSOLVED_CLASS not in classes:
            out["is_solved"] = True
            out["status_class"] = _SOLVED_CLASS
        elif _NOTSOLVED_CLASS in classes:
            out["status_class"] = _NOTSOLVED_CLASS

    # Lab title: the header widget wraps it in an <h2>; fall back to any <h2>
    # inside a title-container, then <title>.
    name = _extract_lab_name(soup)
    if name:
        out["lab_name"] = name

    # A page can carry the title/markers without a parsed container (minified /
    # broken markup) — treat body fingerprints as a lab too.
    if not out["is_lab"] and _has_body_markers(html):
        out["is_lab"] = True
        if out["status_class"] is None:
            out.update(_state_from_regex(html))

    return out


def _detect_lab_widget_regex(html: str, out: dict) -> dict:
    """Pure-regex fallback if bs4 blows up on the markup."""
    if _STATUS_CONTAINER_CLASS in html or _has_body_markers(html):
        out["is_lab"] = True
    out.update(_state_from_regex(html))
    m = re.search(r"<h2[^>]*>(.*?)</h2>", html, re.I | re.S)
    if m:
        out["lab_name"] = _clean_text(m.group(1))
    return out


def _state_from_regex(html: str) -> dict:
    """Solved/not-solved state read straight from the raw class attribute."""
    state = {"is_solved": False, "status_class": None}
    if re.search(r"widgetcontainer-lab-status[^>\"']*\bis-solved\b", html) and \
            not re.search(r"widgetcontainer-lab-status[^>\"']*\bis-notsolved\b", html):
        state["is_solved"] = True
        state["status_class"] = _SOLVED_CLASS
    elif _NOTSOLVED_CLASS in html:
        state["status_class"] = _NOTSOLVED_CLASS
    return state


def _extract_lab_name(soup: "BeautifulSoup") -> Optional[str]:
    """Human lab title from the header <h2>, a title-container, or <title>."""
    # PortSwigger's header widget: <div class=title-container><h2>Name</h2>
    for tc in soup.find_all(class_=lambda c: bool(c) and "title-container" in c):
        h2 = tc.find("h2")
        if h2 and h2.get_text(strip=True):
            return _clean_text(h2.get_text())
    h2 = soup.find("h2")
    if h2 and h2.get_text(strip=True):
        return _clean_text(h2.get_text())
    if soup.title and soup.title.get_text(strip=True):
        return _clean_text(soup.title.get_text())
    return None


def find_csrf(html: str) -> Optional[str]:
    """Return the value of a ``name="csrf"`` hidden input, or None.

    Prefers a real DOM parse (handles attribute reordering, e.g. value before
    name) and falls back to a regex for minified/partial fragments."""
    if not html:
        return None
    try:
        soup = BeautifulSoup(html, "html.parser")
        tag = soup.find("input", attrs={"name": "csrf"})
        if tag is not None:
            val = tag.get("value")
            if val:
                return val.strip()
    except Exception:
        pass
    # Fallback: tolerate name/value in either order.
    m = re.search(r'name=["\']csrf["\'][^>]*\bvalue=["\']([^"\']+)["\']', html, re.I)
    if m:
        return m.group(1).strip()
    m = re.search(r'\bvalue=["\']([^"\']+)["\'][^>]*name=["\']csrf["\']', html, re.I)
    return m.group(1).strip() if m else None


def find_submit_solution_form(html: str) -> Optional[dict]:
    """Locate the "submit solution / answer" form.

    Returns ``{"action": <str>, "field": <str>, "csrf": <str|None>}`` describing
    where to POST the answer and under which field name, or None if no such form
    is present. We confirm the real ``action`` and answer field from the HTML
    when it is there; only when the form exists but omits a text field do we fall
    back to PortSwigger's canonical ``/submitSolution`` + ``answer``."""
    if not html:
        return None
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:
        soup = None

    if soup is not None:
        for form in soup.find_all("form"):
            action = (form.get("action") or "").strip()
            haystack = f"{action} {form.get('id', '')} {form.get('class', '')}"
            body_text = form.get_text(" ", strip=True)
            is_submit = (
                "submitsolution" in action.lower()
                or _SUBMIT_FORM_RE.search(haystack) is not None
                or _SUBMIT_FORM_RE.search(body_text) is not None
            )
            if not is_submit:
                continue

            field = _first_answer_field(form)
            csrf = None
            csrf_tag = form.find("input", attrs={"name": "csrf"})
            if csrf_tag is not None:
                csrf = (csrf_tag.get("value") or "").strip() or None
            return {
                "action": action or _DEFAULT_SUBMIT_ACTION,
                "field": field or _DEFAULT_SUBMIT_FIELD,
                "csrf": csrf,
            }

    # No parseable form but the page clearly references the endpoint.
    if re.search(r"submitSolution", html, re.I) or _SUBMIT_FORM_RE.search(html):
        return {
            "action": _DEFAULT_SUBMIT_ACTION,
            "field": _DEFAULT_SUBMIT_FIELD,
            "csrf": find_csrf(html),
        }
    return None


def _first_answer_field(form) -> Optional[str]:
    """Name of the first non-csrf text-ish input in a form (the answer box)."""
    for inp in form.find_all(("input", "textarea")):
        itype = (inp.get("type") or "text").lower()
        name = (inp.get("name") or "").strip()
        if not name or name.lower() == "csrf":
            continue
        if itype in ("hidden", "submit", "button", "checkbox", "radio"):
            continue
        return name
    # Prefer an explicit "answer" field even if hidden.
    ans = form.find("input", attrs={"name": re.compile(r"answer", re.I)})
    if ans is not None:
        return (ans.get("name") or "").strip() or None
    return None


def extract_admin_path_from_js(html: str, fetch_fn: Callable[[str], str]) -> Optional[str]:
    """Scan inline and linked scripts for an ``/admin...`` path.

    ``fetch_fn(url)`` must return the *text* of a linked script (or "" / None on
    failure); we call it only for ``<script src=...>`` references. Inline scripts
    are scanned first (cheaper and usually where the Academy hides the path).
    Never raises — a failing ``fetch_fn`` for one script does not abort the scan."""
    if not html:
        return None

    admin_re = re.compile(r'["\'](/admin[\w\-/]*)["\']')

    inline_blobs: list[str] = []
    src_urls: list[str] = []
    try:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all("script"):
            src = tag.get("src")
            if src:
                src_urls.append(src)
            elif tag.string:
                inline_blobs.append(tag.string)
        if not inline_blobs:
            inline_blobs.append(html)  # ensure we still scan the raw page
    except Exception:
        inline_blobs = [html]
        src_urls = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.I)

    # 1) Inline scripts (and the raw page) first.
    for blob in inline_blobs:
        m = admin_re.search(blob or "")
        if m:
            return m.group(1)

    # 2) Linked scripts, fetched via the injected callback.
    for src in src_urls:
        try:
            text = fetch_fn(src)
        except Exception:
            continue
        if not text:
            continue
        m = admin_re.search(text)
        if m:
            return m.group(1)
    return None


def is_academy_host(url: str, body: str = "") -> bool:
    """True if ``url`` is a live Academy instance.

    Decides on the host first (``web-security-academy.net``); if that is
    inconclusive we sniff the optional ``body`` for the Academy title or the lab
    widget so mirrored/custom-CNAME instances still match."""
    if url:
        try:
            host = (urlsplit(url).hostname or "").lower()
        except Exception:
            host = ""
        if host.endswith(_ACADEMY_HOST) or _ACADEMY_HOST in url.lower():
            return True
    return _has_body_markers(body)


# ----- small shared helpers -------------------------------------------
def _has_body_markers(body: str) -> bool:
    if not body:
        return False
    low = body.lower()
    return any(marker in low for marker in _ACADEMY_BODY_MARKERS)


def _clean_text(text: str) -> str:
    """Collapse whitespace / strip tags left in a captured group."""
    text = re.sub(r"<[^>]+>", " ", text or "")
    return re.sub(r"\s+", " ", text).strip()


# `urljoin` re-exported for callers wiring up a fetch_fn over relative src urls.
__all__ = [
    "detect_lab_widget",
    "find_csrf",
    "find_submit_solution_form",
    "extract_admin_path_from_js",
    "is_academy_host",
    "urljoin",
]
