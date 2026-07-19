"""
Offline regression tests for the PortSwigger lab-solver hardening.

We can't spin up a live Academy lab in CI (it needs an authenticated PortSwigger
account + an active instance), so these tests pin the *detection / parsing* layer
against captured Academy-style markup. That's the part most likely to drift when
PortSwigger tweaks their markup, and it's what the `portswigger_probe` module was
built to make robust.

Run:  python -m pytest tests/test_lab_solver.py -v
   or: python tests/test_lab_solver.py
"""
from __future__ import annotations

from bachunter.labs import portswigger_probe as probe
from bachunter.labs import portswigger


# A realistic (trimmed) Academy lab page: header widget + title container.
NOTSOLVED = """<!DOCTYPE html><html><head>
<title>Lab: Insecure direct object references | Web Security Academy</title></head>
<body>
<div class='academyLabBanner'>
  <div class='container is-page'>
    <div class='logo'></div>
    <div class='title-container'>
      <h2>Insecure direct object references</h2>
    </div>
    <div class='widgetcontainer-lab-status is-notsolved'>
      <span>LAB</span><p>Not solved</p><span class='lab-status-icon'></span>
    </div>
  </div>
</div>
<section><a href='/chat'>Live chat</a></section>
</body></html>"""

SOLVED = NOTSOLVED.replace("is-notsolved", "is-solved").replace("Not solved", "Solved")


def test_widget_notsolved():
    w = probe.detect_lab_widget(NOTSOLVED)
    assert w["is_lab"] is True
    assert w["is_solved"] is False
    assert w["status_class"] == "is-notsolved"
    assert "insecure direct object" in (w["lab_name"] or "").lower()


def test_widget_solved():
    w = probe.detect_lab_widget(SOLVED)
    assert w["is_lab"] is True
    assert w["is_solved"] is True
    assert w["status_class"] == "is-solved"


def test_widget_absent_on_plain_page():
    w = probe.detect_lab_widget("<html><body>just a shop</body></html>")
    assert w["is_lab"] is False
    assert w["is_solved"] is False


def test_csrf_attribute_order_tolerant():
    assert probe.find_csrf('<input value="AbC123" name="csrf" type="hidden">') == "AbC123"
    assert probe.find_csrf("<input name='csrf' value='XyZ'>") == "XyZ"
    assert probe.find_csrf("<form>no token here</form>") is None


def test_submit_solution_form_discovery():
    html = ("<form action=/submitSolution method=POST>"
            "<input name=csrf value=T0k><input name=answer type=text></form>")
    f = probe.find_submit_solution_form(html)
    assert f is not None
    assert f["action"] == "/submitSolution"
    assert f["field"] == "answer"
    assert f["csrf"] == "T0k"


def test_admin_path_from_inline_and_linked_js():
    inline = '<script>var p = "/admin-8a1b2c";</script>'
    assert probe.extract_admin_path_from_js(inline, lambda s: "") == "/admin-8a1b2c"
    linked = '<script src="/resources/js/main.js"></script>'
    got = probe.extract_admin_path_from_js(linked, lambda s: 'fetch("/admin-deadbeef")')
    assert got == "/admin-deadbeef"


def test_academy_host_detection():
    assert probe.is_academy_host("https://0aXX.web-security-academy.net/") is True
    assert probe.is_academy_host("https://example.com/") is False
    # mirror / custom CNAME: decided by body fingerprint
    assert probe.is_academy_host("https://mirror.example/",
                                 "...widgetcontainer-lab-status...") is True


def test_all_13_labs_have_detect_and_solver():
    """Every detection key must map to a solver, and vice-versa."""
    detect_keys = set(portswigger._DETECT.keys())
    solver_keys = set(portswigger.SOLVERS.keys())
    assert detect_keys == solver_keys, (
        f"detect/solver mismatch: only-detect={detect_keys - solver_keys}, "
        f"only-solver={solver_keys - detect_keys}"
    )
    assert len(solver_keys) == 13
    # Every key in the ordered-detection list is a real key too.
    assert set(portswigger._DETECT_ORDER) == detect_keys


if __name__ == "__main__":
    import sys
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"  PASS  {fn.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"  FAIL  {fn.__name__}: {e}")
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
