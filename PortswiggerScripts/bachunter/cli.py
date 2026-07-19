"""
bachunter CLI — entrypoint for the Broken Access Control hunter.

Usage:
  python -m bachunter <target-url>                 # auto: lab-solve or scan
  python -m bachunter <url> --mode scan            # force a full BAC scan
  python -m bachunter <url> --mode lab             # force PortSwigger solver
  python -m bachunter <url> --roles admin user user2
  python -m bachunter <url> --proxy http://127.0.0.1:8080   # route via Burp
  python -m bachunter --forget <url>               # drop stored credentials
  python -m bachunter --solve-all labs.txt         # batch-solve a list of labs
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from .core.config import Config
from .core.vault import Vault
from .engine import Engine
from .labs import portswigger

console = Console()


def _print_findings_table(findings) -> None:
    if not findings:
        console.print("[green]No access-control issues detected.[/green] "
                      "[dim](Not proof of security — review manually.)[/dim]")
        return
    table = Table(title="Broken Access Control — Findings", show_lines=False)
    table.add_column("#", justify="right", style="dim")
    table.add_column("Severity")
    table.add_column("Conf.")
    table.add_column("Technique", style="cyan")
    table.add_column("Title")
    table.add_column("URL", style="green", overflow="fold")
    sev_style = {"Critical": "bold white on red", "High": "bold red",
                 "Medium": "yellow", "Low": "green", "Info": "blue"}
    for i, f in enumerate(findings, 1):
        sev = f.severity.label()
        table.add_row(str(i), f"[{sev_style.get(sev,'white')}]{sev}[/]",
                      f.confidence.label(), f.technique, f.title, f.url)
    console.print(table)


def _run_solve_all(path: str, args) -> int:
    targets = [l.strip() for l in Path(path).read_text().splitlines()
               if l.strip() and not l.startswith("#")]
    console.print(f"[bold]Batch-solving {len(targets)} lab(s)[/bold]")
    table = Table(title="PortSwigger BAC Labs — Batch Result", show_lines=True)
    table.add_column("Lab"); table.add_column("Status"); table.add_column("Notes", overflow="fold")
    solved = 0
    for t in targets:
        try:
            res = portswigger.solve(t, throttle=args.throttle, proxy=args.proxy,
                                    user_agent=args.user_agent)
        except Exception as e:
            res = portswigger.SolveResult("ERROR", False, [], notes=str(e))
        solved += 1 if res.solved else 0
        status = "[bold green]SOLVED[/]" if res.solved else "[bold red]FAILED[/]"
        table.add_row(res.lab, status, res.notes or "")
    console.print(table)
    console.print(f"\n[bold]{solved}/{len(targets)} solved[/bold]")
    return 0 if solved == len(targets) else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="bachunter",
                                description="Broken Access Control hunter + PortSwigger lab solver")
    p.add_argument("target", nargs="?", help="target base URL")
    p.add_argument("--mode", choices=["auto", "lab", "scan", "replay"], default="auto")
    p.add_argument("--har", "--capture", dest="capture_file", metavar="FILE",
                   help="replay mode: HAR / Burp-XML / URL-list of traffic browsed "
                        "as Account A — replayed as B and anon (Autorize workflow)")
    p.add_argument("--roles", nargs="+", default=None,
                   help="roles to authenticate (default: admin user)")
    p.add_argument("--success-marker", action="append", default=[], dest="success_markers",
                   help="string proving privileged access (repeatable)")
    p.add_argument("--proxy", default=None, help="HTTP proxy, e.g. http://127.0.0.1:8080")
    p.add_argument("--user-agent", dest="user_agent", default=None,
                   help="custom User-Agent (REQUIRED by most bug-bounty programs, "
                        "e.g. 'Mozilla/5.0 ... bugbounty-0421')")
    p.add_argument("--throttle", type=float, default=0.0, help="seconds between requests")
    p.add_argument("--depth", type=int, default=None, dest="crawl_depth",
                   help="spider crawl depth (default 2; raise to cover more features)")
    p.add_argument("--max-endpoints", type=int, default=None, dest="max_endpoints",
                   help="cap on endpoints tested (default 300)")
    p.add_argument("--out", dest="out_dir", default="bac_reports")
    p.add_argument("--config", help="YAML config file")
    p.add_argument("--safe", action="store_true", dest="safe_mode",
                   help="read-only mode: only GET/HEAD leave the tool, no scraping "
                        "wordlist, only non-mutating techniques (for strict / "
                        "production programs that forbid scraping & data changes)")
    p.add_argument("--verify-tls", action="store_true")
    p.add_argument("--verbose", action="store_true")
    p.add_argument("--forget", metavar="URL", help="delete stored credentials for a target")
    p.add_argument("--solve-all", metavar="FILE", help="batch-solve labs listed in FILE")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    if args.forget:
        Vault().forget(args.forget)
        console.print(f"[yellow]Forgot credentials for {args.forget}[/yellow]")
        return 0

    if args.solve_all:
        return _run_solve_all(args.solve_all, args)

    if not args.target:
        console.print("[red]error:[/red] a target URL is required")
        return 2

    console.print(Panel.fit("🔓  [bold]bachunter[/bold] — Broken Access Control hunter",
                            border_style="cyan"))

    cfg = (Config.from_file(args.config) if args.config else Config())
    cfg.merge_cli(
        target=args.target, mode=args.mode, proxy=args.proxy, throttle=args.throttle,
        out_dir=args.out_dir, verify_tls=args.verify_tls, verbose=args.verbose,
        capture_file=args.capture_file, user_agent=args.user_agent,
        crawl_depth=args.crawl_depth, max_endpoints=args.max_endpoints,
        safe_mode=args.safe_mode,
    )
    # A capture file implies replay mode.
    if args.capture_file and args.mode == "auto":
        cfg.mode = "replay"
    if args.roles:
        cfg.roles = args.roles
    if args.success_markers:
        cfg.success_markers = args.success_markers

    if cfg.mode == "replay":
        console.print(Panel(
            "[bold]Replay (Autorize) mode[/bold]\n"
            "Browse the target logged in as [cyan]Account A[/cyan], export the "
            "traffic (DevTools → Network → Save all as HAR, or a Burp item "
            "export), and pass it with [green]--har[/green].\n"
            "bachunter replays every request as [cyan]Account B[/cyan] (user2) "
            "and anonymously, then flags any request where B/anon get A's data.\n"
            "[dim]You'll be asked for Account B below (create it yourself).[/dim]",
            title="🔁 Replay mode", border_style="cyan"))

    # Tell the tester up-front what accounts the run will use, so the
    # interactive credential prompt isn't a surprise.
    if cfg.mode in ("auto", "scan"):
        from .core.vault import Vault as _V
        needed = [r for r in cfg.roles if r not in ("anon",)]
        have = _V().has_accounts(cfg.target, needed) if needed else True
        if not have:
            console.print(Panel(
                "[bold]This scan uses two test accounts for cross-account testing:[/bold]\n"
                "  • [cyan]Account A[/cyan] (user)  — the attacker/primary session\n"
                "  • [cyan]Account B[/cyan] (user2) — a second normal account A will try to access\n"
                "  • [dim]admin[/dim] (optional) — only for privilege-escalation tests\n\n"
                "Create these accounts yourself on the target, then enter them below.\n"
                "They're stored [green]encrypted[/green] and reused — you won't be asked again.\n"
                "[dim]Skip any account by leaving its username blank. "
                "Wipe later with --forget <url>.[/dim]",
                title="🔑 Test accounts needed", border_style="yellow"))

    engine = Engine(cfg, log=lambda m: console.print(f"[dim]{m}[/dim]"))
    result = engine.run()

    console.print()
    if result.mode == "lab" and result.lab_result:
        r = result.lab_result
        style = "bold green" if r.solved else "bold red"
        console.print(Panel(str(r), title="Lab Result", border_style=style))
        return 0 if r.solved else 1

    _print_findings_table(result.findings)
    if result.report_paths:
        console.print(f"\n[dim]Reports:[/dim] {result.report_paths.get('html')}")

    _print_verdict(result.findings)

    # Exit non-zero if any HIGH+ finding, useful in CI.
    has_high = any(int(f.severity) >= 3 for f in result.findings)
    return 1 if has_high else 0


def _print_verdict(findings) -> None:
    """A single, unambiguous final answer: was BAC found on the target?"""
    from collections import Counter
    if not findings:
        console.print(Panel(
            "[bold green]RESULT: No broken access control detected[/bold green] "
            "on the tested surface.\n"
            "[dim]Not proof of security — coverage depends on how much of the app "
            "was reached. Try --depth 3 or replay mode with a browsed HAR for "
            "deeper coverage.[/dim]",
            title="✅ BAC verdict", border_style="green"))
        return
    by_sev = Counter(f.severity.label() for f in findings)
    # Highest-confidence findings first — those are the ones worth reporting.
    strong = [f for f in findings if int(f.confidence) >= 1]   # FIRM/CERTAIN
    order = ["Critical", "High", "Medium", "Low", "Info"]
    breakdown = "  ".join(f"[bold]{by_sev[s]}[/bold] {s}" for s in order if by_sev.get(s))
    lead = sorted(findings, key=lambda f: (-int(f.severity), -int(f.confidence)))[:5]
    lines = [f"[bold red]RESULT: Broken access control FOUND — "
             f"{len(findings)} finding(s)[/bold red]",
             f"{breakdown}",
             f"[dim]{len(strong)} at FIRM/CERTAIN confidence (report these first).[/dim]",
             "",
             "[bold]Top findings to verify manually:[/bold]"]
    for f in lead:
        lines.append(f"  • [{f.severity.label()}/{f.confidence.label()}] {f.title}")
    lines.append("")
    lines.append("[yellow]Next:[/yellow] open the HTML report, manually reproduce "
                 "each finding, and add YOUR analysis before reporting "
                 "(raw tool output is rejected by most programs).")
    console.print(Panel("\n".join(lines), title="🚨 BAC verdict", border_style="red"))


if __name__ == "__main__":
    sys.exit(main())
