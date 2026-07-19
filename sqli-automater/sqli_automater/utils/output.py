"""Output formatting and reporting utilities."""

import sys
import json
from datetime import datetime
from typing import Dict, List, Optional
from enum import Enum

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    HAS_COLORAMA = True
except ImportError:
    HAS_COLORAMA = False


class Level(Enum):
    DEBUG = 0
    INFO = 1
    SUCCESS = 2
    WARNING = 3
    ERROR = 4
    CRITICAL = 5


class Output:
    """Handle console output and report generation."""

    def __init__(self, verbose: int = 1, no_color: bool = False):
        self.verbose = verbose
        self.no_color = no_color or not HAS_COLORAMA
        self.findings: List[Dict] = []
        self.start_time = datetime.now()

    def _get_prefix(self, level: Level) -> str:
        """Get colored prefix for output level."""
        if self.no_color:
            prefixes = {
                Level.DEBUG: '[DEBUG]',
                Level.INFO: '[*]',
                Level.SUCCESS: '[+]',
                Level.WARNING: '[!]',
                Level.ERROR: '[-]',
                Level.CRITICAL: '[CRITICAL]'
            }
        else:
            prefixes = {
                Level.DEBUG: f'{Fore.CYAN}[DEBUG]{Style.RESET_ALL}',
                Level.INFO: f'{Fore.BLUE}[*]{Style.RESET_ALL}',
                Level.SUCCESS: f'{Fore.GREEN}[+]{Style.RESET_ALL}',
                Level.WARNING: f'{Fore.YELLOW}[!]{Style.RESET_ALL}',
                Level.ERROR: f'{Fore.RED}[-]{Style.RESET_ALL}',
                Level.CRITICAL: f'{Fore.RED}{Style.BRIGHT}[CRITICAL]{Style.RESET_ALL}'
            }
        return prefixes.get(level, '[?]')

    def _print(self, level: Level, message: str, min_verbose: int = 1):
        """Print message if verbose level is sufficient."""
        if self.verbose >= min_verbose:
            prefix = self._get_prefix(level)
            print(f'{prefix} {message}')
            sys.stdout.flush()

    def debug(self, message: str):
        """Print debug message (verbose >= 3)."""
        self._print(Level.DEBUG, message, min_verbose=3)

    def info(self, message: str):
        """Print info message (verbose >= 1)."""
        self._print(Level.INFO, message, min_verbose=1)

    def success(self, message: str):
        """Print success message (always shown)."""
        self._print(Level.SUCCESS, message, min_verbose=0)

    def warning(self, message: str):
        """Print warning message (verbose >= 1)."""
        self._print(Level.WARNING, message, min_verbose=1)

    def error(self, message: str):
        """Print error message (always shown)."""
        self._print(Level.ERROR, message, min_verbose=0)

    def critical(self, message: str):
        """Print critical message (always shown)."""
        self._print(Level.CRITICAL, message, min_verbose=0)

    def banner(self):
        """Print tool banner."""
        banner = """
  ___  ___  _    _    _         _                        _
 / __|/ _ \| |  (_)  /_\ _  _| |_ ___ _ __  __ _| |_ ___ _ _
 \__ \ (_) | |__| | / _ \ || |  _/ _ \ '  \/ _` |  _/ -_) '_|
 |___/\__\_\____|_|/_/ \_\_,_|\__\___/_|_|_\__,_|\__\___|_|
                                                      v1.0.0
        SQL Injection Testing Tool - For Authorized Testing Only
"""
        if not self.no_color:
            print(f'{Fore.CYAN}{banner}{Style.RESET_ALL}')
        else:
            print(banner)

    def found_vuln(self, param: str, technique: str, dbms: str = None,
                   payload: str = None, details: Dict = None):
        """Record and display a found vulnerability."""
        finding = {
            'timestamp': datetime.now().isoformat(),
            'parameter': param,
            'technique': technique,
            'dbms': dbms,
            'payload': payload,
            'details': details or {}
        }
        self.findings.append(finding)

        msg = f'Vulnerable parameter: {param}'
        if technique:
            msg += f' [{technique}]'
        if dbms:
            msg += f' ({dbms})'
        self.success(msg)

        if payload and self.verbose >= 2:
            self.info(f'Payload: {payload}')

    def progress(self, current: int, total: int, desc: str = ''):
        """Show progress indicator."""
        if self.verbose < 1:
            return
        pct = (current / total) * 100 if total > 0 else 0
        bar_len = 30
        filled = int(bar_len * current / total) if total > 0 else 0
        bar = '=' * filled + '-' * (bar_len - filled)
        print(f'\r[{bar}] {pct:.1f}% {desc}', end='', flush=True)
        if current >= total:
            print()

    def table(self, headers: List[str], rows: List[List[str]]):
        """Print a formatted table."""
        if not rows:
            return

        # Calculate column widths
        widths = [len(h) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                widths[i] = max(widths[i], len(str(cell)))

        # Build format string
        fmt = ' | '.join(f'{{:<{w}}}' for w in widths)
        separator = '-+-'.join('-' * w for w in widths)

        # Print table
        print(fmt.format(*headers))
        print(separator)
        for row in rows:
            print(fmt.format(*[str(c) for c in row]))

    def summary(self):
        """Print scan summary."""
        elapsed = datetime.now() - self.start_time
        print()
        self.info(f'Scan completed in {elapsed.total_seconds():.2f} seconds')

        if self.findings:
            self.success(f'Found {len(self.findings)} vulnerability(ies)')

            # Group by technique
            by_technique = {}
            for f in self.findings:
                tech = f['technique']
                by_technique[tech] = by_technique.get(tech, 0) + 1

            headers = ['Technique', 'Count']
            rows = [[t, str(c)] for t, c in by_technique.items()]
            self.table(headers, rows)
        else:
            self.warning('No vulnerabilities found')

    def save_report(self, filepath: str, format: str = 'json'):
        """Save findings to file."""
        report = {
            'scan_time': self.start_time.isoformat(),
            'duration_seconds': (datetime.now() - self.start_time).total_seconds(),
            'total_findings': len(self.findings),
            'findings': self.findings
        }

        if format == 'json':
            with open(filepath, 'w') as f:
                json.dump(report, f, indent=2)
        else:
            # Simple text format
            with open(filepath, 'w') as f:
                f.write(f"SQLi Automater Report\n")
                f.write(f"Scan Time: {report['scan_time']}\n")
                f.write(f"Duration: {report['duration_seconds']:.2f}s\n")
                f.write(f"Findings: {report['total_findings']}\n\n")

                for i, finding in enumerate(self.findings, 1):
                    f.write(f"--- Finding {i} ---\n")
                    f.write(f"Parameter: {finding['parameter']}\n")
                    f.write(f"Technique: {finding['technique']}\n")
                    f.write(f"DBMS: {finding.get('dbms', 'Unknown')}\n")
                    f.write(f"Payload: {finding.get('payload', 'N/A')}\n\n")

        self.info(f'Report saved to {filepath}')
