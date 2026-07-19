#!/usr/bin/env python3
"""
SQLi Scanner - SQL Injection Detection and Exploitation Tool
Usage: python sqli_scan.py <URL> [--exploit]

Arguments:
    URL       - Target URL with parameter (e.g., http://example.com/page?id=1)
    --exploit - Optional: Enable exploitation mode after detection
"""

import sys
import json
import time
import re
import argparse
from typing import Dict, List, Optional, Any
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

# Import local modules
from sqli_automater.core.requester import Requester
from sqli_automater.core.response import ResponseAnalyzer
from sqli_automater.core.injector import Injector, InjectionPoint, InjectionType
from sqli_automater.detection.detector import Detector
from sqli_automater.detection.waf import WAFDetector

# Import exploitation and output modules
from sqli_exploit import SQLiExploiter
from sqli_output import JSONOutput


def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments (1-2 args max)."""
    parser = argparse.ArgumentParser(
        description='SQLi Scanner - SQL Injection Detection Tool',
        usage='python sqli_scan.py <URL> [--exploit]'
    )
    parser.add_argument('url', help='Target URL with parameter')
    parser.add_argument('--exploit', '-e', action='store_true',
                        help='Enable exploitation after detection')
    return parser.parse_args()


def extract_injection_points(url: str) -> List[InjectionPoint]:
    """Extract testable parameters from URL."""
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    points = []

    for param, values in params.items():
        points.append(InjectionPoint(
            type=InjectionType.GET,
            parameter=param,
            original_value=values[0] if values else '',
            location='url'
        ))
    return points


def run_detection(url: str, requester: Requester) -> Dict[str, Any]:
    """
    Run SQL injection detection on target URL.
    Returns detection results dictionary.
    """
    # Check for WAF first
    waf_detector = WAFDetector(requester)
    waf_detected, waf_name = waf_detector.detect(url)

    # Extract injection points
    points = extract_injection_points(url)
    if not points:
        return {'error': 'No parameters found in URL'}

    # Initialize detector with URL
    detector = Detector(url=url, timeout=30)

    # Run detection - returns list of Finding objects
    finding_objects = detector.detect_vulnerabilities()

    # Convert Finding objects to dictionaries for JSON output
    findings = []
    for f in finding_objects:
        findings.append({
            'technique': f.vuln_type.value,
            'parameter': f.injection_point.parameter,
            'payload': f.payload,
            'dbms': f.dbms,
            'confidence': f.confidence,
            'details': f.details if hasattr(f, 'details') else {}
        })

    return {
        'url': url,
        'waf_detected': waf_detected,
        'waf_name': waf_name,
        'parameters_tested': [p.parameter for p in points],
        'findings': findings,
        'baseline_time': detector.baseline_time if hasattr(detector, 'baseline_time') else 0
    }


def prompt_exploitation(findings: List[Dict]) -> bool:
    """Ask user if they want to exploit the vulnerabilities."""
    if not findings:
        return False

    print("\n" + "="*60, file=sys.stderr)
    print(f"[?] Found {len(findings)} vulnerability(ies).", file=sys.stderr)
    print("    Do you want to exploit them? (y/n): ", end='', file=sys.stderr)

    try:
        response = input().strip().lower()
        return response in ('y', 'yes')
    except (EOFError, KeyboardInterrupt):
        return False


def main():
    """Main entry point."""
    args = parse_arguments()

    # Validate URL
    parsed = urlparse(args.url)
    if not parsed.scheme or not parsed.netloc:
        result = JSONOutput.format_error("Invalid URL format")
        print(json.dumps(result, indent=2))
        sys.exit(1)

    if not parsed.query:
        result = JSONOutput.format_error("URL must contain query parameters")
        print(json.dumps(result, indent=2))
        sys.exit(1)

    # Initialize requester
    requester = Requester(timeout=30)

    # Run detection
    print("[*] Starting SQL injection scan...", file=sys.stderr)
    start_time = time.time()
    detection_result = run_detection(args.url, requester)
    scan_time = time.time() - start_time

    if 'error' in detection_result:
        result = JSONOutput.format_error(detection_result['error'])
        print(json.dumps(result, indent=2))
        sys.exit(1)

    findings = detection_result.get('findings', [])
    print(f"[*] Scan completed in {scan_time:.2f}s", file=sys.stderr)
    print(f"[+] Found {len(findings)} vulnerability(ies)", file=sys.stderr)

    # Exploitation phase
    exploitation_results = []
    if findings and args.exploit:
        if prompt_exploitation(findings):
            print("[*] Starting exploitation...", file=sys.stderr)
            exploiter = SQLiExploiter(requester, args.url)
            exploitation_results = exploiter.exploit(findings)

    # Format and output JSON
    result = JSONOutput.format_scan_result(
        url=args.url,
        findings=findings,
        waf_detected=detection_result.get('waf_detected', False),
        waf_name=detection_result.get('waf_name'),
        exploitation_results=exploitation_results,
        scan_time=scan_time
    )

    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
