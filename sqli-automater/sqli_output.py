#!/usr/bin/env python3
"""
SQLi Output Formatter - JSON output with standardized fields.

Required output fields:
- title, short_description, description
- threat_source, threat_categories
- evidence, severity_level
- remediation, recommendations, impacts
"""

from typing import Dict, List, Any, Optional
from datetime import datetime


class JSONOutput:
    """Format scan results into standardized JSON output."""

    # Severity mappings for different vulnerability types
    SEVERITY_MAP = {
        'error': 'HIGH',
        'union': 'HIGH',
        'boolean': 'MEDIUM',
        'time': 'MEDIUM',
        'stacked': 'CRITICAL',
        'oob': 'HIGH',
    }

    # Technique descriptions
    TECHNIQUE_INFO = {
        'error': {
            'name': 'Error-based SQL Injection',
            'description': 'Database error messages reveal query structure and data',
            'impact': 'Direct data extraction through error messages'
        },
        'union': {
            'name': 'UNION-based SQL Injection',
            'description': 'UNION SELECT allows combining results with attacker query',
            'impact': 'Full database extraction possible'
        },
        'boolean': {
            'name': 'Boolean-based Blind SQL Injection',
            'description': 'Application behavior differs based on true/false conditions',
            'impact': 'Data extraction through binary inference'
        },
        'time': {
            'name': 'Time-based Blind SQL Injection',
            'description': 'Response time varies based on injected delay functions',
            'impact': 'Data extraction through timing analysis'
        },
        'stacked': {
            'name': 'Stacked Queries SQL Injection',
            'description': 'Multiple SQL statements can be executed in sequence',
            'impact': 'Arbitrary SQL execution including INSERT/UPDATE/DELETE'
        },
        'oob': {
            'name': 'Out-of-Band SQL Injection',
            'description': 'Data exfiltrated through external channels (DNS/HTTP)',
            'impact': 'Bypass firewall restrictions for data extraction'
        }
    }

    @classmethod
    def format_scan_result(
        cls,
        url: str,
        findings: List[Dict],
        waf_detected: bool = False,
        waf_name: Optional[str] = None,
        exploitation_results: List[Dict] = None,
        scan_time: float = 0
    ) -> Dict[str, Any]:
        """
        Format complete scan result with all required fields.

        Args:
            url: Target URL
            findings: List of vulnerability findings
            waf_detected: Whether WAF was detected
            waf_name: Name of detected WAF
            exploitation_results: Results from exploitation phase
            scan_time: Total scan time in seconds

        Returns:
            Standardized JSON output dictionary
        """
        # Determine highest severity
        severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
        highest_severity = 'INFO'
        for finding in findings:
            technique = finding.get('technique', '').lower()
            sev = cls.SEVERITY_MAP.get(technique, 'MEDIUM')
            if severities.index(sev) < severities.index(highest_severity):
                highest_severity = sev

        # Build evidence list
        evidence = cls._build_evidence(findings, exploitation_results)

        # Build threat categories
        threat_categories = cls._build_threat_categories(findings)

        # Build impacts
        impacts = cls._build_impacts(findings)

        return {
            "title": "SQL Injection Vulnerability Detected",
            "short_description": cls._build_short_description(url, findings),
            "description": cls._build_description(url, findings, waf_detected, waf_name),
            "threat_source": "External",
            "threat_categories": threat_categories,
            "evidence": evidence,
            "severity_level": highest_severity,
            "remediation": cls._get_remediation(),
            "recommendations": cls._get_recommendations(),
            "impacts": impacts,
            "metadata": {
                "scan_time": round(scan_time, 2),
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "target_url": url,
                "waf_detected": waf_detected,
                "waf_name": waf_name,
                "vulnerabilities_found": len(findings),
                "exploitation_attempted": bool(exploitation_results)
            }
        }

    @classmethod
    def _build_short_description(cls, url: str, findings: List[Dict]) -> str:
        """Build short description of findings."""
        if not findings:
            return "No SQL injection vulnerabilities detected"

        techniques = set(f.get('technique', 'Unknown') for f in findings)
        params = set(f.get('parameter', 'Unknown') for f in findings)
        dbms = next((f.get('dbms') for f in findings if f.get('dbms')), 'Unknown')

        return (
            f"SQL Injection found in parameter(s): {', '.join(params)}. "
            f"Techniques: {', '.join(techniques)}. Database: {dbms}"
        )

    @classmethod
    def _build_description(
        cls, url: str, findings: List[Dict],
        waf_detected: bool, waf_name: Optional[str]
    ) -> str:
        """Build detailed description."""
        desc = [
            f"SQL Injection vulnerability detected at: {url}",
            "",
            f"Total vulnerabilities found: {len(findings)}"
        ]

        if waf_detected:
            desc.append(f"WAF Detected: {waf_name or 'Unknown'}")

        desc.append("")
        desc.append("Vulnerability Details:")

        for i, finding in enumerate(findings, 1):
            technique = finding.get('technique', 'Unknown')
            info = cls.TECHNIQUE_INFO.get(technique.lower(), {})
            desc.append(f"  {i}. {info.get('name', technique)}")
            desc.append(f"     Parameter: {finding.get('parameter', 'Unknown')}")
            desc.append(f"     Payload: {finding.get('payload', 'N/A')}")
            if finding.get('dbms'):
                desc.append(f"     Database: {finding.get('dbms')}")

        return "\n".join(desc)

    @classmethod
    def _build_evidence(
        cls, findings: List[Dict],
        exploitation_results: Optional[List[Dict]]
    ) -> List[Dict]:
        """Build evidence list from findings."""
        evidence = []

        for finding in findings:
            evidence.append({
                "type": "vulnerability",
                "technique": finding.get('technique'),
                "parameter": finding.get('parameter'),
                "payload": finding.get('payload'),
                "dbms": finding.get('dbms'),
                "details": finding.get('details', {})
            })

        if exploitation_results:
            for result in exploitation_results:
                evidence.append({
                    "type": "exploitation",
                    "action": result.get('action'),
                    "success": result.get('success'),
                    "data": result.get('data')
                })

        return evidence

    @classmethod
    def _build_threat_categories(cls, findings: List[Dict]) -> List[str]:
        """Build threat categories based on findings."""
        categories = ["SQL Injection", "Injection Attacks", "OWASP Top 10 - A03:2021"]

        techniques = set(f.get('technique', '').lower() for f in findings)

        if 'stacked' in techniques:
            categories.append("Remote Code Execution Risk")
        if 'union' in techniques or 'error' in techniques:
            categories.append("Data Breach Risk")
        if any(t in techniques for t in ['boolean', 'time']):
            categories.append("Blind Data Extraction")

        return categories

    @classmethod
    def _build_impacts(cls, findings: List[Dict]) -> List[Dict]:
        """Build impact assessment."""
        impacts = [
            {
                "category": "Confidentiality",
                "severity": "HIGH",
                "description": "Unauthorized access to sensitive database contents"
            },
            {
                "category": "Integrity",
                "severity": "HIGH",
                "description": "Potential modification or deletion of database records"
            },
            {
                "category": "Availability",
                "severity": "MEDIUM",
                "description": "Denial of service through resource-intensive queries"
            }
        ]

        # Add specific impacts based on techniques
        techniques = set(f.get('technique', '').lower() for f in findings)

        if 'stacked' in techniques:
            impacts.append({
                "category": "System Compromise",
                "severity": "CRITICAL",
                "description": "Potential for command execution via stacked queries"
            })

        return impacts

    @classmethod
    def _get_remediation(cls) -> Dict[str, Any]:
        """Get remediation guidance."""
        return {
            "immediate": [
                "Implement parameterized queries (prepared statements)",
                "Apply input validation and sanitization",
                "Enable Web Application Firewall rules"
            ],
            "short_term": [
                "Audit all database queries for SQL injection",
                "Implement least privilege database access",
                "Enable database query logging and monitoring"
            ],
            "long_term": [
                "Adopt secure coding standards (OWASP)",
                "Implement regular security testing (DAST/SAST)",
                "Train developers on secure coding practices"
            ]
        }

    @classmethod
    def _get_recommendations(cls) -> List[str]:
        """Get security recommendations."""
        return [
            "Use parameterized queries or prepared statements",
            "Implement stored procedures with parameterized calls",
            "Apply strict input validation using allowlists",
            "Escape all user-supplied input",
            "Apply least privilege principle to database accounts",
            "Disable detailed error messages in production",
            "Use Web Application Firewall (WAF)",
            "Conduct regular security assessments",
            "Keep database software and drivers updated",
            "Implement database activity monitoring"
        ]

    @classmethod
    def format_error(cls, error_message: str) -> Dict[str, Any]:
        """Format error response."""
        return {
            "title": "SQL Injection Scan Error",
            "short_description": f"Scan failed: {error_message}",
            "description": (f"The SQL injection scan could not be completed.\n"
                            f"Error: {error_message}"),
            "threat_source": "N/A",
            "threat_categories": [],
            "evidence": [],
            "severity_level": "INFO",
            "remediation": {},
            "recommendations": [],
            "impacts": [],
            "metadata": {
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "error": error_message,
                "status": "failed"
            }
        }

    @classmethod
    def format_exploitation_result(
        cls, action: str, success: bool,
        data: Any = None, error: str = None
    ) -> Dict[str, Any]:
        """Format single exploitation result."""
        return {
            "action": action,
            "success": success,
            "data": data,
            "error": error,
            "timestamp": datetime.utcnow().isoformat() + "Z"
        }
