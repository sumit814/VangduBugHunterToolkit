# SQLi Automater - Technical Documentation

## Executive Summary

SQLi Automater is a lightweight, modular SQL injection detection and exploitation tool designed for authorized security testing. Built with a micro-architecture philosophy, it automatically discovers injectable endpoints, detects vulnerabilities using multiple techniques, and extracts database information when exploitation is authorized.

Unlike monolithic scanners, SQLi Automater uses a distributed script approach where each module handles a specific responsibility, maintaining code clarity and enabling easy maintenance. The tool outputs structured JSON reports compatible with security automation pipelines and SIEM integrations.

**Key Metrics:**
- Detection Techniques: 4 (Error-based, Boolean-blind, Time-blind, UNION-based)
- Supported DBMS: 7 (MySQL, PostgreSQL, MSSQL, Oracle, SQLite, Cassandra, DB2)
- Max Lines Per Script: 500 (micro-architecture)
- Output Format: JSON with mandatory security fields

---

## Tool Objectives

### Primary Objectives

1. **Automated Discovery**: Crawl target applications to discover injectable endpoints, forms, and parameters without manual enumeration.

2. **Multi-Technique Detection**: Identify SQL injection vulnerabilities using industry-standard detection techniques from PayloadsAllTheThings.

3. **Safe Exploitation**: Extract database metadata (version, user, database name, tables) upon user authorization without destructive operations.

4. **Standardized Reporting**: Generate JSON reports with mandatory security fields for integration with vulnerability management systems.

### Secondary Objectives

- Minimize false positives through baseline comparison
- Support both authenticated and unauthenticated testing
- Enable CI/CD pipeline integration
- Provide actionable remediation guidance

---

## Key Capabilities

### 1. Endpoint Discovery (`sqli_discover.py`)
- HTML form parsing (GET/POST)
- URL parameter extraction
- Cookie parameter identification
- Link crawling with depth control
- Priority parameter detection (id, user, query, etc.)

### 2. Payload Management (`sqli_payloads.py`)
- PayloadsAllTheThings integration
- Technique-based organization (fuzz, error, time, boolean, union, auth)
- DBMS-specific payload selection
- Built-in fallback payloads

### 3. Vulnerability Detection (`sqli.py`)
- Error-based detection with DBMS fingerprinting
- Boolean-based blind detection via response comparison
- Time-based blind detection with configurable delays
- Entry point fuzzing for initial discovery

### 4. Data Extraction (`sqli_exploit.py`)
- Error-based extraction (UPDATEXML, EXTRACTVALUE, Double Query)
- Boolean-blind character extraction
- Time-blind character extraction
- Multi-DBMS query support

### 5. Structured Reporting (`sqli_output.py`)
- Mandatory security fields (title, severity, evidence, remediation)
- CVSS-aligned severity levels
- Actionable remediation guidance
- Machine-readable JSON format

---

## Paths Covered

### Injection Contexts

| Context | Detection | Exploitation |
|---------|-----------|--------------|
| GET Parameters | Yes | Yes |
| POST Parameters | Yes | Yes |
| Cookie Values | Yes | Partial |
| HTTP Headers | Planned | Planned |

### SQL Injection Techniques

| Technique | Detection | Exploitation | DBMS Support |
|-----------|-----------|--------------|--------------|
| Error-based | Yes | Yes | MySQL, MSSQL, PostgreSQL, Oracle |
| Boolean-blind | Yes | Yes | All |
| Time-blind | Yes | Yes | MySQL, MSSQL, PostgreSQL, Oracle |
| UNION-based | Yes | Yes | All |
| Stacked Queries | Partial | Planned | MSSQL, PostgreSQL |
| Out-of-Band | Planned | Planned | Oracle, MSSQL |

### Database Management Systems

| DBMS | Error Detection | Fingerprinting | Exploitation |
|------|-----------------|----------------|--------------|
| MySQL | Yes | Yes | Full |
| PostgreSQL | Yes | Yes | Full |
| Microsoft SQL Server | Yes | Yes | Full |
| Oracle | Yes | Yes | Partial |
| SQLite | Yes | Yes | Partial |
| IBM DB2 | Yes | Yes | Partial |
| Cassandra (CQL) | Yes | Yes | Limited |

---

## Workflow Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                        USER INPUT                                │
│                    python sqli.py <URL>                         │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                   PHASE 1: DISCOVERY                            │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐             │
│  │ Crawl Site  │→ │ Parse Forms │→ │ Extract     │             │
│  │ (depth=2)   │  │ GET/POST    │  │ Parameters  │             │
│  └─────────────┘  └─────────────┘  └─────────────┘             │
│                              │                                   │
│                              ▼                                   │
│                   ┌─────────────────┐                           │
│                   │ Priority Sort   │                           │
│                   │ (id,user,query) │                           │
│                   └─────────────────┘                           │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                   PHASE 2: DETECTION                            │
│  For each parameter:                                            │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐             │
│  │ Get         │→ │ Fuzz Test   │→ │ Error-based │             │
│  │ Baseline    │  │ (15 payloads)│  │ Test        │             │
│  └─────────────┘  └─────────────┘  └─────────────┘             │
│                              │                                   │
│                              ▼                                   │
│  ┌─────────────┐  ┌─────────────┐                               │
│  │ Boolean     │→ │ Time-based  │                               │
│  │ Blind Test  │  │ Test        │                               │
│  └─────────────┘  └─────────────┘                               │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                   PHASE 3: EXPLOITATION (Optional)              │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │              User Confirmation Required                  │   │
│  │                  "Exploit? (y/n)"                       │   │
│  └─────────────────────────────────────────────────────────┘   │
│                              │                                   │
│                    ┌─────────┴─────────┐                        │
│                    ▼                   ▼                        │
│            ┌─────────────┐     ┌─────────────┐                 │
│            │ Error-based │     │ Blind       │                 │
│            │ Extraction  │     │ Extraction  │                 │
│            └─────────────┘     └─────────────┘                 │
│                    │                   │                        │
│                    └─────────┬─────────┘                        │
│                              ▼                                   │
│                   ┌─────────────────┐                           │
│                   │ Extract:        │                           │
│                   │ - Version       │                           │
│                   │ - User          │                           │
│                   │ - Database      │                           │
│                   │ - Tables        │                           │
│                   └─────────────────┘                           │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                   PHASE 4: REPORTING                            │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │                    JSON Output                           │   │
│  │  - title, short_description, description                │   │
│  │  - threat_source, threat_categories                     │   │
│  │  - evidence[], severity_level                           │   │
│  │  - remediation{}, recommendations[]                     │   │
│  │  - impacts[], metadata{}                                │   │
│  └─────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

---

## False Positive Reduction Strategy

### 1. Baseline Comparison
```python
# Establish baseline before testing
baseline_response = request(url_with_original_value)
baseline_length = len(baseline_response.text)
baseline_status = baseline_response.status_code
```

### 2. Multi-Factor Validation

| Factor | Weight | Description |
|--------|--------|-------------|
| SQL Error Present | High | DBMS-specific error patterns detected |
| Error Not in Baseline | High | Error is new, not pre-existing |
| Response Length Delta | Medium | Significant change from baseline |
| Status Code Change | Medium | HTTP status differs from baseline |
| DBMS Fingerprint | High | Specific DBMS identified |

### 3. Boolean-Blind Validation
```python
# Require significant difference between TRUE and FALSE responses
true_response = inject("' AND '1'='1'-- -")
false_response = inject("' AND '1'='2'-- -")

# Must have >50 character difference to be valid
if abs(len(true_response) - len(false_response)) < 50:
    return "Cannot distinguish - likely false positive"
```

### 4. Time-Blind Validation
```python
# Require 80% of expected delay to confirm
expected_delay = 5  # seconds
actual_delay = measure_response_time(time_payload)

if actual_delay >= expected_delay * 0.8:
    return "Confirmed time-based SQLi"
```

### 5. Duplicate Suppression
- Same parameter + same technique + same URL = single finding
- Prevents report flooding from multiple payload matches

---

## Output Structure

### JSON Schema

```json
{
  "title": "string (required)",
  "short_description": "string (required)",
  "description": "string (required)",
  "threat_source": "string (required) - External|Internal|Partner",
  "threat_categories": ["array of strings (required)"],
  "evidence": [
    {
      "type": "vulnerability|exploitation",
      "technique": "string",
      "parameter": "string",
      "payload": "string",
      "dbms": "string|null",
      "details": {}
    }
  ],
  "severity_level": "string (required) - CRITICAL|HIGH|MEDIUM|LOW|INFO",
  "remediation": {
    "immediate": ["array of strings"],
    "short_term": ["array of strings"],
    "long_term": ["array of strings"]
  },
  "recommendations": ["array of strings (required)"],
  "impacts": [
    {
      "category": "Confidentiality|Integrity|Availability",
      "severity": "HIGH|MEDIUM|LOW",
      "description": "string"
    }
  ],
  "metadata": {
    "scan_time": "number (seconds)",
    "timestamp": "ISO 8601 string",
    "target_url": "string",
    "waf_detected": "boolean",
    "waf_name": "string|null",
    "vulnerabilities_found": "number",
    "exploitation_attempted": "boolean"
  }
}
```

### Severity Level Mapping

| Vulnerabilities Found | DBMS Confirmed | Exploitation Success | Severity |
|-----------------------|----------------|---------------------|----------|
| 0 | - | - | INFO |
| 1+ | No | No | LOW |
| 1+ | Yes | No | MEDIUM |
| 1+ | Yes | Yes | HIGH |
| 1+ (auth bypass) | Yes | Yes | CRITICAL |

---

## Output File Handling

### Console Output (stderr)
Progress messages, status updates, and extracted data are written to stderr:
```
[*] Phase 1: Discovering endpoints...
[+] Found 10 parameter(s) to test
[*] Phase 2: Testing for SQL injection...
    [+] VULNERABLE: Error-based
==================================================
[+] EXTRACTED DATA:
    version: 8.0.22-0ubuntu0.20.04.2
    database: acuart
==================================================
```

### JSON Output (stdout)
Machine-readable results are written to stdout for pipeline integration:
```bash
# Save to file
python sqli.py "http://target.com/?id=1" > results.json

# Pipe to jq for processing
python sqli.py "http://target.com/?id=1" | jq '.evidence[]'

# Integrate with other tools
python sqli.py "http://target.com/?id=1" | process_vulnerabilities.py
```

### File Operations
- **No local data storage**: Tool does not create temporary files or databases
- **Stateless execution**: Each run is independent
- **Output redirection**: Use shell redirection for file output

---

## Intended Use Cases

### 1. Penetration Testing Engagement
```bash
# Full scan with exploitation on authorized target
python sqli.py "https://client-app.com/search?q=test" --exploit
```

### 2. CI/CD Security Pipeline
```bash
# Automated scan in deployment pipeline
python sqli.py "$STAGING_URL" 2>/dev/null | \
  jq -e '.metadata.vulnerabilities_found == 0' || exit 1
```

### 3. Bug Bounty Reconnaissance
```bash
# Quick scan without exploitation
python sqli.py "https://bugbounty-target.com/api/v1/users?id=1"
```

### 4. Security Audit Documentation
```bash
# Generate compliance report
python sqli.py "https://internal-app.local/admin" --exploit > audit_report.json
```

### 5. Developer Security Testing
```bash
# Test local development environment
python sqli.py "http://localhost:8080/api/products?category=1"
```

---

## Limitations

### Technical Limitations

| Limitation | Description | Workaround |
|------------|-------------|------------|
| No JavaScript Rendering | Cannot discover endpoints in SPAs | Use browser dev tools to find API endpoints |
| Single-threaded | Sequential parameter testing | Run multiple instances for different targets |
| No Session Management | Limited authenticated testing | Manually add cookies via code modification |
| Error Message Truncation | DBMS error length limits extraction | Use multiple queries for full data |
| WAF Bypass | Basic evasion only | Use dedicated WAF bypass tools |

### Scope Limitations

1. **No Destructive Operations**: Tool does not perform DROP, DELETE, UPDATE, or INSERT operations
2. **Read-Only Exploitation**: Only extracts metadata, not full table dumps
3. **No Privilege Escalation**: Does not attempt database privilege escalation
4. **No File Operations**: Does not attempt file read/write via SQLi
5. **No OS Command Execution**: Does not attempt xp_cmdshell or similar

### Detection Limitations

- May miss second-order SQL injection
- Limited detection of stored procedure injection
- No JSON/XML injection detection
- No NoSQL injection detection (except Cassandra CQL)

---

## Developer Integration Guide

### Python Integration

```python
#!/usr/bin/env python3
"""Example: Integrate SQLi scanner into Python application."""

import subprocess
import json

def scan_for_sqli(target_url: str, exploit: bool = False) -> dict:
    """
    Run SQLi scan and return results.

    Args:
        target_url: URL to scan
        exploit: Whether to attempt exploitation

    Returns:
        Dictionary containing scan results
    """
    cmd = ["python3", "sqli.py", target_url]
    if exploit:
        cmd.append("--exploit")

    # Run scan, capture JSON output
    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        input="y\n" if exploit else ""  # Auto-confirm exploitation
    )

    # Parse JSON from stdout
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"error": "Failed to parse output", "raw": result.stdout}


def is_vulnerable(scan_result: dict) -> bool:
    """Check if target is vulnerable."""
    return scan_result.get("metadata", {}).get("vulnerabilities_found", 0) > 0


def get_extracted_data(scan_result: dict) -> list:
    """Extract successfully retrieved database information."""
    extracted = []
    for evidence in scan_result.get("evidence", []):
        if evidence.get("type") == "exploitation" and evidence.get("success"):
            extracted.append(evidence.get("data"))
    return extracted


# Usage example
if __name__ == "__main__":
    results = scan_for_sqli("http://testphp.vulnweb.com/listproducts.php?cat=1", exploit=True)

    if is_vulnerable(results):
        print(f"VULNERABLE: {results['short_description']}")
        for data in get_extracted_data(results):
            print(f"  Database: {data.get('database')}")
            print(f"  Version: {data.get('version')}")
            print(f"  Tables: {data.get('tables')}")
```

### Importing Modules Directly

```python
#!/usr/bin/env python3
"""Example: Import scanner modules directly."""

from sqli_discover import SQLiDiscovery
from sqli_payloads import get_loader
from sqli_exploit import SQLiExploiter
from sqli_output import JSONOutput
import requests

# Discovery
discovery = SQLiDiscovery("http://target.com/", timeout=10, max_depth=2)
result = discovery.discover()
parameters = discovery.get_priority_parameters()

print(f"Found {len(parameters)} parameters")

# Payload loading
loader = get_loader()
fuzz_payloads = loader.get_fuzz_payloads()
error_payloads = loader.get_error_payloads(dbms='mysql')

print(f"Loaded {len(fuzz_payloads)} fuzz payloads")

# Exploitation
session = requests.Session()
exploiter = SQLiExploiter(session, "http://target.com/page?id=1")
findings = [{"technique": "error-based", "parameter": "id", "dbms": "mysql",
             "param_type": "GET", "url": "http://target.com/page?id=1"}]
exploitation_results = exploiter.exploit(findings)

# Output formatting
output = JSONOutput.format_scan_result(
    url="http://target.com/",
    findings=findings,
    waf_detected=False,
    waf_name=None,
    exploitation_results=exploitation_results,
    scan_time=45.2
)
```

---

## Cross-Language Integration Examples

### Bash Script Integration

```bash
#!/bin/bash
# sqli_scan.sh - Wrapper script for SQLi scanner

TARGET="$1"
OUTPUT_FILE="${2:-scan_results.json}"

if [ -z "$TARGET" ]; then
    echo "Usage: $0 <target_url> [output_file]"
    exit 1
fi

echo "[*] Scanning: $TARGET"

# Run scan and save output
python3 sqli.py "$TARGET" > "$OUTPUT_FILE" 2>/dev/null

# Check results
VULNS=$(jq -r '.metadata.vulnerabilities_found' "$OUTPUT_FILE")

if [ "$VULNS" -gt 0 ]; then
    echo "[!] VULNERABLE: $VULNS vulnerabilities found"
    jq -r '.evidence[] | select(.type=="vulnerability") | "  - \(.parameter): \(.technique)"' "$OUTPUT_FILE"
    exit 1
else
    echo "[+] No vulnerabilities found"
    exit 0
fi
```

### Node.js Integration

```javascript
// sqli_scanner.js - Node.js wrapper
const { spawn } = require('child_process');

async function scanForSQLi(targetUrl, options = {}) {
    return new Promise((resolve, reject) => {
        const args = ['sqli.py', targetUrl];
        if (options.exploit) args.push('--exploit');

        const proc = spawn('python3', args);
        let stdout = '';
        let stderr = '';

        proc.stdout.on('data', (data) => { stdout += data; });
        proc.stderr.on('data', (data) => { stderr += data; });

        // Auto-confirm exploitation if requested
        if (options.exploit) {
            proc.stdin.write('y\n');
            proc.stdin.end();
        }

        proc.on('close', (code) => {
            try {
                const results = JSON.parse(stdout);
                resolve({
                    success: true,
                    results,
                    logs: stderr
                });
            } catch (e) {
                reject(new Error(`Failed to parse output: ${e.message}`));
            }
        });
    });
}

// Usage
(async () => {
    const scan = await scanForSQLi('http://testphp.vulnweb.com/listproducts.php?cat=1');
    console.log(`Found ${scan.results.metadata.vulnerabilities_found} vulnerabilities`);
})();
```

### Go Integration

```go
// sqli_scanner.go - Go wrapper
package main

import (
    "encoding/json"
    "fmt"
    "os/exec"
)

type ScanResult struct {
    Title            string `json:"title"`
    ShortDescription string `json:"short_description"`
    SeverityLevel    string `json:"severity_level"`
    Metadata         struct {
        VulnerabilitiesFound int     `json:"vulnerabilities_found"`
        ScanTime             float64 `json:"scan_time"`
    } `json:"metadata"`
}

func ScanForSQLi(targetURL string) (*ScanResult, error) {
    cmd := exec.Command("python3", "sqli.py", targetURL)
    output, err := cmd.Output()
    if err != nil {
        return nil, fmt.Errorf("scan failed: %w", err)
    }

    var result ScanResult
    if err := json.Unmarshal(output, &result); err != nil {
        return nil, fmt.Errorf("parse failed: %w", err)
    }

    return &result, nil
}

func main() {
    result, err := ScanForSQLi("http://testphp.vulnweb.com/listproducts.php?cat=1")
    if err != nil {
        panic(err)
    }

    fmt.Printf("Vulnerabilities: %d\n", result.Metadata.VulnerabilitiesFound)
    fmt.Printf("Severity: %s\n", result.SeverityLevel)
}
```

### Ruby Integration

```ruby
# sqli_scanner.rb - Ruby wrapper
require 'json'
require 'open3'

class SQLiScanner
  def self.scan(target_url, exploit: false)
    cmd = ['python3', 'sqli.py', target_url]
    cmd << '--exploit' if exploit

    stdin_data = exploit ? "y\n" : ""
    stdout, stderr, status = Open3.capture3(*cmd, stdin_data: stdin_data)

    {
      results: JSON.parse(stdout),
      logs: stderr,
      success: status.success?
    }
  rescue JSON::ParserError => e
    { error: e.message, raw_output: stdout }
  end

  def self.vulnerable?(target_url)
    result = scan(target_url)
    result.dig(:results, 'metadata', 'vulnerabilities_found').to_i > 0
  end
end

# Usage
result = SQLiScanner.scan('http://testphp.vulnweb.com/listproducts.php?cat=1', exploit: true)
puts "Found #{result[:results]['metadata']['vulnerabilities_found']} vulnerabilities"
```

---

## Tools Usage

### Command Line Interface

```
Usage: python sqli.py <URL> [--exploit]

Arguments:
  URL                 Target URL (base URL or with parameters)

Options:
  --exploit, -e       Enable exploitation after detection

Examples:
  # Basic scan
  python sqli.py "http://target.com/page?id=1"

  # Scan with exploitation
  python sqli.py "http://target.com/page?id=1" --exploit

  # Scan base URL (auto-discovery)
  python sqli.py "http://target.com/"

  # Save output to file
  python sqli.py "http://target.com/?id=1" > results.json

  # Auto-confirm exploitation
  echo "y" | python sqli.py "http://target.com/?id=1" --exploit
```

### Module Usage

```bash
# Test payload loader
python sqli_payloads.py

# Test discovery module
python sqli_discover.py "http://target.com/"

# Test output formatter
python sqli_output.py
```

### Environment Requirements

```bash
# Python 3.7+
python3 --version

# Required packages
pip install requests

# Optional: PayloadsAllTheThings for extended payloads
git clone https://github.com/swisskyrepo/PayloadsAllTheThings.git "SQL Injection"
```

---

## Standards Alignment

### OWASP Alignment

| OWASP Reference | Coverage |
|-----------------|----------|
| OWASP Top 10 - A03:2021 Injection | Primary Focus |
| OWASP Testing Guide v4 - WSTG-INPV-05 | SQL Injection Testing |
| OWASP ASVS 4.0 - V5.3 | Output Encoding |

### CWE Mapping

| CWE ID | Name | Detection |
|--------|------|-----------|
| CWE-89 | SQL Injection | Yes |
| CWE-564 | SQL Injection: Hibernate | Partial |
| CWE-943 | Improper Neutralization in Data Query Logic | Yes |

### CVSS v3.1 Alignment

```
Base Score Calculation for Confirmed SQLi:
- Attack Vector (AV): Network (N)
- Attack Complexity (AC): Low (L)
- Privileges Required (PR): None (N)
- User Interaction (UI): None (N)
- Scope (S): Unchanged (U)
- Confidentiality (C): High (H)
- Integrity (I): High (H)
- Availability (A): High (H)

Typical CVSS Score: 9.8 (Critical)
```

### NIST Alignment

| NIST SP 800-53 | Control | Relevance |
|----------------|---------|-----------|
| SI-10 | Information Input Validation | Primary |
| SI-11 | Error Handling | Detection |
| AU-2 | Audit Events | Logging |

---

## Conclusion

SQLi Automater provides a focused, efficient approach to SQL injection detection and exploitation for authorized security testing. Its micro-architecture design ensures maintainability, while its structured JSON output enables seamless integration with modern security workflows.

### Key Strengths

1. **Automated Discovery**: Eliminates manual endpoint enumeration
2. **Multi-Technique Detection**: Comprehensive vulnerability coverage
3. **Safe Exploitation**: User-confirmed, read-only data extraction
4. **Pipeline Ready**: JSON output for CI/CD integration
5. **Standards Compliant**: OWASP, CWE, and CVSS aligned

### Recommended Usage

- Always obtain proper authorization before testing
- Use `--exploit` only when data extraction is authorized
- Integrate JSON output with vulnerability management systems
- Combine with WAF bypass tools for hardened targets
- Review false positive indicators before reporting

### Future Enhancements

- [ ] Multi-threaded scanning
- [ ] Session/authentication support
- [ ] Advanced WAF bypass techniques
- [ ] Second-order SQLi detection
- [ ] GraphQL injection support
- [ ] REST API mode

---

**Version**: 1.0.0
**License**: For authorized security testing only
**Repository**: `/mnt/g/scripts/sqli-automater/`

---

*This documentation is intended for security professionals conducting authorized penetration testing. Unauthorized use of this tool against systems you do not own or have permission to test is illegal.*
