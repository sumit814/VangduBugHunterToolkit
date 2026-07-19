# SQLi Automater

A Python-based SQL injection testing automation tool for authorized security testing.

## Features

- **Multiple Injection Techniques**
  - Boolean-based blind
  - Error-based
  - UNION-based
  - Time-based blind
  - Stacked queries
  - Out-of-band (OOB)
  - Second-order injection

- **Database Support**
  - MySQL / MariaDB
  - PostgreSQL
  - Microsoft SQL Server
  - Oracle
  - SQLite

- **Detection Capabilities**
  - WAF detection and fingerprinting
  - DBMS auto-detection
  - Parameter discovery
  - Injection point identification

- **Advanced Features**
  - Proxy support
  - Custom headers/cookies
  - Request throttling
  - Multiple tamper scripts
  - JSON/Text output formats

## Installation

```bash
# Clone the repository
git clone https://github.com/example/sqli-automater.git
cd sqli-automater

# Install dependencies
pip install -r requirements.txt

# Install the tool
pip install -e .
```

## Usage

### Basic Usage

```bash
# Test a URL with GET parameter
sqli-automater -u "http://target.com/page?id=1"

# Test POST data
sqli-automater -u "http://target.com/login" --method POST --data "user=admin&pass=test"

# Use specific techniques
sqli-automater -u "http://target.com/page?id=1" --technique BET
```

### Options

```
Target:
  -u, --url URL         Target URL
  --method METHOD       HTTP method (GET, POST, PUT, DELETE)
  --data DATA           POST data

Request:
  --cookie COOKIE       Cookie header value
  --headers HEADERS     Extra headers
  --proxy PROXY         Proxy URL
  --timeout TIMEOUT     Request timeout (default: 30)
  --delay DELAY         Delay between requests

Detection:
  --level {1,2,3}       Test level (1-3)
  --risk {1,2,3}        Risk level (1-3)
  --technique TECH      Techniques (B=Boolean, E=Error, U=Union, S=Stacked, T=Time, O=OOB)
  --dbms DBMS           Force DBMS type
  --skip-waf            Skip WAF detection

Output:
  -v, --verbose         Increase verbosity
  -o, --output FILE     Save report to file
  --format FORMAT       Output format (json/txt)
```

### Examples

```bash
# High-level testing with all techniques
sqli-automater -u "http://target.com/page?id=1" --level 3 --risk 2

# Force MySQL testing through proxy
sqli-automater -u "http://target.com/page?id=1" --dbms mysql --proxy http://127.0.0.1:8080

# Cookie injection testing
sqli-automater -u "http://target.com/page" --cookie "session=abc123" --level 2

# Save results to JSON
sqli-automater -u "http://target.com/page?id=1" -o report.json

# Quiet mode with specific technique
sqli-automater -u "http://target.com/page?id=1" --quiet --technique T
```

## Technique Codes

| Code | Technique |
|------|-----------|
| B | Boolean-based blind |
| E | Error-based |
| U | UNION-based |
| S | Stacked queries |
| T | Time-based blind |
| O | Out-of-band |

## Level and Risk

**Level (1-3):**
- 1: Test GET/POST parameters only
- 2: Also test cookies
- 3: Also test headers (User-Agent, Referer, etc.)

**Risk (1-3):**
- 1: Safe tests only
- 2: Include time-based and stacked queries
- 3: Include potentially destructive tests

## Legal Disclaimer

This tool is intended for authorized security testing and educational purposes only. Unauthorized access to computer systems is illegal. Always obtain proper authorization before testing.

## License

MIT License
