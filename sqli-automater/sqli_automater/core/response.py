"""Response analysis for SQL injection detection."""

import re
import difflib
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass


@dataclass
class ResponseFingerprint:
    """Fingerprint of an HTTP response for comparison."""
    status_code: int
    content_length: int
    content_hash: int
    word_count: int
    line_count: int
    title: Optional[str]
    has_error: bool
    error_type: Optional[str]


class ResponseAnalyzer:
    """Analyze HTTP responses for SQL injection indicators."""

    # SQL error patterns by DBMS
    ERROR_PATTERNS = {
        'mysql': [
            r"SQL syntax.*MySQL",
            r"Warning.*mysql_",
            r"MySqlException",
            r"valid MySQL result",
            r"check the manual that corresponds to your (MySQL|MariaDB) server version",
            r"MySqlClient\.",
            r"com\.mysql\.jdbc",
            r"Unclosed quotation mark after the character string",
            r"Query Error",
            r"mysql_fetch_array\(\)",
            r"mysql_num_rows\(\)",
        ],
        'postgresql': [
            r"PostgreSQL.*ERROR",
            r"Warning.*\Wpg_",
            r"valid PostgreSQL result",
            r"Npgsql\.",
            r"PG::SyntaxError:",
            r"org\.postgresql\.util\.PSQLException",
            r"ERROR:\s+syntax error at or near",
            r"ERROR: parser: parse error at or near",
            r"PostgreSQL query failed",
            r"pg_query\(\)",
            r"pg_exec\(\)",
        ],
        'mssql': [
            r"Driver.*SQL[\-\_\ ]*Server",
            r"OLE DB.*SQL Server",
            r"(\W|\A)SQL Server[^&lt;&quot;]+Driver",
            r"Warning.*mssql_",
            r"(\W|\A)SQL Server[^&lt;&quot;]+[0-9a-fA-F]{8}",
            r"System\.Data\.SqlClient\.SqlException",
            r"(?s)Exception.*\WRoadhouse\.Cms\.",
            r"Microsoft SQL Native Client error '[0-9a-fA-F]{8}",
            r"ODBC SQL Server Driver",
            r"SQLServer JDBC Driver",
            r"com\.jnetdirect\.jsql",
            r"macaborting the current command",
            r"com\.informix\.jdbc",
            r"com\.microsoft\.jdbc",
        ],
        'oracle': [
            r"\bORA-[0-9][0-9][0-9][0-9]",
            r"Oracle error",
            r"Oracle.*Driver",
            r"Warning.*\Woci_",
            r"Warning.*\Wora_",
            r"oracle\.jdbc\.driver",
            r"quoted string not properly terminated",
            r"SQL command not properly ended",
        ],
        'sqlite': [
            r"SQLite/JDBCDriver",
            r"SQLite.Exception",
            r"System.Data.SQLite.SQLiteException",
            r"Warning.*sqlite_",
            r"Warning.*SQLite3::",
            r"\[SQLITE_ERROR\]",
            r"SQLite error \d+:",
            r"sqlite3.OperationalError:",
            r"SQLite3::SQLException",
            r"org\.sqlite\.JDBC",
            r"SQLiteException",
        ],
        'cassandra': [
            r"InvalidRequestException",
            r"SyntaxException",
            r"com\.datastax\.driver",
            r"CassandraException",
            r"NoHostAvailableException",
            r"UnavailableException",
            r"ReadTimeoutException",
            r"WriteTimeoutException",
            r"cassandra\.cluster",
            r"CQL.*syntax error",
        ],
        'db2': [
            r"DB2 SQL Error",
            r"SQLCODE",
            r"SQLSTATE\[",
            r"CLI0109E",
            r"DB21034E",
            r"SQL0\d+[A-Z]",
            r"com\.ibm\.db2",
            r"SYSIBM\.SYS",
            r"SYSCAT\.",
            r"DB2 Version",
            r"IBM Database",
            r"db2\.jcc",
            r"COM\.ibm\.db2",
        ],
        'generic': [
            r"SQL syntax.*error",
            r"SQL error.*syntax",
            r"syntax error.*SQL",
            r"syntax error at or near",
            r"unterminated quoted string",
            r"quoted string not properly terminated",
            r"unexpected end of SQL command",
            r"unexpected token.*SQL",
            r"unrecognized token.*query",
            r"Query failed.*SQL",
            r"Database error.*query",
            r"SQLSTATE\[",
            r"You have an error in your SQL",
            r"supplied argument is not a valid",
            r"Column count doesn't match",
            r"Unknown column",
            r"Table.*doesn't exist",
            r"Invalid query",
        ]
    }

    # Patterns indicating successful injection
    SUCCESS_PATTERNS = [
        r"root:x:0:0:",           # /etc/passwd leak
        r"Administrator",         # Windows user leak
        r"information_schema",    # MySQL schema access
        r"pg_catalog",            # PostgreSQL catalog
        r"master\.\.sysdatabases",  # MSSQL
        r"sqlite_master",         # SQLite
    ]

    def __init__(self):
        self.baseline: Optional[ResponseFingerprint] = None
        self.compiled_patterns = self._compile_patterns()

    def _compile_patterns(self) -> Dict[str, List[re.Pattern]]:
        """Pre-compile regex patterns for performance."""
        compiled = {}
        for dbms, patterns in self.ERROR_PATTERNS.items():
            compiled[dbms] = [re.compile(p, re.IGNORECASE) for p in patterns]
        compiled['success'] = [re.compile(p, re.IGNORECASE) for p in self.SUCCESS_PATTERNS]
        return compiled

    def set_baseline(self, response) -> ResponseFingerprint:
        """Set baseline response for comparison."""
        self.baseline = self.fingerprint(response)
        return self.baseline

    def fingerprint(self, response) -> ResponseFingerprint:
        """Create a fingerprint of the response."""
        if response is None:
            return ResponseFingerprint(
                status_code=0,
                content_length=0,
                content_hash=0,
                word_count=0,
                line_count=0,
                title=None,
                has_error=False,
                error_type=None
            )

        content = response.text if hasattr(response, 'text') else str(response)

        # Extract title
        title_match = re.search(r'<title[^>]*>([^<]+)</title>', content, re.IGNORECASE)
        title = title_match.group(1).strip() if title_match else None

        # Check for SQL errors
        has_error, error_type = self.detect_sql_error(content)

        return ResponseFingerprint(
            status_code=response.status_code if hasattr(response, 'status_code') else 200,
            content_length=len(content),
            content_hash=hash(content),
            word_count=len(content.split()),
            line_count=content.count('\n'),
            title=title,
            has_error=has_error,
            error_type=error_type
        )

    def detect_sql_error(self, content: str) -> Tuple[bool, Optional[str]]:
        """Detect SQL error messages in response content."""
        for dbms, patterns in self.compiled_patterns.items():
            if dbms == 'success':
                continue
            for pattern in patterns:
                if pattern.search(content):
                    return True, dbms
        return False, None

    def detect_dbms(self, content: str) -> Optional[str]:
        """Detect DBMS from error messages."""
        for dbms in ['mysql', 'postgresql', 'mssql', 'oracle', 'sqlite', 'cassandra', 'db2']:
            for pattern in self.compiled_patterns[dbms]:
                if pattern.search(content):
                    return dbms
        return None

    def compare_responses(self, resp1, resp2) -> Dict:
        """Compare two responses and return similarity metrics."""
        fp1 = self.fingerprint(resp1) if not isinstance(resp1, ResponseFingerprint) else resp1
        fp2 = self.fingerprint(resp2) if not isinstance(resp2, ResponseFingerprint) else resp2

        content1 = resp1.text if hasattr(resp1, 'text') else ''
        content2 = resp2.text if hasattr(resp2, 'text') else ''

        # Calculate text similarity
        similarity = difflib.SequenceMatcher(None, content1, content2).ratio()

        max_len = max(fp1.content_length, fp2.content_length)
        min_len = min(fp1.content_length, fp2.content_length)
        length_ratio = min_len / max_len if max_len > 0 else 1

        return {
            'status_match': fp1.status_code == fp2.status_code,
            'length_diff': abs(fp1.content_length - fp2.content_length),
            'length_ratio': length_ratio,
            'word_diff': abs(fp1.word_count - fp2.word_count),
            'title_match': fp1.title == fp2.title,
            'text_similarity': similarity,
            'hash_match': fp1.content_hash == fp2.content_hash,
        }

    def is_different(self, response, threshold: float = 0.95) -> bool:
        """Check if response is significantly different from baseline."""
        if self.baseline is None:
            return False

        fp = self.fingerprint(response)

        # Different status code is significant
        if fp.status_code != self.baseline.status_code:
            return True

        # New SQL error is significant
        if fp.has_error and not self.baseline.has_error:
            return True

        # Large content length difference
        if self.baseline.content_length > 0:
            ratio = fp.content_length / self.baseline.content_length
            if ratio < 0.5 or ratio > 2.0:
                return True

        # Compare content similarity
        comparison = self.compare_responses(response, self.baseline)
        if comparison['text_similarity'] < threshold:
            return True

        return False

    def analyze_boolean_response(self, true_response, false_response,
                                 baseline_response) -> Dict:
        """Analyze responses for boolean-based blind detection."""
        fp_true  = self.fingerprint(true_response)
        fp_false = self.fingerprint(false_response)
        fp_base  = self.fingerprint(baseline_response)

        true_vs_base  = self.compare_responses(true_response, baseline_response)
        false_vs_base = self.compare_responses(false_response, baseline_response)
        true_vs_false = self.compare_responses(true_response, false_response)

        sim_tb = true_vs_base['text_similarity']
        sim_fb = false_vs_base['text_similarity']
        sim_tf = true_vs_false['text_similarity']

        # ── Method 1: text similarity (adaptive threshold) ──────────────────
        # Use a wider band: true≈baseline AND false≠true
        # threshold depends on how different the pages can naturally be
        sim_threshold  = 0.97   # true must be very close to baseline
        diff_threshold = 0.98   # true vs false must differ by at least 2%

        sim_method = (
            sim_tb >= sim_threshold and
            sim_tf <= diff_threshold and
            sim_tb > sim_fb          # true closer to baseline than false
        )

        # ── Method 2: content length difference ─────────────────────────────
        true_len  = fp_true.content_length
        false_len = fp_false.content_length
        base_len  = fp_base.content_length

        len_diff_tf = abs(true_len - false_len)
        len_diff_fb = abs(false_len - base_len)
        len_diff_tb = abs(true_len  - base_len)

        # Significant if true/false differ by >3% of baseline
        len_threshold = max(50, base_len * 0.03)
        len_method = (
            len_diff_tf > len_threshold and
            len_diff_tb < len_diff_tf        # true closer to baseline size
        )

        # ── Method 3: word count difference ─────────────────────────────────
        word_diff = abs(fp_true.word_count - fp_false.word_count)
        word_threshold = max(5, fp_base.word_count * 0.03)
        word_method = word_diff > word_threshold

        # Vulnerable if ANY 2 of 3 methods agree
        methods_hit = sum([sim_method, len_method, word_method])
        is_vulnerable = methods_hit >= 2

        return {
            'vulnerable': is_vulnerable,
            'methods_hit': methods_hit,
            'sim_method': sim_method,
            'len_method': len_method,
            'word_method': word_method,
            'true_matches_baseline': sim_tb >= sim_threshold,
            'false_differs_baseline': sim_fb < sim_threshold,
            'responses_differ': sim_tf <= diff_threshold,
            'similarity_true_base':  sim_tb,
            'similarity_false_base': sim_fb,
            'similarity_true_false': sim_tf,
            'len_diff_true_false': len_diff_tf,
            'len_diff_false_base': len_diff_fb,
        }

    def analyze_time_response(self, response_time: float,
                              expected_delay: float,
                              baseline_time: float) -> Dict:
        """Analyze response time for time-based blind detection."""
        # Allow 20% tolerance
        min_expected = expected_delay * 0.8

        time_increase = response_time - baseline_time
        is_delayed = time_increase >= min_expected

        return {
            'vulnerable': is_delayed,
            'response_time': response_time,
            'baseline_time': baseline_time,
            'time_increase': time_increase,
            'expected_delay': expected_delay,
            'delay_detected': is_delayed
        }

    def extract_union_columns(self, content: str) -> Optional[int]:
        """Try to extract column count from UNION response."""
        # Look for patterns like "column number 5" or "5 columns"
        patterns = [
            r'column[s]?\s+(\d+)',
            r'(\d+)\s+column',
            r'SELECTs have different number of columns.*?(\d+)',
        ]

        for pattern in patterns:
            match = re.search(pattern, content, re.IGNORECASE)
            if match:
                return int(match.group(1))
        return None
