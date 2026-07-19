"""SQL injection payload modules for various database types."""

from .generic import GenericPayloads
from .mysql import MySQLPayloads
from .postgresql import PostgreSQLPayloads
from .mssql import MSSQLPayloads
from .oracle import OraclePayloads
from .sqlite import SQLitePayloads
from .cassandra import CassandraPayloads
from .db2 import DB2Payloads
from .waf_bypass import WAFBypass
from .auth_bypass import AuthBypassPayloads
from .polyglot import PolyglotPayloads

__all__ = [
    'GenericPayloads',
    'MySQLPayloads',
    'PostgreSQLPayloads',
    'MSSQLPayloads',
    'OraclePayloads',
    'SQLitePayloads',
    'CassandraPayloads',
    'DB2Payloads',
    'WAFBypass',
    'AuthBypassPayloads',
    'PolyglotPayloads',
]


# Convenience function to get payloads by DBMS
def get_payloads_for_dbms(dbms: str):
    """Get the appropriate payload class for a database type."""
    dbms_map = {
        'mysql': MySQLPayloads,
        'postgresql': PostgreSQLPayloads,
        'postgres': PostgreSQLPayloads,
        'mssql': MSSQLPayloads,
        'microsoft': MSSQLPayloads,
        'sqlserver': MSSQLPayloads,
        'oracle': OraclePayloads,
        'sqlite': SQLitePayloads,
        'sqlite3': SQLitePayloads,
        'cassandra': CassandraPayloads,
        'db2': DB2Payloads,
        'ibm': DB2Payloads,
    }
    return dbms_map.get(dbms.lower(), GenericPayloads)


# Get all time-based payloads across all databases
def get_all_time_payloads(delay: int = 5):
    """Get time-based payloads for all supported databases."""
    payloads = []

    # MySQL
    for p in MySQLPayloads.TIME_BASED:
        payloads.append({'payload': p.replace('5', str(delay)) if '5' in p else p, 'dbms': 'mysql', 'delay': delay})

    # PostgreSQL
    for p in PostgreSQLPayloads.TIME_BASED:
        payloads.append({'payload': p.replace('5', str(delay)) if '5' in p else p, 'dbms': 'postgresql', 'delay': delay})

    # MSSQL
    for p in MSSQLPayloads.TIME_BASED:
        payloads.append({'payload': p.replace('0:0:5', f'0:0:{delay}') if '0:0:5' in p else p, 'dbms': 'mssql', 'delay': delay})

    # Oracle
    for p in OraclePayloads.TIME_BASED:
        payloads.append({'payload': p.replace(',5)', f',{delay})') if ',5)' in p else p, 'dbms': 'oracle', 'delay': delay})

    # SQLite (heavy queries, no configurable delay)
    for p in SQLitePayloads.TIME_BASED:
        payloads.append({'payload': p, 'dbms': 'sqlite', 'delay': delay})

    # DB2 (heavy queries, no configurable delay)
    for p in DB2Payloads.TIME_BASED:
        payloads.append({'payload': p, 'dbms': 'db2', 'delay': delay})

    # Polyglots
    for p in PolyglotPayloads.TIME_BASED:
        payloads.append({'payload': p, 'dbms': 'multi', 'delay': delay})

    return payloads


# Get all error-based payloads across all databases
def get_all_error_payloads():
    """Get error-based payloads for all supported databases."""
    payloads = []

    for p in MySQLPayloads.ERROR_BASED:
        payloads.append({'payload': p, 'dbms': 'mysql'})

    for p in PostgreSQLPayloads.ERROR_BASED:
        payloads.append({'payload': p, 'dbms': 'postgresql'})

    for p in MSSQLPayloads.ERROR_BASED:
        payloads.append({'payload': p, 'dbms': 'mssql'})

    for p in OraclePayloads.ERROR_BASED:
        payloads.append({'payload': p, 'dbms': 'oracle'})

    for p in SQLitePayloads.ERROR_BASED:
        payloads.append({'payload': p, 'dbms': 'sqlite'})

    for p in DB2Payloads.ERROR_BASED:
        payloads.append({'payload': p, 'dbms': 'db2'})

    return payloads


# Get all boolean-based payloads across all databases
def get_all_boolean_payloads():
    """Get boolean-based payloads for all supported databases."""
    payloads = []

    for p in MySQLPayloads.BOOLEAN_BASED:
        payloads.append({'true': p['true'], 'false': p['false'], 'dbms': 'mysql'})

    for p in PostgreSQLPayloads.BOOLEAN_BASED:
        payloads.append({'true': p['true'], 'false': p['false'], 'dbms': 'postgresql'})

    for p in MSSQLPayloads.BOOLEAN_BASED:
        payloads.append({'true': p['true'], 'false': p['false'], 'dbms': 'mssql'})

    for p in OraclePayloads.BOOLEAN_BASED:
        payloads.append({'true': p['true'], 'false': p['false'], 'dbms': 'oracle'})

    for p in SQLitePayloads.BOOLEAN_BASED:
        payloads.append({'true': p['true'], 'false': p['false'], 'dbms': 'sqlite'})

    for p in DB2Payloads.BOOLEAN_BASED:
        payloads.append({'true': p['true'], 'false': p['false'], 'dbms': 'db2'})

    return payloads
