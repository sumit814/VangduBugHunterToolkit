"""Encoding and obfuscation utilities for payload transformation."""

import urllib.parse
import base64
import re


class Encoder:
    """Handles various encoding and obfuscation techniques."""

    @staticmethod
    def url_encode(payload: str, full: bool = False) -> str:
        """URL encode a payload."""
        if full:
            return urllib.parse.quote(payload, safe='')
        return urllib.parse.quote(payload)

    @staticmethod
    def double_url_encode(payload: str) -> str:
        """Double URL encode a payload."""
        return urllib.parse.quote(urllib.parse.quote(payload, safe=''), safe='')

    @staticmethod
    def hex_encode(payload: str) -> str:
        """Convert payload to hex representation."""
        return ''.join(f'%{ord(c):02x}' for c in payload)

    @staticmethod
    def unicode_encode(payload: str) -> str:
        """Unicode encode a payload."""
        return ''.join(f'%u{ord(c):04x}' for c in payload)

    @staticmethod
    def base64_encode(payload: str) -> str:
        """Base64 encode a payload."""
        return base64.b64encode(payload.encode()).decode()

    @staticmethod
    def char_encode_mysql(payload: str) -> str:
        """Convert string to MySQL CHAR() representation."""
        chars = ','.join(str(ord(c)) for c in payload)
        return f'CHAR({chars})'

    @staticmethod
    def char_encode_postgres(payload: str) -> str:
        """Convert string to PostgreSQL CHR() representation."""
        chars = '||'.join(f'CHR({ord(c)})' for c in payload)
        return chars

    @staticmethod
    def case_swap(payload: str) -> str:
        """Randomly swap case of SQL keywords."""
        keywords = ['SELECT', 'UNION', 'FROM', 'WHERE', 'AND', 'OR', 'ORDER',
                   'BY', 'GROUP', 'HAVING', 'INSERT', 'UPDATE', 'DELETE', 'DROP',
                   'NULL', 'LIKE', 'IN', 'BETWEEN', 'JOIN', 'LEFT', 'RIGHT', 'INNER']
        result = payload
        for kw in keywords:
            pattern = re.compile(re.escape(kw), re.IGNORECASE)
            mixed = ''.join(c.upper() if i % 2 else c.lower() for i, c in enumerate(kw))
            result = pattern.sub(mixed, result)
        return result

    @staticmethod
    def comment_inject(payload: str) -> str:
        """Insert inline comments between SQL keywords."""
        keywords = ['SELECT', 'UNION', 'FROM', 'WHERE', 'AND', 'OR', 'ORDER BY']
        result = payload
        for kw in keywords:
            spaced = '/**/'.join(kw)
            result = re.sub(rf'\b{kw}\b', spaced, result, flags=re.IGNORECASE)
        return result

    @staticmethod
    def space_to_comment(payload: str) -> str:
        """Replace spaces with inline comments."""
        return payload.replace(' ', '/**/')

    @staticmethod
    def space_to_plus(payload: str) -> str:
        """Replace spaces with plus signs."""
        return payload.replace(' ', '+')

    @staticmethod
    def space_to_tab(payload: str) -> str:
        """Replace spaces with tabs."""
        return payload.replace(' ', '\t')

    @staticmethod
    def space_to_newline(payload: str) -> str:
        """Replace spaces with newlines."""
        return payload.replace(' ', '\n')

    @staticmethod
    def null_byte_inject(payload: str) -> str:
        """Add null bytes to payload."""
        return '%00'.join(payload)

    def apply_tampers(self, payload: str, tampers: list) -> str:
        """Apply multiple tamper functions to a payload."""
        tamper_map = {
            'urlencode': self.url_encode,
            'doubleurlencode': self.double_url_encode,
            'hex': self.hex_encode,
            'unicode': self.unicode_encode,
            'base64': self.base64_encode,
            'caseswap': self.case_swap,
            'comment': self.comment_inject,
            'space2comment': self.space_to_comment,
            'space2plus': self.space_to_plus,
            'nullbyte': self.null_byte_inject,
        }

        result = payload
        for tamper in tampers:
            if tamper in tamper_map:
                result = tamper_map[tamper](result)
        return result
