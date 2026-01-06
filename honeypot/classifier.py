#!/usr/bin/env python3
"""
Classifier module for POP3 Honeypot
Implements heuristic rules for attack classification
"""

import re
import json
from typing import Dict, Tuple
from database import get_recent_events, get_connection_count


class AttackClassifier:
    """Classifies POP3 honeypot events based on heuristic rules"""

    # Command injection patterns
    COMMAND_INJECTION_PATTERNS = [
        r';.*(?:ls|cat|nc|bash|sh|wget|curl|id|uname|whoami)',
        r'&&.*(?:ls|cat|nc|bash|sh|wget|curl|id|uname|whoami)',
        r'\|.*(?:ls|cat|nc|bash|sh|wget|curl|id|uname|whoami)',
        r'`.*(?:ls|cat|nc|bash|sh|wget|curl|id|uname|whoami)`',
        r'\$\(.*(?:ls|cat|nc|bash|sh|wget|curl|id|uname|whoami)\)',
        r'/bin/(?:sh|bash|dash|zsh)',
        r'nc\s+-[lve]',
        r'bash\s+-[ic]',
    ]

    # Buffer overflow patterns
    BUFFER_OVERFLOW_PATTERNS = [
        r'A{100,}',  # Long sequences of same character
        r'%s{10,}',  # Format string attacks
        r'%x{10,}',
        r'%n{5,}',
        r'\x90{50,}',  # NOP sled (shellcode)
    ]

    # Protocol abuse patterns
    PROTOCOL_ABUSE_KEYWORDS = [
        'RETR', 'DELE', 'LIST', 'STAT', 'UIDL', 'TOP'
    ]

    def __init__(self):
        self.command_injection_regex = [re.compile(p, re.IGNORECASE) for p in self.COMMAND_INJECTION_PATTERNS]
        self.buffer_overflow_regex = [re.compile(p, re.IGNORECASE) for p in self.BUFFER_OVERFLOW_PATTERNS]

    def classify(self, event_data: Dict) -> Tuple[str, float, Dict]:
        """
        Classify an event based on heuristic rules

        Args:
            event_data: Dictionary containing event information
                - event_type: Type of event (connection, auth_attempt, command, etc.)
                - src_ip: Source IP address
                - raw: Raw data/command
                - parsed: Parsed command or data
                - additional context fields

        Returns:
            Tuple of (classification, confidence, details)
        """
        event_type = event_data.get('event_type', '')
        src_ip = event_data.get('src_ip', '')
        raw = event_data.get('raw', '')
        parsed = event_data.get('parsed', '')
        username = event_data.get('username', '')
        success = event_data.get('success', False)

        # Rule 1: Brute Force Detection
        if event_type == 'auth_attempt':
            result = self._check_brute_force(src_ip, success, username)
            if result[0] != 'unknown':
                return result

        # Rule 2: Command Injection Detection
        result = self._check_command_injection(raw, parsed)
        if result[0] != 'unknown':
            return result

        # Rule 3: Buffer Overflow Detection
        result = self._check_buffer_overflow(raw, parsed, username)
        if result[0] != 'unknown':
            return result

        # Rule 4: Scanning Detection
        result = self._check_scanning(src_ip, event_type)
        if result[0] != 'unknown':
            return result

        # Rule 5: Protocol Abuse Detection
        result = self._check_protocol_abuse(event_data)
        if result[0] != 'unknown':
            return result

        # Default: unknown/benign
        return ('unknown', 0.1, {'reason': 'No attack pattern detected'})

    def _check_brute_force(self, src_ip: str, success: bool, username: str) -> Tuple[str, float, Dict]:
        """
        Detect brute force attacks

        Heuristic: ≥10 failed auth attempts from same IP within 60 seconds
        """
        if success:
            return ('unknown', 0.0, {})

        # Get recent auth attempts from this IP
        recent_attempts = get_recent_events(src_ip, seconds=60, event_type='auth_attempt')

        if len(recent_attempts) >= 10:
            # Count unique usernames
            usernames = set()
            for attempt in recent_attempts:
                try:
                    details = json.loads(attempt[12]) if attempt[12] else {}  # details field
                    usernames.add(details.get('username', ''))
                except:
                    pass

            confidence = 0.9
            if len(usernames) > 5:
                # Multiple usernames = username enumeration
                confidence = 0.95

            return (
                'brute_force',
                confidence,
                {
                    'reason': 'Multiple failed auth attempts detected',
                    'attempts_count': len(recent_attempts),
                    'unique_usernames': len(usernames),
                    'time_window': '60s'
                }
            )

        return ('unknown', 0.0, {})

    def _check_command_injection(self, raw: str, parsed: str) -> Tuple[str, float, Dict]:
        """
        Detect command injection attempts

        Heuristic: Look for shell command patterns in input
        """
        text = f"{raw} {parsed}".lower()
        matched_patterns = []

        for regex in self.command_injection_regex:
            if regex.search(text):
                matched_patterns.append(regex.pattern)

        if matched_patterns:
            confidence = min(0.95, 0.70 + len(matched_patterns) * 0.05)
            return (
                'command_injection',
                confidence,
                {
                    'reason': 'Command injection patterns detected',
                    'matched_patterns': matched_patterns[:3],  # Limit to first 3
                    'pattern_count': len(matched_patterns)
                }
            )

        return ('unknown', 0.0, {})

    def _check_buffer_overflow(self, raw: str, parsed: str, username: str) -> Tuple[str, float, Dict]:
        """
        Detect buffer overflow attempts

        Heuristic: Very long inputs or repeating patterns
        """
        text = f"{raw} {parsed} {username}"

        # Check for very long inputs
        if len(raw) > 1024 or len(parsed) > 1024 or len(username) > 256:
            confidence = 0.85
            return (
                'buffer_overflow',
                confidence,
                {
                    'reason': 'Abnormally long input detected',
                    'raw_length': len(raw),
                    'parsed_length': len(parsed),
                    'username_length': len(username)
                }
            )

        # Check for buffer overflow patterns
        matched_patterns = []
        for regex in self.buffer_overflow_regex:
            if regex.search(text):
                matched_patterns.append(regex.pattern)

        if matched_patterns:
            confidence = 0.80
            return (
                'buffer_overflow',
                confidence,
                {
                    'reason': 'Buffer overflow patterns detected',
                    'matched_patterns': matched_patterns[:3],
                    'pattern_count': len(matched_patterns)
                }
            )

        return ('unknown', 0.0, {})

    def _check_scanning(self, src_ip: str, event_type: str) -> Tuple[str, float, Dict]:
        """
        Detect scanning/enumeration attempts

        Heuristic: Many connections or commands from same IP in short time
        """
        # Get recent events from this IP (last 60 seconds)
        recent_events = get_recent_events(src_ip, seconds=60)

        if len(recent_events) >= 20:
            # Count different event types
            event_types = set()
            for event in recent_events:
                event_types.add(event[7])  # event_type field

            confidence = 0.80
            if len(event_types) > 5:
                # Many different event types = reconnaissance
                confidence = 0.90

            return (
                'scanning',
                confidence,
                {
                    'reason': 'High frequency activity detected',
                    'event_count': len(recent_events),
                    'unique_event_types': len(event_types),
                    'time_window': '60s'
                }
            )

        # Check for rapid connections
        connection_count = get_connection_count(src_ip, seconds=60)
        if connection_count >= 15:
            return (
                'scanning',
                0.85,
                {
                    'reason': 'Multiple rapid connections',
                    'connection_count': connection_count,
                    'time_window': '60s'
                }
            )

        return ('unknown', 0.0, {})

    def _check_protocol_abuse(self, event_data: Dict) -> Tuple[str, float, Dict]:
        """
        Detect POP3 protocol abuse

        Heuristic: Commands in wrong order or undefined commands
        """
        event_type = event_data.get('event_type', '')
        raw = event_data.get('raw', '')
        authenticated = event_data.get('authenticated', False)
        command = event_data.get('command', '').upper()

        issues = []

        # Check for commands that require authentication
        if not authenticated and command in self.PROTOCOL_ABUSE_KEYWORDS:
            issues.append(f'Command {command} without authentication')

        # Check for malformed commands
        if event_type == 'invalid_command':
            issues.append('Invalid/unknown POP3 command')

        # Check for excessive command repetition
        if command and raw.count(command) > 3:
            issues.append('Repeated command pattern')

        # Check for binary/non-ASCII data in commands
        try:
            raw.encode('ascii')
        except UnicodeEncodeError:
            issues.append('Non-ASCII characters in command')

        if issues:
            confidence = min(0.75 + len(issues) * 0.05, 0.90)
            return (
                'protocol_abuse',
                confidence,
                {
                    'reason': 'POP3 protocol violations detected',
                    'issues': issues,
                    'issue_count': len(issues)
                }
            )

        return ('unknown', 0.0, {})


# Singleton instance
_classifier = None


def get_classifier() -> AttackClassifier:
    """Get singleton classifier instance"""
    global _classifier
    if _classifier is None:
        _classifier = AttackClassifier()
    return _classifier
