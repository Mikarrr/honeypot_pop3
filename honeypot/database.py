#!/usr/bin/env python3
"""
Database module for POP3 Honeypot
Handles SQLite operations for logging and daily summaries
"""

import sqlite3
import json
from datetime import datetime
from typing import Dict, Optional
import threading

DB_PATH = '/app/data/honeypot.db'

# Thread-local storage for connections
thread_local = threading.local()


def get_connection():
    """Get thread-local database connection"""
    if not hasattr(thread_local, 'connection'):
        thread_local.connection = sqlite3.connect(DB_PATH, check_same_thread=False)
    return thread_local.connection


def init_db():
    """Initialize database schema"""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    # Create logs table
    cur.execute('''
    CREATE TABLE IF NOT EXISTS logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        day TEXT NOT NULL,
        src_ip TEXT NOT NULL,
        src_port INTEGER NOT NULL,
        dst_port INTEGER NOT NULL,
        protocol TEXT NOT NULL,
        event_type TEXT NOT NULL,
        raw TEXT,
        parsed TEXT,
        classification TEXT,
        confidence REAL,
        details TEXT,
        headers TEXT
    )
    ''')

    # Create daily_summary table
    cur.execute('''
    CREATE TABLE IF NOT EXISTS daily_summary (
        day TEXT PRIMARY KEY,
        total_events INTEGER NOT NULL,
        by_class TEXT NOT NULL,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL
    )
    ''')

    # Create indices for better query performance
    cur.execute('''
    CREATE INDEX IF NOT EXISTS idx_logs_day ON logs(day)
    ''')

    cur.execute('''
    CREATE INDEX IF NOT EXISTS idx_logs_src_ip ON logs(src_ip)
    ''')

    cur.execute('''
    CREATE INDEX IF NOT EXISTS idx_logs_classification ON logs(classification)
    ''')

    cur.execute('''
    CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp)
    ''')

    conn.commit()
    conn.close()
    print(f"[DB] Database initialized at {DB_PATH}")


def insert_log(record: Dict):
    """
    Insert a log record into the database

    Args:
        record: Dictionary containing log fields
    """
    conn = get_connection()
    cur = conn.cursor()

    try:
        cur.execute('''
        INSERT INTO logs (
            timestamp, day, src_ip, src_port, dst_port,
            protocol, event_type, raw, parsed,
            classification, confidence, details, headers
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            record.get('timestamp'),
            record.get('day'),
            record.get('src_ip'),
            record.get('src_port'),
            record.get('dst_port'),
            record.get('protocol', 'pop3'),
            record.get('event_type'),
            record.get('raw'),
            record.get('parsed'),
            record.get('classification', 'unknown'),
            record.get('confidence', 0.0),
            record.get('details'),
            record.get('headers', '{}')
        ))
        conn.commit()

        # Update daily summary
        update_daily_summary(record.get('day'), record.get('classification', 'unknown'))

    except Exception as e:
        print(f"[DB] Error inserting log: {e}")
        conn.rollback()


def update_daily_summary(day: str, classification: str):
    """
    Update daily summary statistics

    Args:
        day: Date string (YYYY-MM-DD)
        classification: Attack classification
    """
    conn = get_connection()
    cur = conn.cursor()

    try:
        # Check if summary exists for this day
        cur.execute('SELECT by_class, total_events FROM daily_summary WHERE day = ?', (day,))
        row = cur.fetchone()

        timestamp = datetime.utcnow().isoformat()

        if row:
            # Update existing summary
            by_class = json.loads(row[0])
            by_class[classification] = by_class.get(classification, 0) + 1
            total_events = row[1] + 1

            cur.execute('''
            UPDATE daily_summary
            SET total_events = ?, by_class = ?, last_seen = ?
            WHERE day = ?
            ''', (total_events, json.dumps(by_class), timestamp, day))
        else:
            # Insert new summary
            by_class = {classification: 1}
            cur.execute('''
            INSERT INTO daily_summary (day, total_events, by_class, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?)
            ''', (day, 1, json.dumps(by_class), timestamp, timestamp))

        conn.commit()

    except Exception as e:
        print(f"[DB] Error updating daily summary: {e}")
        conn.rollback()


def get_recent_events(src_ip: str, seconds: int = 60, event_type: Optional[str] = None) -> list:
    """
    Get recent events from a specific IP

    Args:
        src_ip: Source IP address
        seconds: Time window in seconds
        event_type: Optional filter by event type

    Returns:
        List of recent events
    """
    conn = get_connection()
    cur = conn.cursor()

    try:
        cutoff = datetime.utcnow()
        cutoff = cutoff.replace(microsecond=0)
        from datetime import timedelta
        cutoff = cutoff - timedelta(seconds=seconds)
        cutoff_str = cutoff.isoformat()

        if event_type:
            cur.execute('''
            SELECT * FROM logs
            WHERE src_ip = ? AND event_type = ? AND timestamp > ?
            ORDER BY timestamp DESC
            ''', (src_ip, event_type, cutoff_str))
        else:
            cur.execute('''
            SELECT * FROM logs
            WHERE src_ip = ? AND timestamp > ?
            ORDER BY timestamp DESC
            ''', (src_ip, cutoff_str))

        return cur.fetchall()

    except Exception as e:
        print(f"[DB] Error getting recent events: {e}")
        return []


def get_connection_count(src_ip: str, seconds: int = 60) -> int:
    """
    Get number of connections from IP in time window

    Args:
        src_ip: Source IP address
        seconds: Time window in seconds

    Returns:
        Number of connections
    """
    conn = get_connection()
    cur = conn.cursor()

    try:
        cutoff = datetime.utcnow()
        from datetime import timedelta
        cutoff = cutoff - timedelta(seconds=seconds)
        cutoff_str = cutoff.isoformat()

        cur.execute('''
        SELECT COUNT(*) FROM logs
        WHERE src_ip = ? AND event_type = 'connection' AND timestamp > ?
        ''', (src_ip, cutoff_str))

        result = cur.fetchone()
        return result[0] if result else 0

    except Exception as e:
        print(f"[DB] Error getting connection count: {e}")
        return 0


def close_connection():
    """Close thread-local database connection"""
    if hasattr(thread_local, 'connection'):
        thread_local.connection.close()
        delattr(thread_local, 'connection')
