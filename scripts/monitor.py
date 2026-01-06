#!/usr/bin/env python3
"""
POP3 Honeypot Monitor - Real-time log monitoring
Displays statistics and new attacks in real-time.

Usage:
    python monitor.py                    # Monitor with 5s refresh
    python monitor.py --interval 10      # Monitor with 10s refresh
    python monitor.py --follow           # Continuous tail mode
"""

import sqlite3
import time
import argparse
import os
from datetime import datetime, timedelta


class HoneypotMonitor:
    """Monitor for POP3 honeypot"""

    def __init__(self, db_path: str = "data/honeypot.db"):
        self.db_path = db_path
        self.last_id = 0

    def connect(self):
        """Establishes connection to database"""
        if not os.path.exists(self.db_path):
            print(f"[ERROR] Database does not exist: {self.db_path}")
            return None
        return sqlite3.connect(self.db_path)

    def clear_screen(self):
        """Clears screen"""
        os.system('clear' if os.name != 'nt' else 'cls')

    def display_stats(self):
        """Displays statistics"""
        conn = self.connect()
        if not conn:
            return

        cursor = conn.cursor()

        print("\n" + "="*70)
        print(" "*20 + "POP3 HONEYPOT MONITOR")
        print("="*70)
        print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Database: {self.db_path}")
        print("-"*70)

        # Total number of events
        cursor.execute("SELECT COUNT(*) FROM logs")
        total = cursor.fetchone()[0]
        print(f"\nTOTAL NUMBER OF EVENTS: {total}")

        # Classification breakdown
        print("\nCLASSIFICATION BREAKDOWN:")
        cursor.execute("""
            SELECT classification, COUNT(*) as count
            FROM logs
            GROUP BY classification
            ORDER BY count DESC
        """)
        for row in cursor.fetchall():
            percentage = (row[1] / total * 100) if total > 0 else 0
            bar = "█" * int(percentage / 2)
            print(f"  {row[0]:20s}: {row[1]:5d} ({percentage:5.1f}%) {bar}")

        # Top attacking IPs (last 24h)
        print("\nTOP 10 ATTACKING IPs (last 24h):")
        cursor.execute("""
            SELECT src_ip, COUNT(*) as events,
                   GROUP_CONCAT(DISTINCT classification) as attack_types
            FROM logs
            WHERE timestamp > datetime('now', '-1 day')
              AND classification != 'unknown'
            GROUP BY src_ip
            ORDER BY events DESC
            LIMIT 10
        """)
        results = cursor.fetchall()
        if results:
            for i, row in enumerate(results, 1):
                print(f"  {i:2d}. {row[0]:15s} - {row[1]:4d} attacks - [{row[2]}]")
        else:
            print("  No attacks in last 24h")

        # Recent attacks (not unknown)
        print("\nLAST 10 ATTACKS:")
        cursor.execute("""
            SELECT timestamp, src_ip, classification,
                   ROUND(confidence, 2) as conf, parsed
            FROM logs
            WHERE classification != 'unknown'
            ORDER BY timestamp DESC
            LIMIT 10
        """)
        for row in cursor.fetchall():
            ts = row[0][:19] if len(row[0]) >= 19 else row[0]
            parsed = row[4][:30] if row[4] else ""
            print(f"  {ts} | {row[1]:15s} | {row[2]:18s} | {row[3]:.2f} | {parsed}")

        # Statistics from last hour
        print("\nLAST HOUR:")
        cursor.execute("""
            SELECT COUNT(*)
            FROM logs
            WHERE timestamp > datetime('now', '-1 hour')
        """)
        last_hour = cursor.fetchone()[0]

        cursor.execute("""
            SELECT classification, COUNT(*)
            FROM logs
            WHERE timestamp > datetime('now', '-1 hour')
              AND classification != 'unknown'
            GROUP BY classification
        """)
        attacks_last_hour = cursor.fetchall()

        print(f"  Total events: {last_hour}")
        if attacks_last_hour:
            print(f"  Attacks:")
            for row in attacks_last_hour:
                print(f"    - {row[0]}: {row[1]}")
        else:
            print(f"  No attacks")

        print("\n" + "="*70)

        conn.close()

    def follow_mode(self):
        """Continuous tracking of new events"""
        conn = self.connect()
        if not conn:
            return

        cursor = conn.cursor()

        # Get last ID
        cursor.execute("SELECT MAX(id) FROM logs")
        result = cursor.fetchone()
        self.last_id = result[0] if result[0] else 0
        conn.close()

        print("\n" + "="*70)
        print(" "*20 + "POP3 HONEYPOT - LIVE FEED")
        print("="*70)
        print("Tracking new events... (Ctrl+C to quit)\n")

        try:
            while True:
                conn = self.connect()
                if not conn:
                    time.sleep(5)
                    continue

                cursor = conn.cursor()
                cursor.execute("""
                    SELECT id, timestamp, src_ip, event_type,
                           classification, ROUND(confidence, 2), parsed
                    FROM logs
                    WHERE id > ?
                    ORDER BY id ASC
                """, (self.last_id,))

                rows = cursor.fetchall()
                for row in rows:
                    event_id, timestamp, src_ip, event_type, classification, confidence, parsed = row
                    self.last_id = event_id

                    ts = timestamp[:19] if len(timestamp) >= 19 else timestamp
                    parsed_str = parsed[:40] if parsed else ""

                    # Attack type marker
                    marker = "[?]"
                    if classification == "brute_force":
                        marker = "[BF]"
                    elif classification == "command_injection":
                        marker = "[CI]"
                    elif classification == "buffer_overflow":
                        marker = "[BO]"
                    elif classification == "scanning":
                        marker = "[SC]"
                    elif classification == "protocol_abuse":
                        marker = "[PA]"

                    print(f"{marker} {ts} | {src_ip:15s} | {classification:18s} | {confidence:.2f} | {event_type:15s} | {parsed_str}")

                conn.close()
                time.sleep(1)

        except KeyboardInterrupt:
            print("\n\nMonitoring ended.")

    def monitor_loop(self, interval: int = 5):
        """Monitoring loop with refresh"""
        try:
            while True:
                self.clear_screen()
                self.display_stats()
                print(f"\nRefreshing every {interval}s... (Ctrl+C to quit)")
                time.sleep(interval)
        except KeyboardInterrupt:
            print("\n\nMonitoring ended.")


def main():
    parser = argparse.ArgumentParser(
        description="POP3 Honeypot Monitor - Real-time monitoring",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Usage examples:
  python monitor.py                    # Monitor with 5s refresh
  python monitor.py --interval 10      # Monitor with 10s refresh
  python monitor.py --follow           # Continuous tail mode
  python monitor.py --stats            # One-time statistics display
        """
    )

    parser.add_argument(
        "--interval",
        type=int,
        default=5,
        help="Refresh interval in seconds (default 5)"
    )
    parser.add_argument(
        "--follow",
        action="store_true",
        help="Continuous tracking mode (like tail -f)"
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="One-time statistics display (no loop)"
    )
    parser.add_argument(
        "--db",
        type=str,
        default="data/honeypot.db",
        help="Path to database (default data/honeypot.db)"
    )

    args = parser.parse_args()

    monitor = HoneypotMonitor(db_path=args.db)

    if args.follow:
        monitor.follow_mode()
    elif args.stats:
        monitor.display_stats()
    else:
        monitor.monitor_loop(interval=args.interval)


if __name__ == "__main__":
    main()
