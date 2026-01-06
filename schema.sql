-- POP3 Honeypot Database Schema
-- SQLite database for logging POP3 interactions and attack classifications

-- Main logs table - stores all events and interactions
CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,                -- ISO 8601 timestamp (YYYY-MM-DDTHH:MM:SS)
    day TEXT NOT NULL,                      -- Date only (YYYY-MM-DD) for aggregation
    src_ip TEXT NOT NULL,                   -- Source IP address
    src_port INTEGER NOT NULL,              -- Source port number
    dst_port INTEGER NOT NULL,              -- Destination port (110 for POP3)
    protocol TEXT NOT NULL,                 -- Protocol name (pop3)
    event_type TEXT NOT NULL,               -- Type of event: connection, auth_attempt, command, invalid_command, disconnection, error
    raw TEXT,                               -- Raw command/payload (may be base64 encoded)
    parsed TEXT,                            -- Parsed/normalized command or data
    classification TEXT,                    -- Attack classification: brute_force, command_injection, buffer_overflow, scanning, protocol_abuse, unknown
    confidence REAL,                        -- Classification confidence (0.0-1.0)
    details TEXT,                           -- JSON object with additional metadata
    headers TEXT                            -- JSON object with protocol headers (if applicable)
);

-- Daily summary table - aggregated statistics per day
CREATE TABLE IF NOT EXISTS daily_summary (
    day TEXT PRIMARY KEY,                   -- Date (YYYY-MM-DD)
    total_events INTEGER NOT NULL,          -- Total number of events for this day
    by_class TEXT NOT NULL,                 -- JSON object: {"brute_force": n, "sql_injection": m, ...}
    first_seen TEXT NOT NULL,               -- Timestamp of first event
    last_seen TEXT NOT NULL                 -- Timestamp of last event
);

-- Indices for better query performance
CREATE INDEX IF NOT EXISTS idx_logs_day ON logs(day);
CREATE INDEX IF NOT EXISTS idx_logs_src_ip ON logs(src_ip);
CREATE INDEX IF NOT EXISTS idx_logs_classification ON logs(classification);
CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_logs_event_type ON logs(event_type);

-- Example queries:

-- Get all brute force attacks
-- SELECT * FROM logs WHERE classification = 'brute_force' ORDER BY timestamp DESC;

-- Get attacks from specific IP
-- SELECT * FROM logs WHERE src_ip = '192.168.1.100' ORDER BY timestamp DESC;

-- Get daily statistics
-- SELECT * FROM daily_summary ORDER BY day DESC;

-- Get attack distribution for a specific day
-- SELECT classification, COUNT(*) as count
-- FROM logs
-- WHERE day = '2024-01-15'
-- GROUP BY classification
-- ORDER BY count DESC;

-- Get top attacking IPs
-- SELECT src_ip, COUNT(*) as attack_count,
--        GROUP_CONCAT(DISTINCT classification) as attack_types
-- FROM logs
-- WHERE classification != 'unknown'
-- GROUP BY src_ip
-- ORDER BY attack_count DESC
-- LIMIT 10;

-- Get timeline of events from specific IP
-- SELECT timestamp, event_type, classification, parsed
-- FROM logs
-- WHERE src_ip = '192.168.1.100'
-- ORDER BY timestamp ASC;
