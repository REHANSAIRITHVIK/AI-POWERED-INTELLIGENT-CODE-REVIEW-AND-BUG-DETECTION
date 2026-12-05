-- Neon Serverless PostgreSQL Schema for CodeSentinel AI

CREATE TABLE IF NOT EXISTS code_scans (
    id SERIAL PRIMARY KEY,
    scan_uuid VARCHAR(36) UNIQUE NOT NULL,
    language VARCHAR(32) NOT NULL,
    source_code TEXT NOT NULL,
    fixed_code TEXT,
    quality_score INT NOT NULL,
    complexity_rating VARCHAR(32) NOT NULL,
    total_bugs INT DEFAULT 0,
    critical_count INT DEFAULT 0,
    high_count INT DEFAULT 0,
    medium_count INT DEFAULT 0,
    low_count INT DEFAULT 0,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS detected_bugs (
    id SERIAL PRIMARY KEY,
    scan_uuid VARCHAR(36) REFERENCES code_scans(scan_uuid) ON DELETE CASCADE,
    rule_id VARCHAR(20) NOT NULL,
    severity VARCHAR(16) NOT NULL, -- CRITICAL, HIGH, MEDIUM, LOW
    category VARCHAR(32) NOT NULL, -- Security, Logic, Performance, Syntax, Style
    line_number INT NOT NULL,
    title VARCHAR(150) NOT NULL,
    description TEXT NOT NULL,
    suggestion TEXT NOT NULL,
    confidence INT DEFAULT 95
);

CREATE TABLE IF NOT EXISTS transpilation_logs (
    id SERIAL PRIMARY KEY,
    source_lang VARCHAR(32) NOT NULL,
    target_lang VARCHAR(32) NOT NULL,
    source_snippet TEXT NOT NULL,
    converted_snippet TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS live_telemetry_snapshots (
    id SERIAL PRIMARY KEY,
    google_feed_source VARCHAR(64) NOT NULL,
    active_nodes INT NOT NULL,
    bugs_caught_today INT NOT NULL,
    avg_latency_ms NUMERIC(6,2) NOT NULL,
    recorded_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);