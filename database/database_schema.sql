-- =====================================================================
-- SentinelAI — Database Schema (SQLite)
-- =====================================================================
-- This file defines the structure of the investigation database that
-- SentinelAI's agents query. It contains ONLY the evidence an analyst
-- would see. The ground-truth labels (evaluation_ground_truth.json) are
-- deliberately NOT stored here, so agents can never "peek" at answers.
--
-- Conventions
--   * Timestamps : TEXT in ISO-8601 UTC, e.g. '2026-11-18T09:14:02Z'.
--                  This format sorts correctly as plain text.
--   * IDs        : prefixed strings (USR-, DEV-, AUTH-, ACT-, ALR-, TI-, INC-)
--                  so you can tell at a glance which table an ID belongs to.
--   * Lists      : stored as JSON text, e.g. '["AUTH-000101","AUTH-000102"]'.
--   * All IPs, domains and hashes are SIMULATED (RFC 5737 / RFC 2606 ranges).
--
-- Usage
--   sqlite3 sentinel.db < database_schema.sql
-- =====================================================================

PRAGMA foreign_keys = ON;   -- SQLite does NOT enforce foreign keys unless this is on

-- Drop in reverse dependency order so the script can be re-run safely
DROP VIEW  IF EXISTS v_auth_with_threat_intel;
DROP TABLE IF EXISTS alert_evidence;
DROP TABLE IF EXISTS security_alerts;
DROP TABLE IF EXISTS user_activity;
DROP TABLE IF EXISTS auth_logs;
DROP TABLE IF EXISTS threat_intelligence;
DROP TABLE IF EXISTS historical_incidents;
DROP TABLE IF EXISTS devices;
DROP TABLE IF EXISTS users;

-- ---------------------------------------------------------------------
-- 1. users  (reference table: "who is normal for whom")
-- ---------------------------------------------------------------------
CREATE TABLE users (
    user_id          TEXT PRIMARY KEY,                 -- e.g. 'USR-1007'
    username         TEXT NOT NULL UNIQUE,             -- e.g. 'a.mehta'
    full_name        TEXT NOT NULL,
    department       TEXT NOT NULL,                    -- Finance, Engineering, HR ...
    job_title        TEXT NOT NULL,
    home_location    TEXT NOT NULL,                    -- 'Pune, IN' — baseline location
    is_privileged    INTEGER NOT NULL DEFAULT 0
                     CHECK (is_privileged IN (0, 1)),  -- 1 = admin / elevated rights
    account_status   TEXT NOT NULL DEFAULT 'active'
                     CHECK (account_status IN ('active', 'disabled', 'locked'))
);

-- ---------------------------------------------------------------------
-- 2. devices  (reference table: "which devices are known/managed")
-- ---------------------------------------------------------------------
CREATE TABLE devices (
    device_id        TEXT PRIMARY KEY,                 -- e.g. 'DEV-0031'
    assigned_user_id TEXT REFERENCES users(user_id),   -- NULL for shared/server devices
    device_type      TEXT NOT NULL
                     CHECK (device_type IN ('laptop', 'desktop', 'mobile', 'server', 'unknown')),
    os               TEXT,
    is_managed       INTEGER NOT NULL DEFAULT 1
                     CHECK (is_managed IN (0, 1)),     -- 0 = not enrolled in company management
    first_seen       TEXT NOT NULL
);

-- ---------------------------------------------------------------------
-- 3. auth_logs  (dataset A — every login, logout, MFA and reset event)
-- ---------------------------------------------------------------------
CREATE TABLE auth_logs (
    event_id         TEXT PRIMARY KEY,                 -- e.g. 'AUTH-000214'
    timestamp        TEXT NOT NULL,
    user_id          TEXT NOT NULL REFERENCES users(user_id),
    source_ip        TEXT NOT NULL,
    device_id        TEXT REFERENCES devices(device_id),  -- NULL if device unrecognised
    location         TEXT,                             -- geolocated from IP: 'City, CC'
    event_type       TEXT NOT NULL
                     CHECK (event_type IN ('login', 'logout', 'mfa_challenge',
                                           'password_reset', 'token_refresh')),
    login_status     TEXT NOT NULL
                     CHECK (login_status IN ('success', 'failure')),
    failure_reason   TEXT,                             -- NULL when status = 'success'
    session_id       TEXT,                             -- shared by login, activity and logout
    CHECK (login_status = 'success' OR failure_reason IS NOT NULL)
);

CREATE INDEX idx_auth_user_time ON auth_logs (user_id, timestamp);
CREATE INDEX idx_auth_ip        ON auth_logs (source_ip);
CREATE INDEX idx_auth_session   ON auth_logs (session_id);

-- ---------------------------------------------------------------------
-- 4. user_activity  (dataset B — what users did once logged in)
-- ---------------------------------------------------------------------
CREATE TABLE user_activity (
    activity_id      TEXT PRIMARY KEY,                 -- e.g. 'ACT-000532'
    timestamp        TEXT NOT NULL,
    user_id          TEXT NOT NULL REFERENCES users(user_id),
    session_id       TEXT,                             -- links back to auth_logs.session_id
    action           TEXT NOT NULL,                    -- file_read, file_download, role_change_request ...
    resource         TEXT NOT NULL,                    -- file path, app name, or host
    resource_sensitivity TEXT NOT NULL DEFAULT 'internal'
                     CHECK (resource_sensitivity IN ('public', 'internal',
                                                     'confidential', 'restricted')),
    bytes_transferred INTEGER DEFAULT 0,               -- useful for spotting exfiltration
    device_id        TEXT REFERENCES devices(device_id),
    source_ip        TEXT NOT NULL,
    status           TEXT NOT NULL
                     CHECK (status IN ('success', 'denied', 'error'))
);

CREATE INDEX idx_act_user_time ON user_activity (user_id, timestamp);
CREATE INDEX idx_act_session   ON user_activity (session_id);

-- ---------------------------------------------------------------------
-- 5. security_alerts  (dataset C — what the detection rules flagged)
-- ---------------------------------------------------------------------
CREATE TABLE security_alerts (
    alert_id         TEXT PRIMARY KEY,                 -- e.g. 'ALR-0009'
    timestamp        TEXT NOT NULL,
    alert_type       TEXT NOT NULL,                    -- brute_force, impossible_travel ...
    severity         TEXT NOT NULL
                     CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    user_id          TEXT REFERENCES users(user_id),
    source_ip        TEXT,
    description      TEXT NOT NULL,
    associated_event_ids TEXT NOT NULL DEFAULT '[]',   -- JSON list (as in the CSV)
    detection_reason TEXT NOT NULL,                    -- the rule/logic that fired
    alert_status     TEXT NOT NULL DEFAULT 'open'
                     CHECK (alert_status IN ('open', 'acknowledged', 'closed'))
);

CREATE INDEX idx_alert_user ON security_alerts (user_id, timestamp);

-- ---------------------------------------------------------------------
-- 6. alert_evidence  (link table: one row per alert -> evidence record)
-- ---------------------------------------------------------------------
-- Same information as associated_event_ids, but "normalised" so it can
-- be JOINed. An alert can point at auth events OR activity events, so we
-- store which table the evidence lives in.
CREATE TABLE alert_evidence (
    alert_id         TEXT NOT NULL REFERENCES security_alerts(alert_id),
    evidence_id      TEXT NOT NULL,
    evidence_table   TEXT NOT NULL
                     CHECK (evidence_table IN ('auth_logs', 'user_activity')),
    PRIMARY KEY (alert_id, evidence_id)
);

-- ---------------------------------------------------------------------
-- 7. threat_intelligence  (dataset D — SIMULATED indicator reputation)
-- ---------------------------------------------------------------------
CREATE TABLE threat_intelligence (
    indicator_id     TEXT PRIMARY KEY,                 -- e.g. 'TI-0012'
    indicator_value  TEXT NOT NULL UNIQUE,             -- IP, domain or SHA-256 hash
    indicator_type   TEXT NOT NULL
                     CHECK (indicator_type IN ('ipv4', 'domain', 'sha256')),
    threat_category  TEXT NOT NULL,                    -- credential_stuffing, c2, vpn_proxy, benign_service ...
    reputation       TEXT NOT NULL
                     CHECK (reputation IN ('malicious', 'suspicious', 'unknown', 'benign')),
    confidence_score INTEGER NOT NULL
                     CHECK (confidence_score BETWEEN 0 AND 100),
    source           TEXT NOT NULL,                    -- e.g. 'SIMULATED-OSINT-FEED'
    last_updated     TEXT NOT NULL,
    notes            TEXT,
    is_simulated     INTEGER NOT NULL DEFAULT 1
                     CHECK (is_simulated = 1)          -- every row MUST be simulated
);

-- ---------------------------------------------------------------------
-- 8. historical_incidents  (dataset E — past cases, also fed to RAG)
-- ---------------------------------------------------------------------
CREATE TABLE historical_incidents (
    incident_id      TEXT PRIMARY KEY,                 -- e.g. 'INC-2025-014'
    incident_type    TEXT NOT NULL,
    description      TEXT NOT NULL,
    indicators_observed TEXT NOT NULL DEFAULT '[]',    -- JSON list
    investigation_findings TEXT NOT NULL,
    root_cause       TEXT NOT NULL,
    severity         TEXT NOT NULL
                     CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    resolution       TEXT NOT NULL,
    lessons_learned  TEXT NOT NULL
);

-- ---------------------------------------------------------------------
-- Convenience view: auth events enriched with threat intel
-- ---------------------------------------------------------------------
-- A "soft" join on the IP text value. There is no foreign key here on
-- purpose: most IPs in the logs have NO threat-intel record, and that
-- absence is itself evidence the agent must handle ("unknown", not "safe").
CREATE VIEW v_auth_with_threat_intel AS
SELECT a.*,
       t.indicator_id,
       t.reputation,
       t.threat_category,
       t.confidence_score
FROM auth_logs a
LEFT JOIN threat_intelligence t
       ON t.indicator_value = a.source_ip
      AND t.indicator_type  = 'ipv4';