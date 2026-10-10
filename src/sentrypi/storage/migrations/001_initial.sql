-- SentryPi schema v1 (M11 / FR-22 / FR-28 / FR-14)
-- Applied by sentrypi.storage.db.Database.migrate(). Plain SQL, no ORM:
-- the whole schema is 6 tables and the appliance is single-node.

-- ---------------------------------------------------------------- devices
CREATE TABLE IF NOT EXISTS devices (
    device_id      TEXT PRIMARY KEY,
    mac            TEXT NOT NULL UNIQUE,
    ip             TEXT,
    hostname       TEXT,
    vendor         TEXT,
    model          TEXT,
    device_class   TEXT NOT NULL DEFAULT 'unknown',
    trust          TEXT NOT NULL DEFAULT 'new',
    fragile        INTEGER NOT NULL DEFAULT 0,
    fragile_reason TEXT,
    first_seen     REAL NOT NULL,
    last_seen      REAL NOT NULL,
    services       TEXT NOT NULL DEFAULT '[]',
    labels         TEXT NOT NULL DEFAULT '[]',
    notes          TEXT
);
CREATE INDEX IF NOT EXISTS idx_devices_last_seen ON devices(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_devices_trust ON devices(trust);

CREATE TABLE IF NOT EXISTS device_events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    ts        REAL NOT NULL,
    kind      TEXT NOT NULL,
    detail    TEXT
);
CREATE INDEX IF NOT EXISTS idx_device_events_device_ts ON device_events(device_id, ts DESC);

-- ---------------------------------------------------------------- metrics
-- The 5 hourly per-device features used by the Isolation Forest (FR-13).
CREATE TABLE IF NOT EXISTS metric_snapshots (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id          TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    ts                 REAL NOT NULL,
    bytes_out          REAL NOT NULL DEFAULT 0,
    bytes_in           REAL NOT NULL DEFAULT 0,
    distinct_contacts  REAL NOT NULL DEFAULT 0,
    dns_queries        REAL NOT NULL DEFAULT 0,
    connections        REAL NOT NULL DEFAULT 0,
    is_contaminated    INTEGER NOT NULL DEFAULT 0,
    contamination_rule TEXT,
    UNIQUE (device_id, ts)
);
CREATE INDEX IF NOT EXISTS idx_metric_device_ts ON metric_snapshots(device_id, ts);
CREATE INDEX IF NOT EXISTS idx_metric_contaminated ON metric_snapshots(is_contaminated);

-- FR-14: the ONLY source the trainer may read. A contaminated row can never be
-- trained on because it is not in this view. Deleting it from here is impossible
-- without deleting the row itself, which retention refuses to do.
DROP VIEW IF EXISTS clean_training_data;
CREATE VIEW clean_training_data AS
    SELECT * FROM metric_snapshots WHERE is_contaminated = 0;

-- ---------------------------------------------------------------- alerts
CREATE TABLE IF NOT EXISTS alerts (
    alert_id           TEXT PRIMARY KEY,
    ts                 REAL NOT NULL,
    severity           TEXT NOT NULL,
    title              TEXT NOT NULL,
    description        TEXT NOT NULL DEFAULT '',
    source             TEXT NOT NULL,
    device_id          TEXT,
    device_name        TEXT,
    rule_id            TEXT,
    mitre              TEXT NOT NULL DEFAULT '[]',
    evidence           TEXT NOT NULL DEFAULT '{}',
    translation        TEXT,
    translation_status TEXT NOT NULL DEFAULT 'pending',
    acknowledged       INTEGER NOT NULL DEFAULT 0,
    dedup_key          TEXT,
    incident_key       TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity, ts DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_device ON alerts(device_id, ts DESC);

-- ---------------------------------------------------------------- audit
-- FR-22: append-only, and additionally hash-chained. The triggers make UPDATE and
-- DELETE impossible from any code path (including a buggy migration), and the
-- chain makes out-of-band tampering detectable (verify_audit_chain).
CREATE TABLE IF NOT EXISTS remediation_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id  TEXT NOT NULL,
    ts         REAL NOT NULL,
    action     TEXT NOT NULL,
    target     TEXT NOT NULL,
    device_id  TEXT,
    alert_id   TEXT,
    actor      TEXT NOT NULL,
    status     TEXT NOT NULL,
    params     TEXT NOT NULL DEFAULT '{}',
    result     TEXT,
    error      TEXT,
    rollback_of TEXT,
    prev_hash  TEXT NOT NULL DEFAULT '',
    row_hash   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_remediation_ts ON remediation_log(ts DESC);

CREATE TRIGGER IF NOT EXISTS remediation_log_no_update
BEFORE UPDATE ON remediation_log
BEGIN
    SELECT RAISE(ABORT, 'remediation_log is append-only (FR-22)');
END;

CREATE TRIGGER IF NOT EXISTS remediation_log_no_delete
BEFORE DELETE ON remediation_log
BEGIN
    SELECT RAISE(ABORT, 'remediation_log is append-only (FR-22)');
END;

-- ---------------------------------------------------------------- auth
CREATE TABLE IF NOT EXISTS users (
    user_id            TEXT PRIMARY KEY,
    username           TEXT NOT NULL UNIQUE,
    password_hash      TEXT NOT NULL,
    must_change        INTEGER NOT NULL DEFAULT 1,
    totp_secret        TEXT,
    totp_enabled       INTEGER NOT NULL DEFAULT 0,
    recovery_hash      TEXT,
    recovery_used      INTEGER NOT NULL DEFAULT 0,
    created_ts         REAL NOT NULL,
    last_login_ts      REAL,
    failed_attempts    INTEGER NOT NULL DEFAULT 0,
    locked_until       REAL
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id   TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    created_ts   REAL NOT NULL,
    last_seen_ts REAL NOT NULL,
    expires_ts   REAL NOT NULL,
    revoked      INTEGER NOT NULL DEFAULT 0,
    user_agent   TEXT,
    remote_addr  TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- Two-phase destructive actions (FR-22): a request row must exist and be
-- confirmed out-of-band before M13 will touch the bridge.
CREATE TABLE IF NOT EXISTS pending_actions (
    action_id     TEXT PRIMARY KEY,
    action        TEXT NOT NULL,
    target        TEXT NOT NULL,
    device_id     TEXT,
    alert_id      TEXT,
    requested_by  TEXT NOT NULL,
    requested_ts  REAL NOT NULL,
    confirm_token TEXT NOT NULL,
    status        TEXT NOT NULL DEFAULT 'pending',
    params        TEXT NOT NULL DEFAULT '{}',
    expires_ts    REAL NOT NULL,
    error         TEXT
);
CREATE INDEX IF NOT EXISTS idx_pending_status ON pending_actions(status);

-- ---------------------------------------------------------------- misc
CREATE TABLE IF NOT EXISTS app_settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ota_history (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            REAL NOT NULL,
    from_version  TEXT,
    to_version    TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    signature_ok  INTEGER NOT NULL DEFAULT 0,
    status        TEXT NOT NULL,
    detail        TEXT
);

CREATE TABLE IF NOT EXISTS cve_findings (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id  TEXT NOT NULL,
    ts         REAL NOT NULL,
    port       INTEGER,
    product    TEXT,
    version    TEXT,
    cve_id     TEXT,
    severity   TEXT,
    summary    TEXT,
    UNIQUE (device_id, cve_id, port)
);

CREATE TABLE IF NOT EXISTS device_credentials_found (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    ts        REAL NOT NULL,
    port      INTEGER NOT NULL,
    service   TEXT NOT NULL,
    username  TEXT NOT NULL,
    status    TEXT NOT NULL,
    UNIQUE (device_id, port, username)
);
