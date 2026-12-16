-- Alert lifecycle (blueprint 5.1 and 8.3): new -> acknowledged -> resolved, or
-- dismissed, plus "suppressed" for an alert that arrived while the owner had muted
-- that kind of alert. Nothing is deleted: a closed or suppressed alert stays as
-- evidence and every change is written to alert_history.
ALTER TABLE alerts ADD COLUMN status TEXT NOT NULL DEFAULT 'new';
ALTER TABLE alerts ADD COLUMN status_ts REAL;
ALTER TABLE alerts ADD COLUMN status_by TEXT;
ALTER TABLE alerts ADD COLUMN status_note TEXT;
UPDATE alerts SET status = 'acknowledged' WHERE acknowledged = 1;
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, ts DESC);

CREATE TABLE IF NOT EXISTS alert_history (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id  TEXT NOT NULL,
    ts        REAL NOT NULL,
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    detail    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_alert_history_alert ON alert_history(alert_id, ts DESC);

-- "Don't show me this again for N hours": matches new alerts with the same source,
-- rule and device. Every mute expires; lifting one early is recorded.
CREATE TABLE IF NOT EXISTS alert_mutes (
    mute_id        TEXT PRIMARY KEY,
    source         TEXT NOT NULL,
    rule_id        TEXT NOT NULL,
    device_id      TEXT,
    created_ts     REAL NOT NULL,
    expires_ts     REAL NOT NULL,
    created_by     TEXT NOT NULL,
    reason         TEXT NOT NULL DEFAULT '',
    from_alert_id  TEXT,
    title          TEXT NOT NULL DEFAULT '',
    device_name    TEXT,
    lifted_ts      REAL,
    lifted_by      TEXT
);
CREATE INDEX IF NOT EXISTS idx_alert_mutes_match ON alert_mutes(source, rule_id, expires_ts);
