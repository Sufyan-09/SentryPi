-- What happened on the network, as Zeek recorded it (conn, dns, http, ssl logs): the
-- SOC's record of activity beside the alerts. One row per Zeek record, with the fields
-- an analyst searches on as columns and a short, readable summary. Zeek's own uid ties
-- a connection to its DNS/HTTP/TLS records and to the IDS alert on the same flow.
-- Kept for zeek_retention_days (default 7); the volume is far larger than alerts.
CREATE TABLE IF NOT EXISTS network_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    kind       TEXT NOT NULL,            -- conn | dns | http | ssl
    uid        TEXT,
    src_ip     TEXT,
    src_port   INTEGER,
    dst_ip     TEXT,
    dst_port   INTEGER,
    proto      TEXT,
    service    TEXT,
    device_id  TEXT,
    summary    TEXT NOT NULL DEFAULT '',
    bytes_out  INTEGER,
    bytes_in   INTEGER,
    duration   REAL,
    data       TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_netev_ts ON network_events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_netev_src ON network_events(src_ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_netev_dst ON network_events(dst_ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_netev_uid ON network_events(uid);
CREATE INDEX IF NOT EXISTS idx_netev_kind ON network_events(kind, ts DESC);
