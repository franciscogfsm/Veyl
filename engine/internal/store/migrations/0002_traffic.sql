-- Per-minute request counts from the Log Drain, so traffic history survives restarts.
-- Counts only: no paths, no IPs.
CREATE TABLE traffic (
  project_id TEXT NOT NULL,
  tenant_id  TEXT NOT NULL,
  minute     INTEGER NOT NULL,
  requests   INTEGER NOT NULL,
  flagged    INTEGER NOT NULL,
  blocked    INTEGER NOT NULL,
  s4xx       INTEGER NOT NULL,
  s5xx       INTEGER NOT NULL,
  visitors   INTEGER NOT NULL,
  PRIMARY KEY (project_id, minute)
) WITHOUT ROWID;
CREATE INDEX traffic_minute_idx ON traffic(minute);
