-- Baselines for read-only monitor checks. Operational state, not the audit log.
-- A check replaces its rows after it records findings. The events table stays append-only.
CREATE TABLE monitor_baselines (
    check_name TEXT NOT NULL,
    item_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    PRIMARY KEY (check_name, item_key)
);
