CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);

CREATE TABLE assets (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    locator TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    authorized INTEGER NOT NULL DEFAULT 1 CHECK (authorized IN (0, 1)),
    created_at TEXT NOT NULL,
    removed_at TEXT
);

CREATE UNIQUE INDEX assets_name_active
    ON assets (name)
    WHERE removed_at IS NULL;

CREATE TABLE investigations (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open', 'closed')),
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE findings (
    id INTEGER PRIMARY KEY,
    asset_id INTEGER REFERENCES assets (id),
    investigation_id INTEGER REFERENCES investigations (id),
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    disposition TEXT NOT NULL CHECK (disposition IN ('verified', 'speculative')),
    evidence TEXT NOT NULL DEFAULT '',
    source_module TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

-- Security-relevant actions. Append-only. The hash chain is tamper-evident
-- against in-place edits. It is not a defense against someone who rewrites
-- every row and every hash.
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
);

CREATE TRIGGER events_no_update
BEFORE UPDATE ON events
BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;

CREATE TRIGGER events_no_delete
BEFORE DELETE ON events
BEGIN
    SELECT RAISE(ABORT, 'audit log is append-only');
END;

CREATE TABLE module_runs (
    id INTEGER PRIMARY KEY,
    module_name TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('running', 'ok', 'error', 'denied')),
    detail TEXT NOT NULL DEFAULT ''
);
