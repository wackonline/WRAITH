-- Confirmed actions and decoy files. The audit log stays append-only.
-- action_runs is operational state: a row can move from done to undone.

CREATE TABLE action_runs (
    id INTEGER PRIMARY KEY,
    action_name TEXT NOT NULL,
    finding_id INTEGER,
    status TEXT NOT NULL CHECK (status IN ('done', 'undone', 'refused', 'failed')),
    summary TEXT NOT NULL DEFAULT '',
    undo_token TEXT NOT NULL DEFAULT '',
    undo_json TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    undone_at TEXT
);

CREATE TABLE decoys (
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    removed_at TEXT,
    last_seen TEXT NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX decoys_path_active
    ON decoys (path)
    WHERE removed_at IS NULL;
