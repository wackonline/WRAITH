CREATE TABLE lockdowns (
    id INTEGER PRIMARY KEY,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    restored_at TEXT,
    reason TEXT NOT NULL DEFAULT '',
    finding_id INTEGER,
    automatic INTEGER NOT NULL DEFAULT 0,
    closed_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE lockdown_steps (
    id INTEGER PRIMARY KEY,
    lockdown_id INTEGER NOT NULL,
    position INTEGER NOT NULL,
    step_name TEXT NOT NULL,
    status TEXT NOT NULL,
    summary TEXT NOT NULL,
    undo_json TEXT NOT NULL DEFAULT ''
);
