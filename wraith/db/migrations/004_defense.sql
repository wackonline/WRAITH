-- Arming state, and room for dry-run rows. The audit log stays append-only.

CREATE TABLE action_runs_v4 (
    id INTEGER PRIMARY KEY,
    action_name TEXT NOT NULL,
    finding_id INTEGER,
    status TEXT NOT NULL CHECK (
        status IN ('done', 'undone', 'refused', 'failed', 'dry_run', 'skipped')
    ),
    summary TEXT NOT NULL DEFAULT '',
    undo_token TEXT NOT NULL DEFAULT '',
    undo_json TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    undone_at TEXT
);

INSERT INTO action_runs_v4 (
    id, action_name, finding_id, status, summary, undo_token,
    undo_json, created_at, undone_at
)
SELECT
    id, action_name, finding_id, status, summary, undo_token,
    undo_json, created_at, undone_at
FROM action_runs;

DROP TABLE action_runs;

ALTER TABLE action_runs_v4 RENAME TO action_runs;

CREATE TABLE defense_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    state TEXT NOT NULL,
    armed_until TEXT,
    reason TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
