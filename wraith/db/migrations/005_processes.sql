-- Read-only process findings. The check does not change the computer.

CREATE TABLE process_seen (
    pid INTEGER NOT NULL,
    created TEXT NOT NULL,
    PRIMARY KEY (pid, created)
);

CREATE TABLE signature_cache (
    path TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,
    status TEXT NOT NULL,
    checked_at TEXT NOT NULL,
    PRIMARY KEY (path, size, mtime_ns)
);
