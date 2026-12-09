-- Read-only connection observations. The check does not change the firewall.

CREATE TABLE connection_seen (
    pid INTEGER NOT NULL,
    created TEXT NOT NULL,
    remote_ip TEXT NOT NULL,
    remote_port INTEGER NOT NULL,
    rule_name TEXT NOT NULL,
    PRIMARY KEY (pid, created, remote_ip, remote_port, rule_name)
);

CREATE TABLE listener_baseline (
    path TEXT NOT NULL,
    port INTEGER NOT NULL,
    PRIMARY KEY (path, port)
);

CREATE TABLE connection_meta (
    name TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE connection_snapshot (
    id INTEGER PRIMARY KEY,
    program TEXT NOT NULL,
    remote TEXT NOT NULL,
    port INTEGER NOT NULL,
    state TEXT NOT NULL
);
