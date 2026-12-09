# Architecture

WRAITH is a single-process command line program. There is no model client. A normal command opens the data directory, does one piece of work, and exits. `wraith monitor start` stays in the foreground until `wraith monitor stop`. `wraith app` and `wraith dashboard` open a Tkinter window and do not listen on a port. `wraith app --rich` listens on 127.0.0.1 only, with a token chosen for that launch, and shows that page in a pywebview window when the optional extra and the WebView2 runtime are both present. Otherwise it opens the browser. `wraith dashboard --browser` opens the browser. Neither window stops the monitor when it closes. The monitor is not a Windows service, it does not ask for administrator rights, and it does not start unless the owner runs it or enables per-user autostart. Autostart is off by default and uses pythonw.exe when that interpreter is available, so login does not open a console window.

The owner is the authority. Modules are guests. A module declares the permissions it needs, and it runs only when those permissions are present in config. Absence of a grant is denial.

## Components

```
owner (CLI)
   │
   ▼
lifecycle ── config ── permissions (default deny)
   │            │
   │            └── grants written only by module grant / revoke
   ├── registry ── modules (self_check, files, startup, network, logins, antivirus)
   ├── sqlite (assets, findings, investigations, events, module_runs, monitor_baselines)
   ├── audit hash chain (events table, append-only)
   ├── rotating log + redaction
   ├── backup (plaintext until secret init, then AES-256-GCM)
   └── secrets vault (encrypted file; refuses every call until secret init)
```

Observation, analysis, and authority stay apart:

- `self_check` observes. It prints process counters and file modes. It does not write a finding and it does not change the data directory.
- `files` and `startup` observe configured paths and startup entries. They do not modify those paths, registry values, or tasks. A difference from the stored baseline is recorded as a verified finding. The first check only stores the baseline.
- `network`, `logins`, and `antivirus` are the same kind of check. `network` reads the local connection table and does not connect or scan. `logins` reads `query user` and the LogonUI last-user values; it does not open the Security event log. `antivirus` reads `Get-MpComputerStatus` and does not change Defender. A failed read keeps the previous baseline.
- Findings are analysis. The table stores a disposition, `verified` or `speculative`, plus severity and evidence. The monitor's findings are `verified` because the program compared two fingerprints it computed. `add_finding` remains the insert path. The CLI still has no command that edits a finding by hand.
- Authority is the owner at the terminal, plus the grants in config. `init`, asset changes, grants, revokes, and backup export are explicit commands. A module cannot call them by being imported.

## Lifecycle

`WraithCore.initialize` creates `WRAITH_HOME`, writes `config.json` if it is missing, opens SQLite, applies migrations, and appends a `core.init` audit event when the log is empty. Running it again does not overwrite config. On POSIX it sets the data directory to mode `0700` and the config, database, and log to mode `0600`. If the filesystem rejects those modes, init still finishes.

`WraithCore.open` requires an existing config. It applies pending migrations and does not chmod.

`WraithCore.shutdown` appends `core.shutdown` and closes the database and the log handler. The data stays on disk. This is not an uninstall.

`status` reports versions, counts, the audit head, whether the chain currently verifies, the secrets backend, and whether backups are still plaintext. It is a read. It does not append an audit event, so checking status does not move the head.

## Configuration

The file is JSON. Python 3.11 reads and writes JSON from the standard library. A hand-written TOML parser would be another piece of code in the trust path, so TOML was not used. The schema is checked on load:

- Unknown keys are errors.
- Missing keys receive defaults (`owner` defaults to OPERATOR, log level INFO, 1 MiB logs, 3 rotations, secrets backend `unavailable`, backup encryption `none`, no grants).
- `version` must be the integer 1. A boolean is rejected (JSON `true` must not pass as `1`).
- Log files are capped between 64 KiB and 8 MiB, with 1 to 5 rotations.
- `secrets.backend` must be `unavailable` or `file`. An OS keyring value is rejected. `wraith secret init` is what sets `file`.
- `backup.encryption` must be `none` or `aes-256-gcm`. `secret init` sets `aes-256-gcm`. The passphrase is not a config field.
- Permission names must be in the closed vocabulary. Module names are lowercase identifiers.
- `monitor.interval_seconds` is an integer from 60 to 86400. The default is 3600. `monitor.paths` is a list of strings. An empty list means the built-in file paths, computed when the check runs, not stored as absolute paths. A non-empty list replaces those defaults. At most 32 paths, each at most 1024 characters. Relative paths are resolved from the portable folder when the marker is present, otherwise from the data directory.
- Config keys named like secrets (`password`, `token`, `api_key`, and the rest of the list in `wraith/redact.py`) are rejected. String values that match the redaction patterns are rejected too.

Writes are to a temporary file in the same directory, then `os.replace`.

## Permissions

The vocabulary lives in `wraith/core/permissions.py`. A module's `required_permissions` set must be non-empty and every name must be known. Registration fails otherwise, so a typo cannot register a module that runs with an empty grant.

`missing_permissions(required, granted)` is set difference. The owner grants with `wraith module grant`. Grants are stored in config, not in code, so a code update does not silently authorize a module.

The CLI does not consult this table for the owner's own commands. The person who can run `wraith asset add`, `wraith portable make`, or `wraith monitor start` is the owner, acting on their own machine. The table exists so a module, including every module added later, is denied until the owner grants it. `files` declares `host:files` and `findings:write`. `startup` declares `host:startup` and `findings:write`. `network` declares `host:network` and `findings:write`. `logins` declares `host:logins` and `findings:write`. `antivirus` declares `host:antivirus` and `findings:write`. Granting only the read permission still denies the module, so a check cannot write findings by surprise and cannot run without leave to record them.

`RunContext` checks the grant again inside the module. `self_check` calls `require("self:read")` before it reads the data directory. The context does not hand out a database connection.

Built-in modules are registered in code by `load_builtin()`. This phase does not import modules from disk and does not accept a plugin path. That avoids executing whatever file happens to be sitting in the data directory.

## Database

SQLite, one file, `wraith.db`, journal mode `DELETE`, foreign keys on, autocommit with explicit `BEGIN IMMEDIATE` around writes. `DELETE` keeps the portable copy a single file. `backup export` does not copy that file directly. It uses the SQLite backup API so the archive contains a consistent snapshot.

Migrations are SQL files under `wraith/db/migrations/`, applied in order, recorded in `schema_migrations`. A version is never re-run. Statements are split with `sqlite3.complete_statement` so a trigger body stays one statement.

Assets are soft-removed (`removed_at`). The active name stays unique. The owner can add the same name again later; the old row remains. `asset list` hides removed rows. `asset list --all` shows them. Every asset written by the CLI is `authorized = 1`. That flag is the record of authorization.

Findings are insert-only in this phase. Severity is `info | low | medium | high | critical`. Disposition is `verified | speculative`. Evidence and other free-text fields are rejected when they look like a secret, rather than stored in redacted form, so a token cannot sit in the database by mistake.

The `events` table is the audit log. `UPDATE` and `DELETE` are blocked by triggers. `module_runs` is operational state and may be updated from `running` to a terminal status. The audit event, not the module_runs row, is the evidence of what happened.

`monitor_baselines` stores the last fingerprint for each file or startup entry a check has seen. The check replaces its own rows after it records findings. There is no trigger blocking that replacement. A missing source (a registry key that cannot be opened, or `schtasks` failing) keeps the previous rows for that source so a failed read does not look like every entry was removed. The baseline is not the audit trail. `finding.add` is.

## Audit hash chain

Each event stores `prev_hash` and `hash`. The hash is SHA-256 over a canonical JSON object of `id`, `ts`, `actor`, `action`, `target`, `detail`, and `prev_hash`, with sorted keys and UTF-8. The first event uses 64 zeroes as `prev_hash`. Ids are allocated explicitly and must be `1..n` with no gaps.

`wraith audit verify` recomputes each hash and checks the links. It does not append an event, so the head printed by verify is the current head.

The chain shows that a row still matches what was written. It does not stop someone who replaces the whole file and recomputes every hash. `status` and each backup manifest print `audit_head`. Keep an older head (on paper, or in an older archive on the external drive) if you want to notice a full rewrite.

Detail text is passed through the redaction helper and capped before it is hashed. The hash covers the stored text.

## Logging

`wraith/logging` attaches a rotating file handler to the `wraith` logger only. Propagation to the root logger is off, so a record cannot reach another handler that does not redact. The formatter redacts the finished line, which covers the message and the traceback text. On POSIX the handler chmods the log to `0600`, including after rotation.

Default cap is 1 MiB and 3 old files. `wraith log tail` prints the last lines and exits. It does not follow the file, because a follower would be a long-running process.

## Secrets

Until `wraith secret init`, `SecretStore.get`, `put`, and `delete` raise and write nothing. After init, `FileSecretStore` keeps a JSON map inside `secrets/vault.bin`.

The file format is `wraith/vaultfmt.py`: magic `WENC`, format version 1, scrypt `n=2**15`, `r=8`, `p=1`, a 16-byte salt, a 12-byte nonce, then AES-256-GCM ciphertext and tag. The header is the GCM additional data. Each write draws a new salt and nonce and replaces the file atomically. A wrong passphrase or a modified header or body raises `WraithError` and does not return plaintext. A failed `put` leaves the previous file bytes in place.

The derived key and the passphrase are not written to disk, config, the audit log, or the rotating log. Audit events are `secret.init`, `secret.set`, `secret.get`, and `secret.delete`. The detail is `result` only. The target may be the secret's name. The value is never stored in the event.

This build accepts only those scrypt parameters, including when reading a header. A header that asks for a larger `n` is rejected before derivation, so a modified file cannot push this laptop toward its free-memory limit. OpenSSL needs `maxmem` a few kilobytes above the 32 MiB working set; the code uses that headroom.

There is no OS keyring. Modules do not receive the passphrase. `secrets:read` and `secrets:write` exist in the permission vocabulary and stay denied until the owner grants them. No current module declares them.

## Backups

`export_backup` builds an uncompressed tar in a temporary directory:

- `manifest.json` records the product version, the encryption algorithm, the audit head, and the member list.
- `config.json`
- `wraith.db` (backup-API snapshot, not a raw copy of the live file)
- `logs/wraith.log` and rotations
- `secrets/README.txt`
- `secrets/vault.bin` when the export is encrypted and the vault exists

While `backup.encryption` is `none`, that tar is the stored file (`.tar`) and the manifest says `plaintext: true`. `--encrypt` in that state raises before any file is created. The error still says this is a Phase 2 feature so an unconfigured directory cannot be mistaken for an encrypted archive.

After `secret init`, `backup.encryption` is `aes-256-gcm`. Export seals the tar bytes with the same format as the vault, a new salt, and a new nonce, and writes `.tar.enc`. The `.sha256` file is the hash of those stored bytes. `backup verify` checks that hash, then authenticates and decrypts. `backup restore` does the same and extracts into a new directory only after decryption succeeds. A wrong passphrase or a bad checksum leaves no restore directory.

The destination must be outside the data directory. Unexpected files in `secrets/` abort the export. The tar clears user and group names in the headers.

Audit actions are `backup.export`, `backup.verify`, and `backup.restore`. Detail carries `result`, the algorithm, and the sha256. It does not carry the passphrase. The export event is appended after the snapshot, so it is not inside that archive. The manifest head matches the database inside the archive.

## Module interface

```python
WraithModule(
    name="self_check",
    description="...",
    required_permissions=frozenset({"self:read"}),
    run=callable,  # (ModuleContext) -> ModuleResult
)
```

`ModuleResult` is `ok`, `summary`, and a string dict. Register with `wraith.core.registry.register`. Built-ins are `self_check`, `files`, `startup`, `network`, `logins`, and `antivirus`, registered from `load_builtin`. No path-based plugin loader is part of this tree.

`RunContext` still does not hand out the database connection. A granted module can call `record_finding`, `baseline`, and `save_baseline`. Each of those checks the permission again. `record_finding` always writes disposition `verified`.

A denied run is stored in `module_runs` with status `denied` and in the audit log as `module.denied`. The module function is not called.

## Footprint

A normal command does not stay running. `wraith monitor start` is one process. It sleeps between checks (default one hour, polled twice a second so stop is noticed quickly) and hashes files in 1 MiB chunks. It does not start a thread per check and it does not import anything beyond this package and `cryptography`, which the vault already required. The aim on the 4 GB laptop is to stay under about 60 MB.

On the Linux machine used to build the earlier phases (CPython 3.12.3), peak resident set size from `resource.getrusage` was about 23 MB for `wraith status` and for `wraith module run self_check`, and about 13.5 MB for a bare `python -c` process. On Linux `self_check` reports that peak in `rss_raw` with `rss_raw_meaning: kilobytes`. On macOS the same field is bytes. Measure it on the laptop after granting `self:read`; this build machine is not that laptop. `status` keeps `daemon` as no. `monitor_running` is yes only while the pid file names a live process.

## Threat boundaries

The program assumes the owner runs it on a machine they control, against assets they listed. It can show them the mode bits on its own directory, keep a tamper-evident history of its own actions, make a checksummed copy for another disk they control, and report when a watched file or startup entry changes.

It does not scan other hosts, open connections, or change startup entries, scheduled tasks, watched files, or Defender settings. The network check only reads the local connection table. A change report is not by itself proof of an intruder. It does not protect the data from the account that owns the files. The live database is readable by that account. Encrypted backups are not readable without the passphrase. An unconfigured directory still exports a plaintext tar.

## Outstanding technical decisions

The Phase 2 request specified the vault and backup cipher, so this tree implements that and only that:

- AES-256-GCM, `hashlib.scrypt` with `n=2**15`, `r=8`, `p=1`, 16-byte salt, 12-byte nonce, header authenticated as additional data.
- No OS keyring.
- Encrypted backup of the data directory, SHA-256 of the stored file, verify, and restore into a new directory.
- The passphrase is typed per command. It is not stored.

Decided for the monitor and the portable folder:

- Monitoring sources for this step are configured files (by default the user Startup folder, the hosts file, and the `wraith` package), startup entries (per-user and machine Run and RunOnce, both Startup folders, and `schtasks /query /fo csv`), the local connection table (`netstat -ano` and `tasklist /fo csv`), sign-in sessions a normal account can see (`query user` and the LogonUI last-user values), and Windows Defender status (`Get-MpComputerStatus`). The Security event log is not a source. The checks do not scan other hosts and do not change Defender.
- `host:files`, `host:startup`, `host:network`, `host:logins`, and `host:antivirus`, each together with `findings:write`, are the grants for those checks. Further tools are still open.
- `wraith portable make` writes a folder whose data path is relative to a marker file, with `wraith.cmd` and `wraith.ps1` launchers. An existing checkout is still updated with `pip install -e .` inside its virtual environment.

Still open, in the framework's words:

- Host operating system.
- Exact laptop hardware.
- Programming language and framework.
- Encryption implementation (beyond the vault and backup files above; the live SQLite file is not encrypted).
- Database architecture.
- Local model selection.
- Security utility selection.
- Mobile authentication.
- Remote connectivity method.
- Backup strategy (schedule, retention, and a second copy besides the external drive are not decided).
- A passphrase-change command, and whether modules will ever be handed the vault.

A new passphrase must be at least 12 characters, and `wraith secret init` asks for it twice.
