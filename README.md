# WRAITH V1.2

WRAITH is a personal, local-first Windows security monitor. It runs **alongside
Microsoft Defender**. It is **not an antivirus** and does not replace one. It
does not scan for malware signatures, and it does not change Defender; it only
reads Defender's status.

WRAITH watches for changes on your own computer (files, startup entries,
network listeners, sign-ins, processes, connections, decoy files, and its own
files), records what it finds in a local database with a tamper-evident audit
log, and, only if you allow it, can hold a file, add a firewall rule, close a
program, or cut the computer off the network.

Everything stays on the computer. Security behavior does not use a model and
does not need the internet.

## Features

- **Read-only checks.** files, startup, network, logins, antivirus (Defender
  status), decoys, processes, connections, and integrity. Each check stays off
  until you grant it. The first successful run of a check stores a baseline;
  later runs record findings for changes.
- **Foreground monitor.** `wraith monitor start` runs the granted checks in a
  loop (default every hour) until `wraith monitor stop`. It is not a Windows
  service. Optional per-user login start (`wraith monitor autostart enable`,
  an HKCU Run entry) is off until you enable it.
- **Amber BIOS-style Tk window.** `wraith app` opens the everyday dashboard:
  Defense, Findings, Connections, Actions, Auto log, and Self-check tabs, with
  Refresh, Start/Stop monitor, login start, Relaunch as admin, and Go offline
  buttons. The header shows `// <owner>  <data folder>`; the owner label comes
  from the `owner` setting in `config.json` (default `OPERATOR`, or
  `wraith init --owner NAME`).
  Optional: `wraith app --rich` (pywebview/WebView2) and
  `wraith dashboard --browser`, both served from `127.0.0.1` with a one-time
  token.
- **Policy engine and arm switch.** Rules in `config.json` map findings to
  actions. The arm switch has three states: DISARMED (default), DRY RUN
  (records what would run, changes nothing), and ARMED (for a limited time,
  up to 24 hours, unless armed with no expiry using `--i-understand`).
- **Actions.** holdfile (moves a file into a holding folder, does not delete
  it), firewallrule (adds or removes a `WRAITH-` firewall rule), closeprogram
  (asks a program to close; never a forced close when automatic), and offline
  (turns off the adapters that are up, and back on).
- **Lockdown.** One plan: close programs with an open high process or
  connection finding, add `WRAITH-` firewall rules for those programs and the
  connection blocklist, then go offline. Restore undoes the adapter and
  firewall changes; closed programs stay closed.
- **Integrity.** A signed manifest of WRAITH's own files, config, and policy,
  plus the audit chain and a SQLite check.
- **Self-check.** Read-only inventory, a hardening review (firewall, UAC,
  Remote Desktop, Defender, and similar), and a TCP connect check limited to
  loopback or a registered private host.
- **Encrypted secrets vault and backups.** AES-256-GCM with scrypt. The live
  SQLite database itself is not encrypted.
- **Portable folder.** `wraith portable make DEST` copies the app and a
  snapshot of its data into a self-contained folder.

Detailed docs: [docs/USER-GUIDE.md](docs/USER-GUIDE.md),
[docs/MONITOR.md](docs/MONITOR.md), [docs/ACTIONS.md](docs/ACTIONS.md),
[docs/DEFENSE.md](docs/DEFENSE.md), [docs/DASHBOARD.md](docs/DASHBOARD.md),
[docs/INTEGRITY.md](docs/INTEGRITY.md), [docs/SELFCHECK.md](docs/SELFCHECK.md),
[ARCHITECTURE.md](ARCHITECTURE.md).

## Requirements

- Windows 10 or 11. The Windows checks and actions (registry startup entries,
  Defender status, firewall rules, network adapters, login start) are
  Windows-only. The core (database, audit log, config, vault) also runs on
  Linux and macOS, which is where the test suite can run.
- Python 3.11 or newer; developed and tested on Python 3.13. Tkinter is part
  of the standard Windows Python install.
- One runtime dependency: `cryptography` 50.0.2 (Windows wheel for Python
  3.13). The optional rich window needs the `app` extra (pywebview) and the
  Edge WebView2 runtime.
- Runs as a normal (non-admin) user. Actions that change firewall rules,
  network adapters, or elevated or other users' programs need an administrator
  and say so before changing anything.
- Low-spec friendly: short commands start and exit; the monitor is one Python
  process that sleeps between checks.

## Install

PowerShell 5 does not support `&&`. Chain commands with `;`.

Download or clone this repository, open PowerShell in the project folder (the
one that contains `pyproject.toml`), and run:

```powershell
py -3 -m venv .venv; .\.venv\Scripts\python -m pip install -e .; .\.venv\Scripts\wraith init
```

`wraith init` creates the data directory, `%USERPROFILE%\.wraith` by default.
Set `WRAITH_HOME` or pass `--home` to use another folder. Running `init` again
is safe: it applies new database migrations and does not reset config, grants,
or the vault.

After a later upgrade (`pip install -e .` again), rebuild the integrity
manifest with `wraith integrity build --after-upgrade`.

## Quick start

Print the recommended first-week sequence (it prints grant commands; it does
not run them):

```powershell
.\.venv\Scripts\wraith setup recommended
```

Grant the checks you want, for example:

```powershell
.\.venv\Scripts\wraith module grant files host:files; .\.venv\Scripts\wraith module grant files findings:write
.\.venv\Scripts\wraith module grant startup host:startup; .\.venv\Scripts\wraith module grant startup findings:write
```

Then try dry run, start the monitor, and open the window:

```powershell
.\.venv\Scripts\wraith defense dryrun; .\.venv\Scripts\wraith monitor start
.\.venv\Scripts\wraith app
```

Leave the monitor window running, or use the Start monitor button in the
window. Stop it with `wraith monitor stop` from another window.

## Safety model

- **Starts DISARMED.** A missing or unreadable arm state is also treated as
  disarmed. While DISARMED nothing runs automatically.
- **Arm switch: DISARMED / DRY RUN / ARMED.** DRY RUN records the plan only.
  Arming asks you to type `ARM` (unless `--yes`) and needs a duration; the
  longest timed arm is 24 hours, then it returns to DISARMED.
- **Default-deny grants.** Modules and actions do nothing until you grant their
  permission with `wraith module grant`. Grants live in config, not in code.
- **Suggestion-only by default.** Checks only report. Even when ARMED, an
  automatic action also needs its grant and its per-action automatic setting
  (`wraith respond auto enable ...`), which is off by default; some default
  rules are marked suggestion-only (`"auto": false`).
- **Lockdown needs explicit confirmation.** In the window, a confirmation
  dialog; in the terminal, type `LOCKDOWN` (or pass `--yes`). Lockdown needs an
  administrator.
- **Automatic lockdown** runs only when the defense is ARMED, `offline` is
  granted (`wraith module grant actions action:offline`), its automatic
  setting was enabled with `wraith respond auto enable offline --i-understand`,
  the process is an administrator, and no automatic lockdown started in the
  last 30 minutes.
- **Hash-chained audit log.** Security-relevant events are appended to an
  append-only SHA-256 hash chain. `wraith audit verify` checks it. Save the
  printed `audit_head` somewhere else: a chain rewritten from scratch cannot be
  detected from inside the file alone.

## Limits

- For personal use on your own computers. Do not use it to monitor machines
  you do not own or control.
- No guarantees. WRAITH is provided as-is (see the license). It is not tested
  against advanced threats, and it does not replace Microsoft Defender or any
  other antivirus.
- Several checks and all response actions are Windows-only.
- The live SQLite database is not encrypted. Someone who can read your user
  profile can read it. The vault and, after `wraith secret init`, backup
  archives are encrypted.
- Confirmation pop-ups in the Tk window (for example Lockdown and Undo) are
  standard system message boxes, so they use the Windows theme rather than the
  amber theme.

## Running the tests

```powershell
.\.venv\Scripts\python -m pip install -e ".[dev]"; .\.venv\Scripts\python -m pytest
```

The suite mocks Windows calls, so it also runs on Linux and macOS. On Linux
two Windows-only tests are skipped (158 passed, 2 skipped).

## License

MIT. See [LICENSE](LICENSE).
