# WRAITH V1.2 user guide

```
==============================================================
  C:\WRAITH>  USER GUIDE                    // plain-English edition
==============================================================
```

## What WRAITH is

WRAITH is a security watchdog for your Windows computer. It watches for changes
that could mean someone is messing with your machine, writes down what it finds,
and, only if you allow it, can cut the computer off the network in an emergency.

It runs alongside Microsoft Defender. It is not an antivirus and does not
replace one. Leave Defender on.

It does nothing drastic on its own. It starts DISARMED, and any big move needs
your click AND a confirmation pop-up.

## Colors

- **AMBER** = normal / informational. Nothing to worry about.
- **RED** = something actually bad or active:
  - defense is ARMED
  - a LOCKDOWN is active
  - a high or critical finding
  - a failed integrity / audit check
  - a self-check line that FAILED

## Top of the window

- **DISARMED / ARMED**: Whether automatic defense is on. Armed shows a
  countdown (e.g. "ARMED 1h 59m left"), then it turns itself back off.
- **// MONITOR**: Whether the background watcher is running.
- **// LAST CHECK**: When it last looked at everything.
- **Check list**: Each check (files, startup, network, logins, antivirus,
  decoys, processes, connections, integrity) shows whether you've given it
  permission ("granted") to run. "not granted" just means that check is
  switched off.

The header line at the very top shows `// <owner>  <data folder>`. The owner
label comes from the `owner` setting in your config (default `OPERATOR`).

## Buttons

| Button | What it does |
| --- | --- |
| [ REFRESH ] | Re-read the current status. |
| [ START MONITOR ] | Start the background watcher. |
| [ STOP MONITOR ] | Stop it. |
| [ TURN ON LOGIN START ] | Make WRAITH start when you log into Windows. (Off until you turn it on.) |
| [ RELAUNCH AS ADMIN ] | Reopen with admin rights. Some checks see more as admin. Windows will ask you first. |
| [ GO OFFLINE ] | Quick network cut-off for this computer. |

## Tabs

- **DEFENSE**: Arm / disarm and the emergency controls (below).
- **FINDINGS**: Everything WRAITH noticed. Most are harmless (e.g. "a file
  changed" after an update). Look for RED ones.
- **CONNECTIONS**: What programs are talking to the internet right now.
- **ACTIONS**: History of actions WRAITH took or you took.
- **AUTO LOG**: Running log of what the monitor is doing.
- **SELF-CHECK**: Health check of Windows' own security settings (firewall,
  updates, UAC, etc.). PASS / WARN / FAIL.

## Defense tab controls

- **[ DRY RUN ]**: Practice mode. Shows what WRAITH WOULD do, changes nothing.
  Safe to click anytime.
- **[ ARM ]**: Turn on automatic defense for a limited time.
- **[ DISARM ]**: Turn it off.
- **[ LOCKDOWN ]**: Emergency button. Turns off network adapters, adds firewall
  rules, and closes risky programs. Asks you to confirm first.
- **[ RESTORE ]**: Appears during a lockdown. Turns the same adapters back on
  and removes only that lockdown's firewall rules. Programs it closed stay
  closed; reopen them yourself.

## Recommended routine

1. Leave it DISARMED for a few days and just let it watch.
2. Glance at FINDINGS once a day.
3. Try DRY RUN once to see what it would do.
4. After a few calm days, decide whether to ARM.
5. Only hit LOCKDOWN if you truly think someone is in your machine. RESTORE
   undoes it.

## Where things live

- **Program**: the folder you extracted WRAITH into, for example
  `%USERPROFILE%\WRAITH\wraith`.
- **Data**: `%USERPROFILE%\.wraith` (set `WRAITH_HOME` or pass `--home` to put
  it somewhere else).
- **Backups**: wherever you point `wraith backup export --to`, ideally an
  external or USB drive.

## Quick commands (optional)

You do not need the terminal for everyday use. From the program folder, with
the virtual environment's `wraith`:

```powershell
.\.venv\Scripts\wraith status                  # health report
.\.venv\Scripts\wraith app                     # open the Tk window
.\.venv\Scripts\wraith finding list            # changes noted since the baseline
.\.venv\Scripts\wraith audit verify            # confirms the audit log is intact
.\.venv\Scripts\wraith monitor start           # start the checks
.\.venv\Scripts\wraith monitor stop            # stop the checks
.\.venv\Scripts\wraith monitor autostart enable   # start at login (or disable)
.\.venv\Scripts\wraith log tail                # last lines of the log
.\.venv\Scripts\wraith backup export --to E:\wraith-backups
```

Add `--help` to any command to see its options.

## Good to know

- The dashboard's optional browser and rich-window modes only listen on this
  computer (127.0.0.1). Another computer cannot open them.
- Closing the dashboard window does not stop the monitor.
```
