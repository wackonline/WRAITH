"""Read-only Windows collectors. These strings are never setters.

Non-Windows callers do not import this module. It does not change Defender.
"""

from __future__ import annotations

import json

from wraith.errors import WraithError
from wraith.monitor.antivirus import POWERSHELL_ARGV
from wraith.monitor.command import run_capture

# Read commands only. None of these set a preference, a policy, or a firewall rule.
INVENTORY_COMMAND = (
    "powershell",
    "-NoProfile",
    "-Command",
    (
        "$os = Get-CimInstance Win32_OperatingSystem | "
        "Select-Object Caption,Version,BuildNumber; "
        "$programs = Get-ItemProperty "
        "'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
        "'HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' "
        "-ErrorAction SilentlyContinue | "
        "Select-Object DisplayName,DisplayVersion,Publisher; "
        "$startup = Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue | "
        "Select-Object Name,Command; "
        "$listen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | "
        "Select-Object LocalAddress,LocalPort,OwningProcess; "
        "$users = Get-LocalUser -ErrorAction SilentlyContinue | "
        "Select-Object Name,Enabled; "
        "$shares = Get-SmbShare -ErrorAction SilentlyContinue | Select-Object Name,Path; "
        "$features = Get-WindowsOptionalFeature -Online -ErrorAction SilentlyContinue | "
        "Where-Object {$_.State -eq 'Enabled'} | Select-Object FeatureName; "
        "[pscustomobject]@{os=$os; programs=$programs; startup=$startup; listening=$listen; "
        "users=$users; shares=$shares; features=$features} | ConvertTo-Json -Depth 4"
    ),
)
FACTS_COMMAND = (
    "powershell",
    "-NoProfile",
    "-Command",
    (
        "$fw = Get-NetFirewallProfile | Select-Object Name,Enabled; "
        "$smb = (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol "
        "-ErrorAction SilentlyContinue).State; "
        "$rdp = Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' "
        "-ErrorAction SilentlyContinue; "
        "$nla = Get-ItemProperty "
        "'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' "
        "-ErrorAction SilentlyContinue; "
        "$uac = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
        "-ErrorAction SilentlyContinue; "
        "$guest = Get-LocalUser -Name Guest -ErrorAction SilentlyContinue; "
        "$auto = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' "
        "-ErrorAction SilentlyContinue; "
        "$policy = Get-ExecutionPolicy; "
        "$shares = @(Get-SmbShare -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name); "
        "$listen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | "
        "Select-Object LocalAddress,LocalPort,OwningProcess; "
        "$wu = Get-Service wuauserv -ErrorAction SilentlyContinue; "
        "$hot = Get-HotFix -ErrorAction SilentlyContinue | "
        "Sort-Object InstalledOn -Descending | Select-Object -First 1 -ExpandProperty InstalledOn; "
        "$bit = (Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue).ProtectionStatus; "
        "[pscustomobject]@{firewall=$fw; smbv1=$smb; rdp=$rdp; nla=$nla; uac=$uac; "
        "guest=$guest; auto=$auto; policy=$policy; shares=$shares; listening=$listen; "
        "update=$wu; hotfix=$hot; bitlocker=$bit} | ConvertTo-Json -Depth 4"
    ),
)
READ_COMMANDS = (INVENTORY_COMMAND, FACTS_COMMAND, POWERSHELL_ARGV)


def _run(argv: tuple[str, ...]) -> str:
    code, out, _err = run_capture(argv, timeout=60)
    if code != 0 or not out.strip():
        raise WraithError("the read-only Windows command did not return data")
    return out


def read_inventory_payload(*, runner=None) -> dict:
    text = (runner or _run)(INVENTORY_COMMAND)
    data = json.loads(text)
    if not isinstance(data, dict):
        raise WraithError("inventory was not an object")
    return _normalize_inventory(data)


def read_facts(*, runner=None) -> dict:
    text = (runner or _run)(FACTS_COMMAND)
    data = json.loads(text)
    if not isinstance(data, dict):
        raise WraithError("hardening facts were not an object")
    defender = _defender(runner)
    return _normalize_facts(data, defender)


def _defender(runner) -> dict:
    from wraith.monitor.antivirus import parse_defender_status
    from wraith.selfcheck.hardening import defender_from_status

    try:
        if runner is None:
            from wraith.monitor.antivirus import collect_antivirus

            snapshot = collect_antivirus()
            error = snapshot.errors[0] if snapshot.errors else ""
            return defender_from_status(snapshot.items, error=error)
        text = runner(POWERSHELL_ARGV)
        items, _details, missing = parse_defender_status(text)
        return defender_from_status(items, error=missing or "")
    except (OSError, WraithError, UnicodeError, TypeError, json.JSONDecodeError):
        return {"realtime": None, "antivirus": None, "error": "status was not read"}


def _normalize_inventory(data: dict) -> dict:
    os_raw = data.get("os") or {}
    if isinstance(os_raw, list):
        os_raw = os_raw[0] if os_raw else {}
    programs = []
    for item in _list(data.get("programs")):
        programs.append(
            {
                "name": _get(item, "DisplayName"),
                "version": _get(item, "DisplayVersion"),
                "publisher": _get(item, "Publisher"),
            }
        )
    startup = [
        {"name": _get(item, "Name"), "command": _get(item, "Command")}
        for item in _list(data.get("startup"))
    ]
    listening = [
        {
            "address": _get(item, "LocalAddress"),
            "port": _get(item, "LocalPort"),
            "program": _get(item, "OwningProcess"),
        }
        for item in _list(data.get("listening"))
    ]
    users = [
        {"name": _get(item, "Name"), "enabled": bool(item.get("Enabled")), "groups": []}
        for item in _list(data.get("users"))
        if isinstance(item, dict)
    ]
    shares = [
        {"name": _get(item, "Name"), "path": _get(item, "Path")}
        for item in _list(data.get("shares"))
    ]
    features = [
        {"name": _get(item, "FeatureName"), "enabled": True}
        for item in _list(data.get("features"))
    ]
    return {
        "os": {
            "name": _get(os_raw, "Caption"),
            "version": _get(os_raw, "Version"),
            "build": _get(os_raw, "BuildNumber"),
        },
        "programs": [row for row in programs if row["name"]],
        "startup": startup,
        "listening": listening,
        "users": users,
        "shares": shares,
        "features": features,
    }


def _normalize_facts(data: dict, defender: dict) -> dict:
    profiles = {}
    for item in _list(data.get("firewall")):
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or "")
        enabled = item.get("Enabled")
        if isinstance(enabled, str):
            enabled = enabled.lower() == "true"
        if name:
            profiles[name] = bool(enabled)
    rdp = data.get("rdp") if isinstance(data.get("rdp"), dict) else {}
    nla = data.get("nla") if isinstance(data.get("nla"), dict) else {}
    uac = data.get("uac") if isinstance(data.get("uac"), dict) else {}
    deny = rdp.get("fDenyTSConnections")
    guest = data.get("guest") if isinstance(data.get("guest"), dict) else {}
    auto = data.get("auto") if isinstance(data.get("auto"), dict) else {}
    update = data.get("update") if isinstance(data.get("update"), dict) else {}
    hotfix = data.get("hotfix")
    last = ""
    if isinstance(hotfix, str):
        last = hotfix[:10]
    listeners = [
        {
            "address": _get(item, "LocalAddress"),
            "port": _get(item, "LocalPort"),
            "program": _get(item, "OwningProcess"),
        }
        for item in _list(data.get("listening"))
    ]
    shares = data.get("shares")
    if isinstance(shares, str):
        shares = [shares]
    return {
        "firewall": profiles or None,
        "smbv1": _smb(data.get("smbv1")),
        "rdp_enabled": None if deny is None else int(deny) == 0,
        "rdp_nla": None if not isinstance(nla, dict) or nla.get("UserAuthentication") is None else int(nla.get("UserAuthentication") or 0) == 1,
        "uac_enabled": None if uac.get("EnableLUA") is None else int(uac.get("EnableLUA") or 0) == 1,
        "uac_level": None if uac.get("ConsentPromptBehaviorAdmin") is None else int(uac.get("ConsentPromptBehaviorAdmin")),
        "bitlocker": _bitlocker(data.get("bitlocker")),
        "update_running": None if not update else str(update.get("Status") or "").lower() == "running",
        "update_last": last or None,
        "guest_enabled": None if not guest else bool(guest.get("Enabled")),
        "auto_login": None if not auto else str(auto.get("AutoAdminLogon") or "") == "1",
        "execution_policy": str(data.get("policy") or "") or None,
        "shares": shares if isinstance(shares, list) else None,
        "listeners": listeners or None,
        "defender": defender,
    }


def _bitlocker(value: object) -> str | None:
    if value is None or value == "":
        return None
    text = str(value).strip().lower()
    if text in {"1", "on"}:
        return "on"
    if text in {"0", "off"}:
        return "off"
    return "unknown"


def _smb(value: object) -> bool | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    if text == "enabled":
        return True
    if text == "disabled":
        return False
    return None


def _list(value: object) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return [value]
    return []


def _get(item: object, key: str) -> str:
    if not isinstance(item, dict):
        return ""
    value = item.get(key)
    if value is None:
        return ""
    return str(value).replace("\n", " ").strip()
