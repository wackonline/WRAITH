"""Read-only hardening review. Each check explains the result and the manual fix.

No check changes a setting. Windows Defender is only read.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

PASS = "PASS"
WARN = "WARN"
FAIL = "FAIL"
_PROFILES = ("Domain", "Private", "Public")
_UPDATE_DAYS = 35


@dataclass(frozen=True)
class Check:
    name: str
    status: str
    explanation: str
    fix: str

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "status": self.status,
            "explanation": self.explanation,
            "fix": self.fix,
        }


def collect_facts() -> dict:
    """Read hardening facts. Non-Windows returns an empty object and does not spawn a shell."""
    import sys

    if sys.platform != "win32":
        return {}
    from wraith.selfcheck.windows import read_facts

    return read_facts()


def review_all(facts: dict) -> list[Check]:
    """Review one facts object. Missing facts are WARN, not a guessed failure."""
    return [
        review_firewall(facts.get("firewall")),
        review_smbv1(facts.get("smbv1")),
        review_rdp(facts.get("rdp_enabled"), facts.get("rdp_nla")),
        review_uac(facts.get("uac_enabled"), facts.get("uac_level")),
        review_bitlocker(facts.get("bitlocker")),
        review_windows_update(facts.get("update_running"), facts.get("update_last")),
        review_guest(facts.get("guest_enabled")),
        review_auto_login(facts.get("auto_login")),
        review_execution_policy(facts.get("execution_policy")),
        review_shares(facts.get("shares")),
        review_listeners(facts.get("listeners")),
        review_defender(facts.get("defender")),
    ]


def review_firewall(profiles: dict | None) -> Check:
    name = "firewall"
    fix = (
        "Turn on Windows Firewall for Domain, Private, and Public in Windows Security. "
        "This check does not change it."
    )
    if not isinstance(profiles, dict):
        return Check(name, WARN, "Windows Firewall status was not read.", fix)
    missing = [profile for profile in _PROFILES if profile not in profiles]
    if missing:
        return Check(name, WARN, "Firewall profile was not read: " + ", ".join(missing) + ".", fix)
    off = [profile for profile in _PROFILES if profiles.get(profile) is not True]
    if off:
        return Check(name, FAIL, "Windows Firewall is off for " + ", ".join(off) + ".", fix)
    return Check(name, PASS, "Windows Firewall is on for Domain, Private, and Public.", "No change needed.")


def review_smbv1(enabled: bool | None) -> Check:
    name = "smbv1"
    fix = "Turn off the SMB 1.0/CIFS Windows feature. This check does not change it."
    if enabled is None:
        return Check(name, WARN, "SMBv1 status was not read.", fix)
    if enabled:
        return Check(name, FAIL, "SMBv1 is enabled.", fix)
    return Check(name, PASS, "SMBv1 is disabled.", "No change needed.")


def review_rdp(enabled: bool | None, nla: bool | None) -> Check:
    name = "remote-desktop"
    fix = (
        "Turn Remote Desktop off, or turn on Network Level Authentication, "
        "in System settings. This check does not change it."
    )
    if enabled is None:
        return Check(name, WARN, "Remote Desktop status was not read.", fix)
    if not enabled:
        return Check(name, PASS, "Remote Desktop is off.", "No change needed.")
    if nla is True:
        return Check(
            name,
            PASS,
            "Remote Desktop is on and Network Level Authentication is required.",
            "Leave Network Level Authentication on. Turn Remote Desktop off if you do not need it.",
        )
    return Check(name, FAIL, "Remote Desktop is on and Network Level Authentication is not required.", fix)


def review_uac(enabled: bool | None, level: int | None) -> Check:
    name = "uac"
    fix = (
        "Turn on User Account Control and leave it at the default level or stricter "
        "in the UAC slider. This check does not change it."
    )
    if enabled is None or level is None:
        return Check(name, WARN, "User Account Control status was not read.", fix)
    if not enabled or int(level) == 0:
        return Check(name, FAIL, "User Account Control is off or set to elevate without asking.", fix)
    if int(level) in {1, 2, 3, 4, 5}:
        return Check(
            name,
            PASS,
            "User Account Control is on at the default level or stricter.",
            "No change needed.",
        )
    return Check(name, WARN, f"User Account Control level {level} is not a usual setting.", fix)


def review_bitlocker(status: str | None) -> Check:
    name = "bitlocker"
    fix = (
        "Turn on device encryption or BitLocker in Windows Security if this edition supports it. "
        "This check does not change it."
    )
    if status is None:
        return Check(name, WARN, "Device encryption status was not read.", fix)
    text = str(status).strip().lower()
    if text == "on":
        return Check(name, PASS, "Device encryption or BitLocker is on.", "No change needed.")
    if text == "off":
        return Check(name, WARN, "Device encryption or BitLocker is off.", fix)
    return Check(name, WARN, "Device encryption status was not read.", fix)


def review_windows_update(running: bool | None, last: str | None, *, now: datetime | None = None) -> Check:
    name = "windows-update"
    fix = (
        "Start the Windows Update service and install updates in Settings. "
        "This check does not install anything."
    )
    if running is None:
        return Check(name, WARN, "Windows Update status was not read.", fix)
    if not running:
        return Check(name, FAIL, "The Windows Update service is not running.", fix)
    when = _date(last)
    if when is None:
        return Check(name, WARN, "Windows Update is running and the last update date was not read.", fix)
    moment = now or datetime.now(timezone.utc)
    age = (moment.date() - when).days
    shown = when.isoformat()
    if age > _UPDATE_DAYS:
        return Check(
            name,
            WARN,
            f"Windows Update is running. The last update date is {shown}, which is {age} days ago.",
            fix,
        )
    return Check(
        name,
        PASS,
        f"Windows Update is running. The last update date is {shown}.",
        "No change needed.",
    )


def review_guest(enabled: bool | None) -> Check:
    name = "guest-account"
    fix = "Disable the Guest account in Local Users. This check does not change it."
    if enabled is None:
        return Check(name, WARN, "The Guest account status was not read.", fix)
    if enabled:
        return Check(name, FAIL, "The Guest account is enabled.", fix)
    return Check(name, PASS, "The Guest account is disabled.", "No change needed.")


def review_auto_login(enabled: bool | None) -> Check:
    name = "automatic-login"
    fix = (
        "Turn off automatic login so Windows asks for the password. "
        "This check does not change it."
    )
    if enabled is None:
        return Check(name, WARN, "Automatic login status was not read.", fix)
    if enabled:
        return Check(name, FAIL, "Automatic login is enabled.", fix)
    return Check(name, PASS, "Automatic login is disabled.", "No change needed.")


def review_execution_policy(policy: str | None) -> Check:
    name = "execution-policy"
    fix = (
        "Set the PowerShell execution policy to RemoteSigned, AllSigned, or Restricted "
        "for the current user. This check does not change it."
    )
    if policy is None or not str(policy).strip():
        return Check(name, WARN, "The PowerShell execution policy was not read.", fix)
    text = str(policy).strip().lower()
    if text in {"restricted", "allsigned", "remotesigned"}:
        return Check(name, PASS, f"The PowerShell execution policy is {policy}.", "No change needed.")
    if text == "bypass":
        return Check(name, FAIL, "The PowerShell execution policy is Bypass.", fix)
    if text == "unrestricted":
        return Check(name, WARN, "The PowerShell execution policy is Unrestricted.", fix)
    return Check(name, WARN, f"The PowerShell execution policy is {policy}.", fix)


def review_shares(shares: list | None) -> Check:
    name = "smb-shares"
    fix = "Remove shares you do not need in Computer Management. This check does not remove them."
    if shares is None:
        return Check(name, WARN, "Shared folders were not read.", fix)
    names = []
    for item in shares:
        if isinstance(item, str):
            label = item.strip()
        elif isinstance(item, dict):
            label = str(item.get("name") or "").strip()
        else:
            continue
        if label and label.upper() != "IPC$":
            names.append(label)
    if not names:
        return Check(name, PASS, "No file shares are published. IPC$ is ignored.", "No change needed.")
    return Check(name, WARN, "Shared folders are published: " + ", ".join(names) + ".", fix)


def review_listeners(listeners: list | None) -> Check:
    name = "listening-ports"
    fix = (
        "Close programs that listen on a non-loopback address if you do not need them. "
        "This check does not close anything."
    )
    if listeners is None:
        return Check(name, WARN, "Listening ports were not read.", fix)
    exposed = []
    for item in listeners:
        if not isinstance(item, dict):
            continue
        address = str(item.get("address") or "")
        if _loopback(address):
            continue
        exposed.append(f"{address}:{item.get('port')} {item.get('program') or ''}".strip())
    if not exposed:
        return Check(name, PASS, "Listening ports are on loopback only.", "No change needed.")
    return Check(name, WARN, "Programs are listening off loopback: " + "; ".join(exposed) + ".", fix)


def review_defender(defender: dict | None) -> Check:
    name = "windows-defender"
    fix = (
        "Turn on real-time protection in Windows Security. "
        "This check only reads Defender status and does not change any Defender setting."
    )
    if not isinstance(defender, dict) or defender.get("error"):
        return Check(
            name,
            WARN,
            "Windows Defender status was not read. That does not mean protection is off.",
            fix,
        )
    realtime = defender.get("realtime")
    antivirus = defender.get("antivirus")
    if realtime is True and antivirus is True:
        return Check(name, PASS, "Windows Defender real-time protection is on.", "No change needed.")
    if realtime is False or antivirus is False:
        return Check(name, FAIL, "Windows Defender real-time protection is off.", fix)
    return Check(
        name,
        WARN,
        "Windows Defender status was not read. That does not mean protection is off.",
        fix,
    )


def defender_from_status(items: dict[str, str], *, error: str = "") -> dict:
    """Map the existing antivirus check fields. It does not change Defender."""
    if error:
        return {"realtime": None, "antivirus": None, "error": error}
    realtime = items.get("av:RealTimeProtectionEnabled")
    antivirus = items.get("av:AntivirusEnabled")
    if realtime is None and antivirus is None:
        return {"realtime": None, "antivirus": None, "error": "status was not read"}
    return {
        "realtime": None if realtime is None else realtime == "true",
        "antivirus": None if antivirus is None else antivirus == "true",
        "error": "",
    }


def format_checks(checks: list[Check]) -> str:
    lines = ["Hardening", ""]
    for item in checks:
        lines.append(f"{item.status} {item.name}")
        lines.append(f"  {item.explanation}")
        lines.append(f"  Fix: {item.fix}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _date(value: str | None):
    if not value:
        return None
    text = str(value).strip()[:10]
    try:
        return datetime.strptime(text, "%Y-%m-%d").date()
    except ValueError:
        return None


def _loopback(address: str) -> bool:
    text = address.strip().lower()
    return text in {"127.0.0.1", "::1", "[::1]"} or text.startswith("127.")
