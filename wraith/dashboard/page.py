"""HTML for the dashboard. Rules live in wraith.dashboard.style."""

from __future__ import annotations

import html

from wraith.dashboard.style import CSS


def css() -> str:
    return CSS


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def render_page(view: dict, notice: str = "") -> str:
    running = "running" if view["monitor_running"] else "stopped"
    status_class = "ok" if view["monitor_running"] else "alert"
    last = view["last_check"] if view["last_check"] else "no check yet"
    chain = "valid" if view["audit_valid"] else "not valid"
    notice_html = f'<p class="notice">{_e(notice)}</p>' if notice else ""
    if view["vault_exists"]:
        vault_lead = (
            "The vault already exists. Type the passphrase to unlock it. "
            "Typing is hidden. It is not saved."
        )
        vault_button = "Unlock vault"
    else:
        vault_lead = (
            "Create the vault. Type the passphrase twice. "
            "It must be at least 12 characters. Typing is hidden. "
            "It is not saved."
        )
        vault_button = "Create vault"
    autostart = "on" if view.get("autostart") else "off"
    autostart_action = "disable" if view.get("autostart") else "enable"
    autostart_label = "Turn off login start" if view.get("autostart") else "Turn on login start"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>WRAITH</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<header>
<h1>WRAITH</h1>
<p>Private dashboard for {_e(view["owner"])}. This page is only on this computer.</p>
</header>
{notice_html}
<section>
<h2>Status</h2>
<p class="{status_class}">Monitor: {_e(running)}</p>
<p>Last check: {_e(last)}</p>
<p class="note">Data directory: {_e(view["home"])}</p>
<form class="inline" method="post" action="/monitor/start"><button type="submit">Start monitor</button></form>
<form class="inline" method="post" action="/monitor/stop"><button type="submit">Stop monitor</button></form>
<p><a href="/">Refresh</a></p>
</section>
<section>
<h2>Checks</h2>
<p class="note">A check runs only when every permission it needs has been granted.</p>
<ul>
{_checks(view["checks"])}
</ul>
</section>
<section>
<h2>Findings</h2>
{_findings(view["findings"])}
</section>
<section>
<h2>Vault</h2>
<p>{vault_lead}</p>
<form method="post" action="/vault" autocomplete="off">
<label>Passphrase <input type="password" name="passphrase" autocomplete="new-password"></label>
<label>Confirm <input type="password" name="confirm" autocomplete="new-password"></label>
<button type="submit">{vault_button}</button>
</form>
</section>
<section>
<h2>Audit log</h2>
<p>Chain: {_e(chain)}. {_e(view["audit_detail"])}</p>
<p class="note">Head: {_e(view["audit_head"])}</p>
{_events(view["events"])}
</section>
<section>
<h2>Start at login</h2>
<p>Login start is {_e(autostart)}. It stays off until you turn it on. Windows starts it with pythonw so no console window opens.</p>
<form method="post" action="/autostart">
<input type="hidden" name="action" value="{autostart_action}">
<button type="submit">{autostart_label}</button>
</form>
</section>
</body>
</html>
"""


def _checks(checks: list[dict]) -> str:
    lines = []
    for check in checks:
        if check["granted"]:
            state = "granted"
        else:
            missing = ", ".join(check["missing"])
            state = f"not granted (missing {missing})"
        lines.append(f"<li>{_e(check['name'])}: {_e(state)}</li>")
    return "\n".join(lines)


def _findings(findings: list[dict]) -> str:
    if not findings:
        return "<p>No findings yet.</p>"
    rows = [
        "<tr><th>When</th><th>Severity</th><th>Disposition</th><th>Title</th><th>Source</th></tr>"
    ]
    for row in findings:
        kind = "alert" if row["severity"] in {"high", "critical"} else "ok"
        rows.append(
            f'<tr class="{kind}">'
            f"<td>{_e(row['created_at'])}</td>"
            f"<td>{_e(row['severity'])}</td>"
            f"<td>{_e(row['disposition'])}</td>"
            f"<td>{_e(row['title'])}</td>"
            f"<td>{_e(row['source'])}</td>"
            "</tr>"
        )
    return "<table>\n" + "\n".join(rows) + "\n</table>"


def _events(events: list[dict]) -> str:
    if not events:
        return "<p>No audit events.</p>"
    rows = ["<tr><th>When</th><th>Action</th><th>Actor</th><th>Target</th><th>Detail</th></tr>"]
    for row in events:
        detail = str(row["detail"])
        if len(detail) > 180:
            detail = detail[:177] + "..."
        rows.append(
            "<tr>"
            f"<td>{_e(row['ts'])}</td>"
            f"<td>{_e(row['action'])}</td>"
            f"<td>{_e(row['actor'])}</td>"
            f"<td>{_e(row['target'])}</td>"
            f"<td>{_e(detail)}</td>"
            "</tr>"
        )
    return "<table>\n" + "\n".join(rows) + "\n</table>"
