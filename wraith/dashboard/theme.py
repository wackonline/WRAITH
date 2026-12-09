"""Amber BIOS colors for the dashboard. Tk and the browser stylesheet both use these.

Five colors only. Red is reserved for a real failure, an armed switch, or an
active lockdown. Disarmed and dry-run stay amber.
"""

from __future__ import annotations

BG = "#0A0700"
AMBER = "#FFB000"
DIM = "#B37A00"
FAINT = "#5C3F00"
RED = "#C8102E"

# Names the window and the stylesheet already use. They point at the palette.
TEXT = AMBER
MUTED = DIM
GREEN = AMBER
GREEN_BRIGHT = AMBER
VIOLET = AMBER
VIOLET_BRIGHT = AMBER
ALERT = RED
BORDER = AMBER
FIELD = BG
BUTTON = BG
NOTICE = DIM

FONT_FAMILY = "Consolas"
FONT_FALLBACK = "Courier New"

# The Tk window refreshes on this interval. Do not poll faster.
REFRESH_MS = 5000


def choose_family(available) -> str:
    """Consolas on Windows, otherwise Courier New."""
    have = {str(name).casefold() for name in available}
    if FONT_FAMILY.casefold() in have:
        return FONT_FAMILY
    return FONT_FALLBACK


def css_text() -> str:
    """Browser stylesheet. No animation, so an idle page does not repaint."""
    return f"""\
body {{
  font-family: {FONT_FAMILY}, "{FONT_FALLBACK}", monospace;
  margin: 1.5rem auto;
  max-width: 52rem;
  color: {TEXT};
  background: {BG};
  line-height: 1.45;
}}
a {{ color: {AMBER}; }}
header p, .note {{ color: {DIM}; }}
.notice {{ color: {DIM}; margin: 0.6rem 0; }}
.ok {{ color: {AMBER}; }}
.alert {{ color: {RED}; }}
section {{ margin-top: 1.75rem; }}
h1, h2 {{
  font-weight: 600;
  margin-bottom: 0.4rem;
  color: {AMBER};
}}
button {{
  font: inherit;
  color: {AMBER};
  background: {BG};
  border: 1px solid {AMBER};
  border-radius: 0;
  padding: 0.35rem 0.75rem;
}}
button:hover, button:focus {{
  color: {AMBER};
  border-color: {AMBER};
  outline: 1px solid {FAINT};
}}
input[type="password"] {{
  font: inherit;
  color: {AMBER};
  background: {BG};
  border: 1px solid {AMBER};
  border-radius: 0;
  padding: 0.25rem 0.4rem;
}}
label {{ display: block; margin: 0.45rem 0; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{
  text-align: left;
  padding: 0.35rem 0.7rem 0.35rem 0;
  vertical-align: top;
}}
th {{
  color: {AMBER};
  border-bottom: 1px solid {FAINT};
}}
td {{
  color: {AMBER};
  border-bottom: 1px solid {FAINT};
}}
tr.alert td {{ color: {RED}; }}
form.inline {{ display: inline; margin-right: 0.4rem; }}
"""
