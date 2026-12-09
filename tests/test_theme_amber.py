"""The Tk window uses the five-color amber BIOS palette and no other hex."""

import re
from pathlib import Path

from wraith.dashboard.theme import AMBER, BG, DIM, FAINT, RED

ROOT = Path(__file__).resolve().parents[1]
_HEX = re.compile(r"#[0-9A-Fa-f]{3,8}")
_PALETTE = {"#0A0700", "#FFB000", "#B37A00", "#5C3F00", "#C8102E"}


def test_theme_defines_only_the_amber_palette():
    source = (ROOT / "wraith" / "dashboard" / "theme.py").read_text(encoding="utf-8")
    assert set(_HEX.findall(source)) == _PALETTE
    assert {BG, AMBER, DIM, FAINT, RED} == _PALETTE
    window = (ROOT / "wraith" / "dashboard" / "tkapp.py").read_text(encoding="utf-8")
    assert _HEX.findall(window) == []
