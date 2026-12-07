"""In-memory Sigma matcher (app/sigma_match.py) and the firing check built on it."""
from __future__ import annotations

import pytest

from app.sigma_match import rule_fires

EVENT = {
    "process_path": "C:\\Windows\\System32\\cmd.exe",
    "parent_process": "powershell.exe",
    "command_line": "cmd /c whoami && net user",
    "dst_port": 443,
    "src_ip": "10.0.0.5",
    "data": {"win": {"eventdata": {"targetFilename": "C:\\Temp\\a.exe"}}},
}
RULE = """title: t
status: test
logsource: {category: process_creation, product: windows}
detection:
%s
"""


@pytest.mark.parametrize("name,detection,fires", [
    ("endswith + contains|all", "  sel:\n    Image|endswith: '\\\\cmd.exe'\n    CommandLine|contains|all: [whoami, 'net user']\n  condition: sel", True),
    ("case-insensitive", "  sel:\n    ParentImage: POWERSHELL.EXE\n  condition: sel", True),
    ("negated", "  sel:\n    Image|endswith: cmd.exe\n  condition: not sel", False),
    ("1 of", "  sel_a:\n    Image|endswith: nope.exe\n  sel_b:\n    ParentImage: powershell.exe\n  condition: 1 of sel_*", True),
    ("all of", "  sel_a:\n    Image|endswith: nope.exe\n  sel_b:\n    ParentImage: powershell.exe\n  condition: all of sel_*", False),
    ("keyword", "  keywords:\n    - '*net user*'\n  condition: keywords", True),
    ("number", "  sel:\n    DestinationPort: 443\n  condition: sel", True),
    ("cidr", "  sel:\n    SourceIp|cidr: 10.0.0.0/8\n  condition: sel", True),
    ("regex", "  sel:\n    CommandLine|re: 'who.mi'\n  condition: sel", True),
    ("windash", "  sel:\n    CommandLine|windash|contains: ' -c '\n  condition: sel", True),
    ("nested Wazuh-style field", "  sel:\n    TargetFilename|endswith: '.exe'\n  condition: sel", True),
    ("value not present", "  sel:\n    CommandLine|contains: mimikatz\n  condition: sel", False),
])
def test_rule_shapes(name, detection, fires):
    result = rule_fires(RULE % detection, EVENT)
    assert result.error is None
    assert result.fired is fires, name


def test_unmapped_field_reported():
    result = rule_fires(RULE % "  sel:\n    RegistryKey: x\n  condition: sel", EVENT)
    assert not result.fired and result.unmapped_fields == ["RegistryKey"]


def test_malformed_rule_reports_error_instead_of_raising():
    result = rule_fires("title: x\ndetection: {condition: nope}", EVENT)
    assert not result.fired and result.error


def test_firing_check_matches_expected():
    from eval.sigma_firing import EXPECTED_FIRING, KNOWN_MISSES, run

    res = run()
    firing = {r["alert_id"] for r in res["rows"] if r["fires_on_source"]}
    assert firing == EXPECTED_FIRING
    assert all(r["why_not"] for r in res["rows"] if not r["fires_on_source"]), KNOWN_MISSES
    # Breaking a firing rule's meaning must silence it.
    for name in ("sigma_condition_negated", "sigma_values_invented"):
        m = res["mutants_silenced"][name]
        assert m["silenced"] == m["of_firing_rules"] > 0
