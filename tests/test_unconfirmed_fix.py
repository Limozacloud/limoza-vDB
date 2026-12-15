"""A fix of unconfirmed applicability must not certify a component as patched."""
from ingest.match import _uncertified


def row(fixed, state, introduced="10.0"):
    return ("microsoft", introduced, fixed, None, "generic", "affected", "KB1", {"state": state, "source_data": {}})


HOTPATCH, STANDARD = "10.0.26100.33922", "10.0.26100.34034"
ROWS = [row(HOTPATCH, "unknown"), row(STANDARD, "applicable")]


def fixes(version, rows=ROWS):
    return [h[2] for h in _uncertified(version, rows, None, False, None, None)]


def test_hotpatch_threshold_does_not_clear_the_standard_fix():
    assert fixes("10.0.26100.34029") == [STANDARD]


def test_the_hotpatch_build_itself_is_patched():
    assert fixes(HOTPATCH) == []


def test_standard_fix_reached_is_patched():
    assert fixes(STANDARD) == []


def test_without_a_certain_row_every_fix_has_to_be_reached():
    rows = [row("4.7.3000.0", "unknown", "4.7"), row("4.7.4000.0", "unknown", "4.7")]
    assert fixes("4.7.3500.0", rows) == ["4.7.4000.0"]
    assert fixes("4.7.4000.0", rows) == []


def test_confirmed_rows_alone_are_left_to_the_normal_verdict():
    assert fixes("10.0.26100.1", [row(STANDARD, "applicable")]) == []
