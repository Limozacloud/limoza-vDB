"""A RHEL build that reaches the fix of its own minor line is patched, even when newer minors are matched too."""
import ingest.match as m


class _Cur:
    def __init__(self, rows):
        self.rows = rows

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, *a):
        pass

    def fetchall(self):
        return self.rows


class _Conn:
    def __init__(self, rows):
        self.rows = rows

    def cursor(self):
        return _Cur(self.rows)


def _row(release, fixed):
    return ("CVE-1", "redhat", release, None, fixed, None, "rpm", "fixed", None, None)


ROWS = [_row("el9_6", "1.0.9-7.el9_6.3"), _row("el9_8", "1.0.9-10.el9_8.1")]


def _run(version, rows, monkeypatch):
    monkeypatch.setattr(m, "_RHEL_ASSUME_LATEST_MINOR", True)
    patched = {}
    findings = m.match(_Conn(rows), f"pkg:rpm/redhat/brotli@{version}?distro=redhat-9.6", patched=patched)
    return findings, patched


def test_own_line_fix_reached_is_patched(monkeypatch):
    findings, patched = _run("1.0.9-7.el9_6.3", ROWS, monkeypatch)
    assert "CVE-1" not in findings and patched["CVE-1"][0] == "1.0.9-7.el9_6.3"


def test_below_own_line_fix_is_vulnerable(monkeypatch):
    findings, _ = _run("1.0.9-7.el9_6.1", ROWS, monkeypatch)
    assert "CVE-1" in findings


def test_second_fix_on_own_line_not_reached_is_vulnerable(monkeypatch):
    findings, _ = _run("1.0.9-7.el9_6.3", ROWS + [_row("el9_6", "1.0.9-7.el9_6.5")], monkeypatch)
    assert "CVE-1" in findings


def test_no_fix_on_own_line_is_vulnerable(monkeypatch):
    findings, _ = _run("1.0.9-9.el9_7", ROWS, monkeypatch)
    assert "CVE-1" in findings


def test_a_reached_red_hat_fix_does_not_close_an_open_oracle_fix(monkeypatch):
    oracle = ("CVE-1", "oracle", "el9", None, "1.0.9-12.el9", None, "rpm", "fixed", None, None)
    rows = [_row("el9_6", "1.0.9-7.el9_6.3"), oracle]
    monkeypatch.setattr(m, "_RHEL_ASSUME_LATEST_MINOR", True)
    patched = {}
    findings = m.match(_Conn(rows), "pkg:rpm/ol/brotli@1.0.9-7.el9_6.3?distro=ol-9.6", patched=patched)
    assert [hit[0] for hit in findings["CVE-1"]] == ["oracle"]      # the open finding outranks `patched`
