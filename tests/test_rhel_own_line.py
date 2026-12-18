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


# Oracle files its own fixes under the major stream; the minor line is only in the fix version. These are the
# shapes of the real table: inherited Red Hat rows carry source "oracle" too.
def _ora(release, fixed, source="oracle"):
    return ("CVE-1", source, release, None, fixed, None, "rpm", "fixed", None, None)


INHERITED = [_ora("el9_6", "1.0.9-7.el9_6.3", "redhat"), _ora("el9_6", "1.0.9-7.el9_6.3")]


def _oracle(rows, monkeypatch, version="1.0.9-7.el9_6.3"):
    monkeypatch.setattr(m, "_RHEL_ASSUME_LATEST_MINOR", True)
    return m.match(_Conn(rows), f"pkg:rpm/ol/brotli@{version}?distro=ol-9.6")


def test_red_hats_build_counts_for_oracles_rebuild_of_it(monkeypatch):
    # apr-util: Oracle only publishes 6.0.1, its changelog adds "Rebuild bumping release" to Red Hat's fix
    assert "CVE-1" not in _oracle(INHERITED + [_ora("el9", "1.0.9-7.0.1.el9_6.3")], monkeypatch)


def test_a_later_oracle_build_of_the_same_line_stays_open(monkeypatch):
    for version, fix in (("1.0.9-7.el9_6.3", "1.0.9-7.0.1.el9_6.5"), ("1.0.9-7.0.1.el9_6.3", "1.0.9-7.0.2.el9_6.3")):
        assert [h[2] for h in _oracle(INHERITED + [_ora("el9", fix)], monkeypatch, version)["CVE-1"]] == [fix]


def test_one_reached_oracle_build_of_several_is_enough(monkeypatch):
    rows = INHERITED + [_ora("el9", "1.0.9-7.0.1.el9_6.3"), _ora("el9", "1.0.9-7.0.3.el9_6.5")]
    assert "CVE-1" not in _oracle(rows, monkeypatch, "1.0.9-7.0.1.el9_6.3")


def test_an_oracle_build_of_an_earlier_line_counts(monkeypatch):
    rows = INHERITED + [_ora("el9", "1.0.9-6.0.1.el9_4.2"), _ora("el9", "1.0.9-7.0.3.el9_6.5")]
    assert "CVE-1" not in _oracle(rows, monkeypatch, "1.0.9-7.0.1.el9_6.3")


def test_a_fix_without_minor_line_is_a_later_release_and_settled(monkeypatch):
    for source in ("redhat", "oracle"):
        assert "CVE-1" not in _oracle(INHERITED + [_ora("el9", "1.0.9-12.el9", source)], monkeypatch)


def test_a_rule_of_a_person_is_not_settled_away(monkeypatch):
    monkeypatch.setattr(m, "_curate", lambda cid, ctx, cur: {**ctx, "status": "affected"}
                        if ctx["release"] == "el9" else ctx)
    opened = ("CVE-1", "redhat", "el9", None, None, None, "rpm", "under_investigation", None, None)
    assert _oracle(INHERITED + [opened], monkeypatch)["CVE-1"][0][1] == "affected"


def test_oracle_own_fix_of_another_line_is_settled(monkeypatch):
    own = _ora("el9", "1.0.9-10.0.1.el9_8.1")
    assert "CVE-1" not in _oracle(INHERITED + [own], monkeypatch)


class _Spy(_Conn):
    """Remembers the release scope the matcher put into its query."""

    def __init__(self):
        super().__init__([])
        self.sql = []

    def cursor(self):
        spy = self

        class Cur(_Cur):
            def execute(self, sql, params=()):
                spy.sql.append((sql, params))

        return Cur([])


def _scope(monkeypatch, default, host):
    monkeypatch.setattr(m, "_RHEL_ASSUME_LATEST_MINOR", default)
    spy = _Spy()
    m.match(spy, "pkg:rpm/redhat/brotli@1.0.9-7.el9_6.3?distro=redhat-9.6", host=host)
    return next(sql for sql, _ in spy.sql if "FROM affected" in sql)


WHOLE_MAJOR, OWN_LINES = "split_part(release", "release = ANY"


def test_request_flag_keeps_the_own_line_when_the_service_floats(monkeypatch):
    assert OWN_LINES in _scope(monkeypatch, True, {"rhel_assume_latest_minor": False})


def test_request_flag_floats_when_the_service_is_strict(monkeypatch):
    assert WHOLE_MAJOR in _scope(monkeypatch, False, {"rhel_assume_latest_minor": True})


def test_without_the_flag_the_service_default_decides(monkeypatch):
    assert WHOLE_MAJOR in _scope(monkeypatch, True, None)
    assert OWN_LINES in _scope(monkeypatch, False, {})


def test_flag_that_is_not_a_boolean_is_ignored(monkeypatch):
    assert WHOLE_MAJOR in _scope(monkeypatch, True, {"rhel_assume_latest_minor": "false"})
    assert OWN_LINES in _scope(monkeypatch, False, {"rhel_assume_latest_minor": 1})


class _Routed:
    """Answers the own-scope query and the query for the other minor lines of the major with different rows."""

    def __init__(self, own, other):
        self.own, self.other, self.last = own, other, None

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=()):
        self.last = self.other if "NOT (release" in sql else self.own

    def fetchall(self):
        return self.last


def _own_scope(own, other, monkeypatch, host=None):
    monkeypatch.setattr(m, "_RHEL_ASSUME_LATEST_MINOR", False)
    return m.match(_Routed(own, other), "pkg:rpm/redhat/kernel-core@5.14.0-687.64.1.el9_8?distro=redhat-9.8", host=host)


NINE_NINE = [_row("el9_9", "5.14.0-741.37.1.el9_9")]


def test_cve_with_only_a_higher_minor_fix_stays_open_without_a_fix(monkeypatch):
    findings = _own_scope([], NINE_NINE, monkeypatch)
    assert findings == {"CVE-1": [("redhat", "affected", None, None, "rpm")]}


def test_explicit_statement_for_the_own_scope_keeps_the_cve_out(monkeypatch):
    own = [("CVE-1", "redhat", "el9", None, None, None, "rpm", "not_affected", None, None)]
    assert _own_scope(own, NINE_NINE, monkeypatch) == {}


def test_fix_on_a_lower_minor_line_is_no_statement_about_the_host(monkeypatch):
    assert _own_scope([], [_row("el9_6", "5.14.0-570.135.1.el9_6")], monkeypatch) == {}


def test_floating_mode_does_not_add_the_open_row(monkeypatch):
    monkeypatch.setattr(m, "_RHEL_ASSUME_LATEST_MINOR", False)
    found = m.match(_Routed([], NINE_NINE), "pkg:rpm/redhat/kernel-core@5.14.0-687.64.1.el9_8?distro=redhat-9.8",
                    host={"rhel_assume_latest_minor": True})
    assert found == {}      # the rows of the whole major come from the one query; the fake gives none for it
