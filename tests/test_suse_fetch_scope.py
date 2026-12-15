"""The SUSE lookup asks only for the rows the matcher keeps."""
import ingest.match as M


class _Cur:
    def __init__(self, conn):
        self.conn, self.out = conn, []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=()):
        self.conn.calls.append((sql, params))
        if "RECURSIVE" in sql:
            self.out = [(lane,) for lane in self.conn.lanes.get(params[0], [])]
        else:
            self.out = self.conn.rows

    def fetchall(self):
        return self.out


class _Conn:
    def __init__(self, lanes, rows=()):
        self.lanes, self.rows, self.calls = lanes, list(rows), []

    def cursor(self):
        return _Cur(self)


PURL = "pkg:rpm/suse/libopenssl1_1@1.1.1l-150500.17.25.1?distro=sles-15.5&upstream=openssl"
LANES = ["sles15sp5", "sles15sp4", "sles_sap15sp5", "sle-module-basesystem15sp5", "sles12sp5", "sled15sp5",
         "suse-microos5.2", "sll9"]


def test_only_lanes_of_the_host_are_asked_for():
    conn = _Conn({"libopenssl1_1": LANES})
    M.match(conn, PURL, None, None, {})
    sql, params = conn.calls[-1]
    assert params[2] == ["sles15sp5", "sles15sp4", "sles_sap15sp5", "sle-module-basesystem15sp5"]   # family + major
    assert params[3] == ["sles15sp5", "sles_sap15sp5", "sle-module-basesystem15sp5"]               # own service pack
    assert params[4] == "%-150500.%"                                                              # host codestream
    assert len(conn.calls) == 2                                                                   # no source fallback


def test_source_is_asked_only_when_the_package_has_no_rows_at_all():
    foreign = _Conn({"libopenssl1_1": ["sles12sp5"], "openssl": LANES})      # rows exist, none for this host
    M.match(foreign, PURL, None, None, {})
    assert [c[1][0] for c in foreign.calls] == ["libopenssl1_1"]
    unknown = _Conn({"openssl": LANES})
    M.match(unknown, PURL, None, None, {})
    assert [c[1][0] for c in unknown.calls if "RECURSIVE" in c[0]] == ["libopenssl1_1", "openssl"]


def test_finding_and_patched_host():
    def row(cve, rel, fixed, status):
        return (cve, "suse", rel, "0", fixed, None, "rpm", status, None, None)

    rows = [row("CVE-1", "sles15sp5", "1.1.1l-150500.17.31.1", "fixed"), row("CVE-2", "sles15sp5", "1.1.1l-150500.17.20.1", "fixed")]
    found = M.match(_Conn({"libopenssl1_1": LANES}, rows), PURL, None, None, {})
    assert set(found) == {"CVE-1"}
