"""The AppStream module stream of the host comes from the `rpmmod` qualifier, which glance writes percent-encoded."""
import ingest.match as m

ENCODED = "php%3A7.4%3A8100020261119125714%3Af7998665"
PLAIN = "php:7.4:8100020261119125714:f7998665"
FIX_74 = "7.4.33-8.module+el8.10.0+25117+30337cca"
FIX_82 = "8.2.35-1.module+el8.10.0+25110+f67151d2"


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


def _row(fixed, stream):
    return ("CVE-1", "redhat", "el8", None, fixed, None, "rpm", "fixed", None, stream)


ROWS = [_row(FIX_74, "php:7.4"), _row(FIX_82, "php:8.2")]


def _purl(release, rpmmod):
    return (f"pkg:rpm/redhat/php-fpm@{release}?arch=x86_64&rpmmod={rpmmod}&distro=redhat-8.10&upstream=php")


def _match(release, rpmmod):
    return m.match(_Conn(ROWS), _purl(release, rpmmod))


def test_qualifier_values_are_decoded():
    assert m.parse_purl(_purl("7.4.33-9.module%2Bel8.10.0%2B25371%2B681fa571", ENCODED))[3]["rpmmod"] == PLAIN


def test_host_stream_is_read_from_the_encoded_qualifier():
    assert m._mod_stream(m.parse_purl(_purl("7.4.33-9", ENCODED))[3]["rpmmod"]) == "php:7.4"


def test_build_above_the_fix_of_its_own_stream_is_patched():
    # php:7.4 fixed in -8, the host has -9: the php:8.2 fix is a foreign stream and must not flag it
    assert _match("7.4.33-9.module+el8.10.0+25371+681fa571", ENCODED) == {}


def test_build_below_the_fix_of_its_own_stream_gets_the_fix_of_that_stream():
    findings = _match("7.4.33-7.module+el8.10.0+25000+aaaaaaaa", ENCODED)
    assert [hit[2] for hit in findings["CVE-1"]] == [FIX_74]


def test_encoded_and_plain_qualifier_give_the_same_answer():
    for release in ("7.4.33-9.module+el8.10.0+25371+681fa571", "7.4.33-7.module+el8.10.0+25000+aaaaaaaa"):
        assert _match(release, ENCODED) == _match(release, PLAIN)


def test_host_without_a_module_qualifier_is_not_filtered():
    findings = m.match(_Conn(ROWS), "pkg:rpm/redhat/php-fpm@7.4.33-9.module%2Bel8.10.0%2B25371%2B681fa571?arch=x86_64&distro=redhat-8.10&upstream=php")
    assert "CVE-1" in findings
