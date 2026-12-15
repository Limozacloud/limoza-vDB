"""The stored /match answers: what is kept of a component, and when an answer counts as current."""
import ingest.api as A
import ingest.match_cache as C


def test_key_is_identifier_and_version():
    assert C.make_key("pkg:npm/a", "1") != C.make_key("pkg:npm/a", "2")
    assert C.make_key("pkg:npm/a", "1") != C.make_key("pkg:npm/a1", "")


def test_matcher_version_follows_the_switch(monkeypatch):
    monkeypatch.setitem(C._code, "v", "")
    monkeypatch.setenv("MATCH_RHEL_ASSUME_LATEST_MINOR", "true")
    on = C._matcher_version()
    monkeypatch.setitem(C._code, "v", "")
    monkeypatch.setenv("MATCH_RHEL_ASSUME_LATEST_MINOR", "false")
    assert C._matcher_version() != on


def _store(monkeypatch, known):
    kept, asked = {}, []
    monkeypatch.setattr(C, "enabled", lambda: True)
    monkeypatch.setattr(C, "mget", lambda keys, flag=True: asked.append(flag) or [known.get(k) for k in keys])
    monkeypatch.setattr(C, "mset", lambda items, computed_with=None: kept.update(items))
    monkeypatch.setattr(C, "data_version_or_none", lambda: "v1")
    return kept, asked


def _compute(rows):
    def run(components, host=None, positions=None):
        out = []
        for i, c in enumerate(components):
            for row in rows.get(c.get("purl") or c.get("cpe"), []):
                out.append(row)
                positions.append(i)
        return out
    return run


def test_package_and_vendor_of_a_component():
    rpm = {"purl": "pkg:rpm/redhat/gnutls-c%2B%2B@3.6.16-4.el8?arch=x86_64&distro=redhat-8.6&vendor=LSI%20Corporation"}
    assert C._package_vendor(rpm) == ("gnutls-c++", "LSI Corporation")
    assert C._package_vendor({"purl": "pkg:rpm/sles/openssl@1.1.1?arch=x86_64"}) == ("openssl", None)
    assert C._package_vendor({"purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}) == \
        ("org.apache.logging.log4j/log4j-core", None)
    assert C._package_vendor({"purl": "pkg:npm/%40angular/core@1.0"}) == ("@angular/core", None)
    generic = {"purl": "pkg:generic/x@1", "cpe": "cpe:2.3:a:apache:http_server:2.4.62:*:*:*:*:*:*:*"}
    assert C._package_vendor(generic) == ("apache:http_server", None)


def test_a_single_answer_is_stored_with_its_component(monkeypatch):
    kept, _ = _store(monkeypatch, {})
    comps = [{"purl": "pkg:npm/a", "version": "1"}, {"purl": "pkg:npm/b", "version": "1"},
             {"purl": "pkg:npm/c", "version": "1"}, {"purl": "pkg:npm/d", "version": "1", "release": "9"}]
    rows = {"pkg:npm/a": [{"status": "vulnerable"}], "pkg:npm/b": [{"status": "unknown"}],
            "pkg:npm/c": [{"status": "compliant"}, {"status": "compliant"}], "pkg:npm/d": [{"status": "compliant"}]}
    positions = []
    out = A._bulk_match_cached(comps, positions=positions, compute=_compute(rows))
    assert len(out) == 5 and positions == [0, 1, 2, 2, 3]
    assert kept == {C.make_key("pkg:npm/a", "1"): (comps[0], {"status": "vulnerable"}),
                    C.make_key("pkg:npm/b", "1"): (comps[1], {"status": "unknown"})}


def test_a_stored_answer_is_not_computed_again(monkeypatch):
    key = C.make_key("pkg:npm/a", "1")
    kept, asked = _store(monkeypatch, {key: {"status": "compliant", "from": "store"}})
    comps = [{"purl": "pkg:npm/a", "version": "1"}, {"purl": "pkg:npm/b", "version": "1"}]
    out = A._bulk_match_cached(comps, compute=_compute({"pkg:npm/b": [{"status": "vulnerable"}]}), asked=False)
    assert out == [{"status": "compliant", "from": "store"}, {"status": "vulnerable"}]
    assert list(kept) == [C.make_key("pkg:npm/b", "1")] and asked == [False]


def test_a_request_with_host_bypasses_the_store(monkeypatch):
    kept, asked = _store(monkeypatch, {})
    A._bulk_match_cached([{"purl": "pkg:npm/a", "version": "1"}], host={"x": "1"},
                         compute=_compute({"pkg:npm/a": [{"status": "vulnerable"}]}), positions=[])
    assert kept == {} and asked == []
