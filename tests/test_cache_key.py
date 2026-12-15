"""One component, one stored answer: the shape of the request (version field, generic purl) must not make a second row."""
import ingest.api as A
import ingest.match_cache as C

RPM = "pkg:rpm/redhat/flask@0.12.2-4.el8?arch=noarch&epoch=1&distro=redhat-8"
NPM = "pkg:npm/lodash@4.17.15"
CPE = "cpe:2.3:a:python:python:3.12.3:*:*:*:*:*:*:*"
CPE_NOVER = "cpe:2.3:a:microsoft:sql_server:*:*:*:*:*:*:*:*"


def _key(component):
    ident, ver, context = A._asked(component)
    return C.make_key(ident, ver, *context)


def test_purl_version_field_equal_or_empty_is_one_question():
    assert _key({"purl": NPM}) == _key({"purl": NPM, "version": "4.17.15"})


def test_purl_version_field_that_differs_is_another_question():
    assert _key({"purl": NPM}) != _key({"purl": NPM, "version": "4.17.21"})


def test_rpm_epoch_in_the_field_is_the_same_question_as_the_qualifier():
    assert _key({"purl": RPM}) == _key({"purl": RPM, "version": "1:0.12.2-4.el8"})


def test_cpe_version_field_equal_or_empty_is_one_question():
    assert _key({"cpe": CPE}) == _key({"cpe": CPE, "version": "3.12.3"})


def test_cpe_without_version_keeps_the_field():
    """SQL Server and others carry the build only in the field: it stays part of the question."""
    assert _key({"cpe": CPE_NOVER}) != _key({"cpe": CPE_NOVER, "version": "16.0.1000.6"})
    assert _key({"cpe": CPE_NOVER, "version": "15.0.2000.5"}) != _key({"cpe": CPE_NOVER, "version": "16.0.1000.6"})


def test_generic_purl_next_to_a_cpe_is_no_context():
    assert _key({"cpe": CPE}) == _key({"purl": "pkg:generic/python@3.12.3", "cpe": CPE, "version": "3.12.3"})


def test_generic_purl_alone_is_the_identifier():
    assert _key({"purl": "pkg:generic/python@3.12.3"}) != _key({"purl": "pkg:generic/python@3.12.4"})


def test_a_real_purl_next_to_a_cpe_stays_context():
    assert _key({"purl": NPM}) != _key({"purl": NPM, "cpe": "cpe:2.3:a:lodash:lodash:4.17.15:*:*:*:*:*:*:*"})
    assert _key({"purl": NPM, "cpe": "cpe:2.3:a:lodash:lodash:4.17.15:*:*:*:*:*:*:*"}) != \
        _key({"purl": NPM, "cpe": "cpe:2.3:a:lodash_project:lodash:4.17.15:*:*:*:*:*:*:*"})


def test_two_shapes_of_one_component_share_one_stored_answer(monkeypatch):
    stored = {}
    monkeypatch.setattr(C, "enabled", lambda: True)
    monkeypatch.setattr(C, "mget", lambda keys, flag=True: [stored.get(k) for k in keys])
    monkeypatch.setattr(C, "mset", lambda items, computed_with=None: stored.update({k: v[1] for k, v in items.items()}))
    monkeypatch.setattr(C, "data_version_or_none", lambda: "v1")
    computed = []

    def compute(components, host=None, positions=None):
        computed.extend(components)
        positions.extend(range(len(components)))
        return [{"component": c["purl"], "version": c.get("version") or "", "status": "compliant", "cves": []} for c in components]

    first = A._bulk_match_cached([{"purl": NPM, "version": "4.17.15"}], compute=compute)
    second = A._bulk_match_cached([{"purl": NPM}], compute=compute)
    assert len(computed) == 1 and len(stored) == 1
    assert first[0]["version"] == "4.17.15" and second[0]["version"] == ""   # each caller gets its own echo


def test_placeholder_instead_of_a_cpe_is_no_cpe():
    """The backend sends the text BsonNull for a missing cpe; it must not make a second stored answer."""
    assert _key({"purl": NPM}) == _key({"purl": NPM, "cpe": "BsonNull"})
    assert _key({"purl": NPM}) == _key({"purl": NPM, "cpe": "BsonNull", "version": "4.17.15"})
    assert _key({"cpe": CPE}) == _key({"purl": "BsonNull", "cpe": CPE})


import datetime  # noqa: E402

D = datetime.date


def test_rekey_keeps_one_row_per_component_and_the_latest_asked_day():
    rows = [("old1", "n1", D(2026, 12, 14)), ("old2", "n1", D(2026, 12, 15)), ("n2", "n2", D(2026, 12, 15))]
    delete, keep = C._rekey_plan(rows)
    assert delete == ["old2"]
    assert sorted(keep) == [("n2", "n2", D(2026, 12, 15)), ("old1", "n1", D(2026, 12, 15))]


def test_rekey_prefers_the_row_that_already_has_the_new_key():
    rows = [("old", "n", D(2026, 12, 14)), ("n", "n", D(2026, 12, 13))]
    delete, keep = C._rekey_plan(rows)
    assert delete == ["old"] and keep == [("n", "n", D(2026, 12, 14))]


def test_rekey_leaves_a_row_that_is_already_right():
    assert C._rekey_plan([("k", "k", D(2026, 12, 15))]) == ([], [("k", "k", D(2026, 12, 15))])
