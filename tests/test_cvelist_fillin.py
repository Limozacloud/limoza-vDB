from ingest.affected import COLS, cpe_norm
from ingest.affected.sources import cvelistv5

CPE = "cpe:2.3:a:keichi:binary-parser:*:*:*:*:*:*:*:*"


def _record(affected, applicability=None, cid="CVE-2026-1"):
    cna = {"affected": affected}
    if applicability is not None:
        cna["cpeApplicability"] = applicability
    return {"cveMetadata": {"cveId": cid, "state": "PUBLISHED"}, "containers": {"cna": cna}}


NAME_ONLY = {"vendor": "keichi", "product": "binary-parser", "defaultStatus": "unaffected",
             "packageURL": "pkg:npm/binary-parser",
             "versions": [{"version": "0", "lessThan": "2.3.1", "versionType": "semver", "status": "affected"}]}
APPLICABILITY = [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
    {"vulnerable": True, "criteria": CPE, "versionEndExcluding": "2.3.1"}]}]}]


def _rows(monkeypatch, record, covered=frozenset(), known=True):
    monkeypatch.setattr(cpe_norm, "canonical", lambda cpe: (cpe if known else None,))
    return [dict(zip(COLS, r)) for r in cvelistv5._file_rows(record, covered)]


def test_package_url_and_cpe_applicability_fill_a_record_without_cpes(monkeypatch):
    rows = _rows(monkeypatch, _record([NAME_ONLY], APPLICABILITY))
    by = {r["coord"]: r for r in rows}
    assert set(by) == {"cpe", "purl"}
    assert (by["cpe"]["cpe23"], by["cpe"]["introduced"], by["cpe"]["fixed"]) == (CPE, "0", "2.3.1")
    assert (by["purl"]["purl"], by["purl"]["ecosystem"], by["purl"]["package"]) == ("pkg:npm/binary-parser", "npm", "binary-parser")
    assert (by["purl"]["introduced"], by["purl"]["fixed"], by["purl"]["version_scheme"]) == ("0", "2.3.1", "semver")
    assert all(r["source"] == "cvelistv5" and r["origin"] == "cvelistv5" for r in rows)


def test_package_url_alone_is_enough_when_the_cpe_is_not_in_the_nvd_dictionary(monkeypatch):
    rows = _rows(monkeypatch, _record([NAME_ONLY], APPLICABILITY), known=False)
    assert [r["coord"] for r in rows] == ["purl"]


def test_a_cve_a_generic_source_already_covers_gets_no_fill_in(monkeypatch):
    assert _rows(monkeypatch, _record([NAME_ONLY], APPLICABILITY), covered={"CVE-2026-1"}) == []


def test_cpes_field_still_wins_and_nothing_is_added_next_to_it(monkeypatch):
    with_cpes = dict(NAME_ONLY, cpes=[CPE])
    rows = _rows(monkeypatch, _record([with_cpes], APPLICABILITY))
    assert [r["coord"] for r in rows] == ["cpe"] and len(rows) == 1


def test_and_and_negated_nodes_are_not_read(monkeypatch):
    for node in ({"operator": "AND", "negate": False}, {"operator": "OR", "negate": True}):
        app = [{"nodes": [dict(node, cpeMatch=[{"vulnerable": True, "criteria": CPE, "versionEndExcluding": "2.3.1"}])]}]
        assert _rows(monkeypatch, _record([], app)) == []


def test_not_vulnerable_matches_and_versionless_criteria_are_skipped(monkeypatch):
    app = [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": False, "criteria": CPE, "versionEndExcluding": "2.3.1"},
        {"vulnerable": True, "criteria": CPE}]}]}]
    assert _rows(monkeypatch, _record([], app)) == []
