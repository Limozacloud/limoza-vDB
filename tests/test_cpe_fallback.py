from ingest.affected import COLS, cpe_norm
from ingest.affected.sources import cvelistv5

CPE = "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*"

# CNA entry as the Node.js CNA writes it: product by name, no `cpes`
NODE = {"vendor": "nodejs", "product": "node", "defaultStatus": "unaffected",
        "versions": [{"version": "26.0.0", "lessThan": "26.15.1", "versionType": "semver", "status": "affected"}]}


def _record(affected, cid="CVE-2026-1"):
    return {"cveMetadata": {"cveId": cid, "state": "PUBLISHED"}, "containers": {"cna": {"affected": affected}}}


def _rows(monkeypatch, record, covered=frozenset(), known=True):
    monkeypatch.setattr(cpe_norm, "canonical", lambda cpe: (cpe if known else None,))
    monkeypatch.setattr(cvelistv5, "_FALLBACK", {"nodejs/node": {"mode": "fallback", "cpes": [CPE]},
                                                 "acme/none": {"mode": "fallback", "cpes": []},
                                                 "acme/always": {"mode": "always", "cpes": [CPE]}})
    return [dict(zip(COLS, r)) for r in cvelistv5._file_rows(record, covered)]


def test_name_only_record_gets_the_fallback_cpe(monkeypatch):
    rows = _rows(monkeypatch, _record([NODE]))
    assert [(r["coord"], r["cpe23"], r["introduced"], r["fixed"], r["version_scheme"]) for r in rows] == \
        [("cpe", CPE, "26.0.0", "26.15.1", "semver")]
    assert all(r["source"] == "cvelistv5" and r["origin"] == "cvelistv5" for r in rows)


def test_fallback_is_silent_once_another_source_describes_the_cve(monkeypatch):
    assert _rows(monkeypatch, _record([NODE]), covered={"CVE-2026-1"}) == []


def test_always_mode_also_applies_next_to_another_source(monkeypatch):
    acme = dict(NODE, vendor="acme", product="always")
    rows = _rows(monkeypatch, _record([acme]), covered={"CVE-2026-1"})
    assert [(r["cpe23"], r["fixed"]) for r in rows] == [(CPE, "26.15.1")]


def test_own_cpes_win_over_the_fallback(monkeypatch):
    own = dict(NODE, cpes=["cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", "cpe:2.3:a:other:node:*:*:*:*:*:*:*:*"])
    assert {r["cpe23"] for r in _rows(monkeypatch, _record([own]))} == set(own["cpes"])


def test_unknown_product_and_cpe_outside_the_nvd_dictionary_give_nothing(monkeypatch):
    other = dict(NODE, vendor="acme", product="none")
    assert _rows(monkeypatch, _record([other])) == []
    assert _rows(monkeypatch, _record([NODE]), known=False) == []


def test_shipped_table_is_valid():
    cvelistv5._FALLBACK = None
    table = cvelistv5._fallback_table()
    assert "nodejs/node" in table
    assert {"python software foundation/cpython", "jetbrains/pycharm", "apache software foundation/apache http server"} <= set(table)
    for key, e in table.items():
        cpes = e["cpes"]
        assert key == key.lower() and key.count("/") == 1 and e["mode"] in ("fallback", "always")
        assert cpes and all(c.startswith("cpe:2.3:") and len(c.split(":")) == 13 for c in cpes)
