"""The stored answers must be right: full key, data version of the computation, no errors, visible failures."""
import logging

import ingest.api as A
import ingest.match_cache as C
import ingest.match_pool as P
from ingest.affected.sources import cvelistv5


def _store(monkeypatch):
    store = {}
    monkeypatch.setattr(C, "enabled", lambda: True)
    monkeypatch.setattr(C, "data_version_or_none", lambda: "v1")
    monkeypatch.setattr(C, "mget", lambda keys, asked=True: [store.get(k) for k in keys])
    monkeypatch.setattr(C, "mset", lambda items, computed_with=None: store.update({k: v[1] for k, v in items.items()}))
    return store


def _compute(components, host=None, positions=None):
    positions.extend(range(len(components)))
    return [{"status": "vulnerable" if c.get("cpe") else "compliant", **c.get("result", {})} for c in components]


def test_a_cpe_next_to_a_purl_is_the_same_answer(monkeypatch):
    _store(monkeypatch)
    plain = {"purl": "pkg:maven/a/b@1.0"}
    with_cpe = {**plain, "cpe": "cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*"}
    assert A._bulk_match_cached([plain], compute=_compute)[0]["status"] == "compliant"
    assert A._bulk_match_cached([with_cpe], compute=_compute)[0]["status"] == "compliant"   # asked by the purl


def test_an_answer_with_an_error_is_not_stored(monkeypatch):
    store = _store(monkeypatch)
    A._bulk_match_cached([{"purl": "pkg:npm/a", "result": {"status": "unknown", "error": "boom"}}], compute=_compute)
    assert store == {}


class _Never:
    def __getattr__(self, name):
        raise AssertionError("must not be written")


def test_answers_of_outdated_data_are_dropped(monkeypatch):
    monkeypatch.setattr(C, "data_version", lambda fresh=False: "v2")
    monkeypatch.setattr(C, "get_conn", _Never)
    C.mset({"k": ({"purl": "pkg:npm/a"}, {"status": "compliant"})}, "v1")


def test_a_broken_store_is_logged(monkeypatch, caplog):
    def fail():
        raise OSError("down")

    monkeypatch.setattr(C, "data_version", lambda fresh=False: "v1")
    monkeypatch.setattr(C, "get_conn", fail)
    with caplog.at_level(logging.WARNING, logger="vdb.match"):
        monkeypatch.setattr(logging.getLogger("vdb.match"), "propagate", True)
        assert C.mget(["k"]) == [None]
        C.mset({"k": ({"purl": "pkg:npm/a"}, {"status": "compliant"})}, "v1")
    assert "read failed: OSError" in caplog.text and "write failed: OSError" in caplog.text


def test_a_cve_without_any_data_is_unknown_not_unaffected():
    entry = {"status": "compliant", "cves": []}
    assert A._cve_state("CVE-1", entry, has_data=False)["status"] == "unknown"
    assert A._cve_state("CVE-1", entry, has_data=True)["status"] == "not_affected"


def test_cna_and_or_negated_blocks_are_not_read(monkeypatch):
    monkeypatch.setattr(cvelistv5, "_norm_cpe", lambda cpe: cpe)
    product = {"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
                             "versionEndExcluding": "2.0"}]}
    platform = {"cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:x:os:-:*:*:*:*:*:*:*"}]}

    def rows(block):
        return len(list(cvelistv5._cpe_applicability_rows("CVE-1", {"cpeApplicability": [block]}, set())))

    assert rows({"nodes": [product]}) == 1
    assert rows({"operator": "AND", "nodes": [product]}) == 1
    assert rows({"operator": "AND", "nodes": [product, platform]}) == 0
    assert rows({"negate": True, "nodes": [product]}) == 0


def test_identical_components_are_matched_once_across_chunks(monkeypatch):
    seen = []

    def inner(components, kwargs, gone=None, positions=None):
        seen.extend(components)
        positions.extend(range(len(components)))
        return [{"component": c["purl"]} for c in components], len(components)

    monkeypatch.setattr(P, "_run", inner)
    comps = [{"purl": "a"}, {"purl": "b"}] * 50
    positions = []
    rows, done = P.run(comps, {}, positions=positions)
    assert len(seen) == 2 and done == 100 and positions == list(range(100))
    assert [r["component"] for r in rows] == ["a", "b"] * 50


def test_nothing_is_stored_without_a_start_version(monkeypatch):
    monkeypatch.setattr(C, "data_version", lambda fresh=False: "v1")
    monkeypatch.setattr(C, "get_conn", _Never)
    C.mset({"k": ({"purl": "pkg:npm/a"}, {"status": "compliant"})}, None)


class _Epoch:
    def __init__(self, n):
        self.n = n

    def execute(self, *a):
        pass

    def fetchone(self):
        return (self.n,)


def test_a_change_of_another_process_is_noticed(monkeypatch):
    monkeypatch.setitem(C._dv, "epoch", 7)
    assert not C._changed_elsewhere(_Epoch(7)) and C._changed_elsewhere(_Epoch(8))


def test_parallel_matching_ignores_paths_the_answer_does_not_depend_on(monkeypatch):
    seen = []

    def inner(components, kwargs, gone=None, positions=None):
        seen.extend(components)
        positions.extend(range(len(components)))
        return [{}] * len(components), len(components)

    monkeypatch.setattr(P, "_run", inner)
    rows, _ = P.run([{"purl": "pkg:npm/a", "version": "1", "path": f"/srv/{i}"} for i in range(100)], {})
    assert len(seen) == 1 and len(rows) == 100
    seen.clear()
    P.run([{"purl": "pkg:npm/a", "version": "1"}, {"purl": "pkg:npm/a", "version": "1", "release": "9"}] * 30, {})
    assert len(seen) == 2


def test_an_exact_build_of_an_unknown_platform_is_unknown_not_patched(monkeypatch):
    import ingest.match as M

    def row(fixed, product):
        return ("microsoft", "4.8", fixed, None, "generic", "affected", "KB",
                {"state": "unknown", "unresolved": ["windows_product"], "source_data": {"windows_product": product}})

    rows = [row("4.8.4813.0", "windows_server_2019"), row("4.8.4900.0", "windows_11")]
    assert M._platform_unconfirmed("4.8.4813.0", rows, None, False, None, None)
    assert not M._platform_unconfirmed("4.8.4813.0", rows[:1], None, False, None, None)
    hotpatch = ("microsoft", None, "10.0.26100.1", None, "generic", "affected", "KB",
                {"state": "unknown", "unresolved": ["windows_edition_id"]})
    assert not M._platform_unconfirmed("10.0.26100.1", [hotpatch], None, False, None, None)
    state = A._cve_state("CVE-1", {"status": "compliant", "cves": [], "_patched": {"CVE-1": (None, None)}})
    assert state["status"] == "unknown"
