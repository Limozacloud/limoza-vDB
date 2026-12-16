"""Findings of an adversarial review: shared answers, repository re-match, failed lookups, invalidation."""
import psycopg2
import pytest

import ingest.api as A
import ingest.match_pool as P
import ingest.run as R
from ingest import matcher_mapper


def test_components_without_identifier_are_never_merged(monkeypatch):
    seen = []

    def inner(components, kwargs, gone=None, positions=None):
        seen.extend(components)
        positions.extend(range(len(components)))
        return [{"name": c["name"]} for c in components], len(components)

    monkeypatch.setattr(P, "_run", inner)
    comps = [{"name": "a.dll", "version": "1"}, {"name": "curl.exe", "version": "1"}, {"name": "a.dll", "version": "1"}]
    rows, _ = P.run(comps, {})
    assert len(seen) == 2 and [r["name"] for r in rows] == ["a.dll", "curl.exe", "a.dll"]


class _Conn:
    def close(self):
        pass

    def rollback(self):
        pass


class _Map:
    identity, version, mode, reason = "cpe:2.3:a:x:extra:1.0:*:*:*:*:*:*:*", "1.0", "merge", "map"


def _api(monkeypatch, match):
    monkeypatch.setattr(A, "get_conn", _Conn)
    monkeypatch.setattr(A, "load_curations", lambda conn: {})
    monkeypatch.setattr(A, "mapped_identities", lambda *a: [_Map()])
    monkeypatch.setattr(A, "match", match)
    monkeypatch.setattr(A, "remediation", lambda *a, **k: None)
    monkeypatch.setattr(A, "_fmt", lambda f: [{"id": c} for c in f])


def test_repository_version_judges_only_what_it_asked_again(monkeypatch):
    def match(conn, ident, ver, *a, **k):
        if ident == _Map.identity:
            return {"CVE-EXTRA": []}
        return {} if ver == "2" else {"CVE-OWN": []}

    _api(monkeypatch, match)
    row = A._bulk_match([{"purl": "pkg:npm/a", "version": "1", "repository_version": "2"}])[0]
    assert row["repo_fixed_cves"] == ["CVE-OWN"]


def test_a_failed_mapped_lookup_is_not_compliant(monkeypatch):
    def match(conn, ident, *a, **k):
        if ident == _Map.identity:
            raise psycopg2.OperationalError("timeout")
        return {}

    _api(monkeypatch, match)
    row = A._bulk_match([{"purl": "pkg:npm/a", "version": "1"}])[0]
    assert row["status"] == "unknown" and row["error"]


def test_a_failed_affected_run_is_recorded(monkeypatch):
    logged = []
    import ingest.affected.run
    import ingest.core.db
    monkeypatch.setattr(ingest.core.db, "get_conn", _Conn)
    monkeypatch.setattr(ingest.core.db, "log_run", lambda conn, source, phase, status, **k: logged.append(status))
    monkeypatch.setattr(R, "_table_total", lambda *a: 1)
    monkeypatch.setattr(R, "_dirs", lambda: {})

    def boom(*a, **k):
        raise RuntimeError("extractor")

    monkeypatch.setattr(ingest.affected.run, "run", boom)
    with pytest.raises(RuntimeError):
        R._affected()
    assert logged == ["failed"]


def test_an_encoded_version_is_decoded_for_the_map():
    assert matcher_mapper._purl_version("pkg:rpm/el/ansible@1%3A2.9.27-1.el7") == "1:2.9.27-1.el7"
