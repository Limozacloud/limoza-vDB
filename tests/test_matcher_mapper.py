"""matcher_mapper: the one place that maps an inventory identity to the identities its advisories are filed under."""
import re

from ingest import matcher_mapper

KINDS = {"cpe", "purl_name", "purl_base", "file"}
MODES = {"fallback", "merge"}
VERSIONS = {"as-is", "upstream", "as-is-or-purl"}


def _row(kind, key, target, mode="fallback", version="as-is", reason="test"):
    return {"kind": kind, "key": key, "target": target, "mode": mode, "version": version, "reason": reason}


def _ask(component, version=""):
    ident = component.get("purl") or component.get("cpe") or ""
    return matcher_mapper.mapped_identities(component, ident, version)


# --- behaviour carried over from the previous mapped_cpes() tests ---------------------------------

def test_upstream_version_drops_epoch_and_release():
    assert matcher_mapper.upstream_version("2.8.0-2.el7") == "2.8.0"
    assert matcher_mapper.upstream_version("1:2.4.1~rc1-3") == "2.4.1"
    assert matcher_mapper.upstream_version("9.4.7-2a9293b80994") == "9.4.7"
    assert matcher_mapper.upstream_version("") == ""


def test_mapped_identity_for_an_rpm_purl():
    purl = "pkg:rpm/redhat/ansible@2.8.0-2.el7?arch=noarch&vendor=Fedora%20Project"
    got = _ask({"purl": purl}, "2.8.0-2.el7")
    assert [(m.identity, m.reason, m.version) for m in got] == [
        ("cpe:2.3:a:redhat:ansible:2.8.0:*:*:*:*:*:*:*", "component_map", "2.8.0")]


def test_several_targets_for_one_key_are_all_returned(monkeypatch):
    monkeypatch.setattr(matcher_mapper, "ENTRIES", [
        _row("purl_name", "rpm/demo", "cpe:2.3:a:a:b:{version}:*:*:*:*:*:*:*", version="upstream"),
        _row("purl_name", "rpm/demo", "cpe:2.3:a:c:d:{version}:*:*:*:*:*:*:*", version="upstream"),
    ])
    got = _ask({"purl": "pkg:rpm/redhat/Demo@1.0-1"}, "1.0-1")
    assert [m.identity for m in got] == ["cpe:2.3:a:a:b:1.0:*:*:*:*:*:*:*", "cpe:2.3:a:c:d:1.0:*:*:*:*:*:*:*"]


def test_unmapped_or_foreign_identities_give_nothing():
    assert _ask({"purl": "pkg:rpm/redhat/bash@4.2"}, "4.2") == []
    assert _ask({"purl": "pkg:deb/debian/ansible@2.8"}, "2.8") == []
    assert _ask({"cpe": "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*"}, "1") == []


# --- behaviour carried over from component_alias.py ------------------------------------------------

def test_scoped_npm_purl_maps_to_next():
    for comp, ver in (({"purl": "pkg:npm/@next/env@14.2.3"}, ""), ({"purl": "pkg:npm/@next/env"}, "14.2.3")):
        got = _ask(comp, ver)
        assert [(m.identity, m.reason) for m in got] == [("pkg:npm/next@14.2.3", "legacy_next_env")]


def test_log4j_jar_needs_the_same_version():
    assert [m.identity for m in _ask({"name": "log4j-2.14.1.jar"}, "2.14.1")] == ["cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"]
    assert _ask({"name": "log4j-2.14.1.jar"}, "2.15.0") == []


def test_generic_curl_by_purl_or_file_name():
    want = "cpe:2.3:a:haxx:curl:8.4.0:*:*:*:*:*:*:*"
    assert [m.identity for m in _ask({"purl": "pkg:generic/curl@8.4.0"}, "8.4.0")] == [want]
    assert [m.identity for m in _ask({"name": "curl.exe"}, "8.4.0")] == [want]
    assert _ask({"purl": "pkg:generic/curl@8.4.0"}, "") == []          # the old alias needed a version


# --- new rows --------------------------------------------------------------------------------------

def test_nginx_names_are_merged_with_the_current_nvd_name():
    for vendor in ("f5", "nginx"):
        got = _ask({"cpe": f"cpe:2.3:a:{vendor}:nginx:1.30.0:*:*:*:*:*:*:*"}, "1.30.0")
        assert [(m.identity, m.mode) for m in got] == [("cpe:2.3:a:f5:nginx_open_source:1.30.0:*:*:*:*:*:*:*", "merge")]


def test_deep_security_is_merged_with_the_agent_name():
    got = _ask({"cpe": "cpe:2.3:a:trendmicro:deep_security:10.0.4069:*:*:*:*:*:*:*"}, "10.0.4069")
    assert [m.identity for m in got] == ["cpe:2.3:a:trendmicro:deep_security_agent:10.0.4069:*:*:*:*:*:*:*"]


def test_a_component_is_not_mapped_to_itself():
    got = _ask({"cpe": "cpe:2.3:a:f5:nginx_open_source:1.30.0:*:*:*:*:*:*:*"}, "1.30.0")
    assert got == []


# --- the table itself ------------------------------------------------------------------------------

def test_rows_are_well_formed():
    assert matcher_mapper.ENTRIES, "the table is empty"
    for e in matcher_mapper.ENTRIES:
        assert e["kind"] in KINDS, e
        assert e["mode"] in MODES, e
        assert e["version"] in VERSIONS, e
        assert e["key"] and e["key"] == e["key"].lower() and "\\" not in e["key"], e
        assert e["target"].startswith(("cpe:2.3:", "pkg:")), e
        assert "{version}" in e["target"], e
        assert e["reason"].strip(), e


def test_cpe_keys_are_vendor_product():
    for e in matcher_mapper.ENTRIES:
        if e["kind"] == "cpe":
            assert re.fullmatch(r"[^:\s]+:[^:\s]+", e["key"]), e


def test_no_cpe_row_chains_into_another_row():
    keys = {(e["kind"], e["key"]) for e in matcher_mapper.ENTRIES}
    for e in matcher_mapper.ENTRIES:
        if e["target"].startswith("cpe:2.3:"):
            p = e["target"].split(":")
            assert ("cpe", f"{p[3]}:{p[4]}") not in keys, f"mapping chain or loop: {e}"
