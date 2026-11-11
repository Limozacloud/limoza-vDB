from ingest import component_map


def test_upstream_version_drops_epoch_and_release():
    assert component_map.upstream_version("2.8.0-2.el7") == "2.8.0"
    assert component_map.upstream_version("1:2.4.1~rc1-3") == "2.4.1"
    assert component_map.upstream_version("9.4.7-2a9293b80994") == "9.4.7"
    assert component_map.upstream_version("") == ""


def test_mapped_cpes_for_an_rpm_purl():
    purl = "pkg:rpm/redhat/ansible@2.8.0-2.el7?arch=noarch&vendor=Fedora%20Project"
    got = component_map.mapped_cpes(purl, "2.8.0-2.el7")
    assert got == [("cpe:2.3:a:redhat:ansible:2.8.0:*:*:*:*:*:*:*", "component_map", "2.8.0")]


def test_several_cpes_are_all_returned(monkeypatch):
    monkeypatch.setitem(
        component_map.COMPONENT_MAP, ("rpm", "demo"), ["cpe:2.3:a:a:b:{version}:*:*:*:*:*:*:*", "cpe:2.3:a:c:d:{version}:*:*:*:*:*:*:*"]
    )
    got = component_map.mapped_cpes("pkg:rpm/redhat/Demo@1.0-1", "1.0-1")
    assert [g[0] for g in got] == ["cpe:2.3:a:a:b:1.0:*:*:*:*:*:*:*", "cpe:2.3:a:c:d:1.0:*:*:*:*:*:*:*"]


def test_unmapped_or_foreign_identities_give_nothing():
    assert component_map.mapped_cpes("pkg:rpm/redhat/bash@4.2", "4.2") == []
    assert component_map.mapped_cpes("pkg:deb/debian/ansible@2.8", "2.8") == []
    assert component_map.mapped_cpes("cpe:2.3:a:x:y:1:*:*:*:*:*:*:*", "1") == []
