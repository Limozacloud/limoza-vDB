"""Maven packages from a CNA record are stored under the name the matcher asks for."""
from ingest.affected.sources import cvelistv5


def test_cna_maven_package_is_stored_as_group_and_artifact():
    record = {"affected": [{"packageURL": "pkg:maven/org.acme/widget",
                            "versions": [{"version": "0", "lessThan": "2.0", "status": "affected"}]}]}
    (row,) = cvelistv5._purl_rows("CVE-2000-1", record, set())
    assert "org.acme:widget" in row
