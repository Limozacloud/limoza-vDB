"""A RHEL minor host is not asked to take a fix from a newer minor stream."""
from ingest.match import remediation

PURL = "pkg:rpm/redhat/xz@5.2.5-8.el9_0?arch=x86_64&distro=redhat-9.8"


def _hit(fixed):
    return ("redhat", "affected", fixed, None, "rpm", {"state": "applicable"})


def test_newer_minor_stream_fix_is_not_the_target():
    findings = {"CVE-1": [_hit("5.2.5-8.el9_9.1"), _hit("5.2.5-8.el9_8.1")]}
    assert remediation(findings, component=PURL)["fixed"] == "5.2.5-8.el9_8.1"


def test_cve_fixed_only_in_a_newer_stream_keeps_that_fix():
    findings = {"CVE-1": [_hit("5.2.5-8.el9_9.1")]}
    assert remediation(findings, component=PURL)["fixed"] == "5.2.5-8.el9_9.1"


def test_host_without_minor_is_unchanged():
    findings = {"CVE-1": [_hit("5.2.5-8.el9_9.1"), _hit("5.2.5-8.el9_8.1")]}
    purl = "pkg:rpm/redhat/xz@5.2.5-8.el9_0?arch=x86_64&distro=redhat-9"
    assert remediation(findings, component=purl)["fixed"] == "5.2.5-8.el9_9.1"
