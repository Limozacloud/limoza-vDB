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


# ── a fix in a release line without a release cannot be taken ───────────────────────────────────
from ingest.match import _mark_unreleased_fixes  # noqa: E402

PY = "cpe:2.3:a:python:python:3.12.3:*:*:*:*:*:*:*"


def _row(fixed):
    return ("cvelistv5", "0", fixed, None, "generic", "affected", None, {"state": "applicable"})


def _generic_hit(fixed):
    return ("cvelistv5", "affected", fixed, None, "generic", {"state": "applicable"})


def _rows(*fixes):
    return {f"CVE-{i}": [_row(f)] for i, f in enumerate(fixes)}


def test_fix_of_a_line_that_only_has_alphas_is_not_the_target():
    by_cve = _rows("3.12.14", "3.16.0", "3.16.0a2", "3.15.3", "3.15.0rc2")
    findings = {"CVE-A": [_generic_hit("3.12.14")], "CVE-C": [_generic_hit("3.16.0")]}
    _mark_unreleased_fixes(findings, by_cve)
    rem = remediation(findings, component=PY, version="3.12.3")
    assert (rem["fixed"], rem["closes"], rem["unfixed"], rem["cve"]) == ("3.12.14", 1, 1, "CVE-A")


def test_the_cve_keeps_its_own_fix():
    findings = {"CVE-C": [_generic_hit("3.16.0")]}
    _mark_unreleased_fixes(findings, _rows("3.16.0", "3.16.0a2"))
    assert findings["CVE-C"][0][2] == "3.16.0"


def test_a_line_with_a_patch_release_is_released():
    by_cve = _rows("3.15.0rc2", "3.15.3", "3.15.0")
    findings = {"CVE-C": [_generic_hit("3.15.0")]}
    _mark_unreleased_fixes(findings, by_cve)
    assert remediation(findings, component=PY, version="3.12.3")["fixed"] == "3.15.0"


def test_without_prerelease_evidence_nothing_changes():
    findings = {"CVE-C": [_generic_hit("8.22.0")]}
    _mark_unreleased_fixes(findings, _rows("8.22.0", "8.4.1"))
    assert remediation(findings, component=PY, version="7.68.0")["fixed"] == "8.22.0"


def test_component_with_only_unreleased_fixes_has_no_fix():
    findings = {"CVE-C": [_generic_hit("3.16.0")]}
    _mark_unreleased_fixes(findings, _rows("3.16.0", "3.16.0a2"))
    rem = remediation(findings, component=PY, version="3.14.9")
    assert (rem["fixed"], rem["closes"], rem["unfixed"]) == (None, 0, 1)


def test_a_prerelease_fix_is_never_the_target():
    by_cve = _rows("3.12.14", "3.15.0a6", "3.15.3")
    findings = {"CVE-A": [_generic_hit("3.12.14")], "CVE-B": [_generic_hit("3.15.0a6")]}
    _mark_unreleased_fixes(findings, by_cve)
    rem = remediation(findings, component=PY, version="3.12.3")
    assert (rem["fixed"], rem["closes"], rem["unfixed"]) == ("3.12.14", 1, 1)


def test_purl_hits_without_applicability_field_still_get_a_remediation():
    """purl matches return 5-field hits (source, status, fixed, kb, scheme); they have nothing to be marked with."""
    purl = "pkg:maven/io.netty/netty-codec-http@4.0.36.Final"
    findings = {"CVE-A": [("ghsa", "affected", "4.1.118.Final", None, "generic")],
                "CVE-B": [("ghsa", "affected", "4.1.100.Final", None, "generic")]}
    rem = remediation(findings, component=purl)
    assert (rem["fixed"], rem["closes"], rem["unfixed"]) == ("4.1.118.Final", 2, 0)
