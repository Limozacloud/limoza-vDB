"""Ubuntu signed kernels, Ubuntu ESM lanes and SUSE statements that speak for one service pack only."""
from ingest.match import match

UBUNTU_KERNEL = ("pkg:deb/ubuntu/linux-image-5.15.0-100-generic@5.15.0-100.110"
                 "?arch=amd64&distro=ubuntu-22.04&upstream=linux-signed")
FOCAL = "pkg:deb/ubuntu/openssl@1.1.1f-1ubuntu2.20?arch=amd64&distro=ubuntu-20.04"
SLES = "pkg:rpm/sles/kernel-default@6.4.0-150700.53.1?arch=x86_64&distro=sles-15.7"


def row(release, status="affected", fixed=None, scheme="deb", source="ubuntu", cve="CVE-2000-0001"):
    return (cve, source, release, "0", fixed, None, scheme, status, None, None)


def suse(release, status="affected", fixed=None):
    return row(release, status, fixed, scheme="rpm", source="suse")


class _DB:
    """Rows per package name; a list parameter is the release filter of the query."""

    def __init__(self, **rows):
        self.rows = {name.replace("_", "-"): found for name, found in rows.items()}

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=()):
        found = self.rows.get(params[1], []) if len(params) > 1 else []
        lanes = next((p for p in params[2:] if isinstance(p, list)), None)
        if "WITH RECURSIVE" in sql:  # the SUSE query for the release lanes of the package
            found = self.rows.get(params[0], [])
            self.found = [(lane,) for lane in sorted({r[2] for r in found})]
            return
        self.found = [r for r in found if lanes is None or r[2] in lanes]

    def fetchall(self):
        return self.found


def found(db, purl):
    return set(match(db, purl, curations={}))


def test_ubuntu_signed_kernel_is_matched_against_linux():
    assert found(_DB(linux=[row("jammy")]), UBUNTU_KERNEL) == {"CVE-2000-0001"}


def test_ubuntu_esm_lane_counts_after_standard_support():
    assert found(_DB(openssl=[row("esm-infra/focal")]), FOCAL) == {"CVE-2000-0001"}


def test_ubuntu_esm_fix_closes_an_open_standard_row():
    rows = [row("focal"), row("esm-infra/focal", "fixed", "1.1.1f-1ubuntu2.20")]
    assert found(_DB(openssl=rows), FOCAL) == set()


def test_suse_not_affected_for_another_major_does_not_hide_the_finding():
    rows = [suse("sles15sp7"), suse("suse_sles_ltss-extreme-core11sp4", "not_affected")]
    assert found(_DB(kernel_default=rows), SLES) == {"CVE-2000-0001"}


def test_suse_open_statement_for_another_service_pack_is_ignored():
    assert found(_DB(kernel_default=[suse("sles15sp5")]), SLES) == set()


def test_suse_not_affected_for_the_own_service_pack_overrides():
    rows = [suse("sles15sp7"), suse("sle-module-basesystem15sp7", "not_affected")]
    assert found(_DB(kernel_default=rows), SLES) == set()
