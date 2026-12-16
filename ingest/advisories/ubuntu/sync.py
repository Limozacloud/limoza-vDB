"""Sync Ubuntu security data — sparse shallow clone of canonical/ubuntu-security-notices.

Only the dirs we need: usn/ (advisories) + osv/cve/ (per-CVE version ranges) + vex/cve/
(OpenVEX — carries the per-release triage status the OSV export omits: not_affected and
won't-fix, used by the affected extractor to refine the OSV rows). The git update is the
incremental; the ingest re-reads everything (delete_scope makes it idempotent).
"""
from pathlib import Path

from ingest.core.gitsync import clone_or_pull

_REPO   = "https://github.com/canonical/ubuntu-security-notices"
_SPARSE = ["usn", "osv/cve", "vex/cve"]


def run(dirs: dict):
    dest = Path(dirs["ubuntu"])
    print("── sync ubuntu ──")
    clone_or_pull(_REPO, dest, sparse=_SPARSE)

    usn = sum(1 for _ in (dest / "usn").glob("*.json")) if (dest / "usn").exists() else 0
    osv = sum(1 for _ in (dest / "osv" / "cve").rglob("*.json")) if (dest / "osv" / "cve").exists() else 0
    vex = sum(1 for _ in (dest / "vex" / "cve").rglob("*.json")) if (dest / "vex" / "cve").exists() else 0
    print(f"  ubuntu: {usn:,} USN · {osv:,} OSV · {vex:,} VEX files")
    return usn + osv + vex
