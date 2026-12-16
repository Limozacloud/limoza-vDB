"""Sync GHSA — sparse shallow clone of github/advisory-database (reviewed only).

The GitHub Advisory Database is the authentic GHSA source (OSV format), covering
all language ecosystems (npm/pypi/maven/go/rust/nuget/composer/…). We take only
advisories/github-reviewed/. The git update is the incremental; ingest re-reads all
(delete_scope makes it idempotent).
"""
from pathlib import Path

from ingest.core.gitsync import clone_or_pull

_REPO   = "https://github.com/github/advisory-database"
_SPARSE = ["advisories/github-reviewed"]


def run(dirs: dict):
    dest = Path(dirs["ghsa"])
    print("── sync ghsa ──")
    clone_or_pull(_REPO, dest, sparse=_SPARSE)

    base = dest / "advisories" / "github-reviewed"
    n = sum(1 for _ in base.rglob("*.json")) if base.exists() else 0
    print(f"  ghsa: {n:,} advisories")
    return n
