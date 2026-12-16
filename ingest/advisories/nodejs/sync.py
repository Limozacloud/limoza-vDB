"""Sync Node.js core security — sparse shallow clone of nodejs/security-wg.

Node.js CORE (the runtime) is not an npm package, so GHSA/OSV don't carry a
version-precise range for it and NVD often only enumerates sample versions. The
Node.js Security WG publishes the authoritative machine-readable core database at
``vuln/core/`` — one entry per advisory with the affected/patched release lines
(e.g. patched ``^22.23.0 || ^24.17.0 || ^26.3.1``). We take only ``vuln/core``;
the git update is the incremental (ingest re-reads all, delete_scope makes it idempotent).
"""
from pathlib import Path

from ingest.core.gitsync import clone_or_pull

_REPO   = "https://github.com/nodejs/security-wg"
_SPARSE = ["vuln/core"]


def run(dirs: dict):
    dest = Path(dirs["nodejs"])
    print("── sync nodejs ──")
    clone_or_pull(_REPO, dest, sparse=_SPARSE)

    core = dest / "vuln" / "core"
    n = sum(1 for _ in core.glob("*.json")) if core.exists() else 0
    print(f"  nodejs: {n:,} core vuln files")
    return n
