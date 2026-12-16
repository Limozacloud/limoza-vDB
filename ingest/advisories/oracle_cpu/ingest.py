"""Ingest Oracle patch update advisories → advisory + advisory_cve + cve_vendor.

Enrichment only: the affected versions come from the L4 pass (``ingest.affected.sources.oracle_cpu``),
which reads the same files. Scope: Oracle Database Server.
"""
from pathlib import Path

from ingest.advisories import delete_scope, flush, new_bundle, vendor_row
from ingest.advisories.oracle_cpu.csaf import database_entries, documents
from ingest.core.cveid import normalize

ORIGIN = SOURCE = "oracle_cpu"
_URL = "https://www.oracle.com/security-alerts/{}.html"


def run(conn, dirs: dict) -> int:
    base = Path(dirs["oracle_cpu"])
    if not any(base.glob("*.json")):
        print("  oracle_cpu: no data — run `sync oracle_cpu` first")
        return 0
    delete_scope(conn, ORIGIN, SOURCE)
    n = 0
    with conn.cursor() as cur:
        for name, doc in documents(base):
            cids = sorted({c for c in (normalize(e[0]) for e in database_entries(doc)) if c})
            if not cids:
                continue
            meta = doc.get("document") or {}
            tracking = meta.get("tracking") or {}
            url = _URL.format(name)
            b = new_bundle()
            b["advisory"].append((SOURCE, name, url, meta.get("title"), None,
                                  tracking.get("initial_release_date"), tracking.get("current_release_date")))
            for cid in cids:
                b["spine"].append((cid,))
                b["advisory_cve"].append((SOURCE, name, cid))
                b["cve_vendor"].append(vendor_row(SOURCE, cid, {"advisory": name, "url": url}))
            flush(cur, b)
            conn.commit()
            n += 1
    print(f"  oracle_cpu: {n:,} advisories")
    return n
