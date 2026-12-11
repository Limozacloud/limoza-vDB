"""L4 — affected-version layer.

A central post-pass (``vdb affected``) that runs once after sync+ingest and derives,
per (cve, package, release), the affected version range plus a canonical VEX status.
Two coordinate systems share one table:

  coord='purl'  managed / ecosystem software   (rpm/deb/apk, pypi/npm/…)
  coord='cpe'   unmanaged / binaries           (vendor:product from CVE/NVD)

``status`` is the canonical six-value enum (see :mod:`ingest.affected.status`) that
drives the matcher; ``status_raw`` keeps the source's original wording for audit.

Each per-source extractor lives in ``ingest/affected/sources/`` and yields rows via
:func:`row`; the orchestrator (:mod:`ingest.affected.run`) delete-scopes that source's
slice (by ``origin``) and reinserts.
"""
from urllib.parse import unquote

from psycopg2.extras import execute_values

# column order — shared by row() and flush()
COLS = (
    "cve_id", "coord", "ecosystem", "package", "purl", "cpe23", "release",
    "introduced", "fixed", "last_affected", "fix_kb", "version_scheme", "module_stream",
    "status", "status_raw", "justification", "source", "status_source", "origin",
    "source_data",
)


# A purl writes reserved characters percent-encoded (`+` as `%2B`). A name or version taken out of one
# is stored decoded, so it compares with what a host reports. Done here, once, for every extractor.
_FROM_PURL = ("package", "fixed", "introduced", "last_affected")


def row(**kw) -> tuple:
    """Build an affected-row tuple from keyword fields (missing → NULL)."""
    if kw.get("coord") == "purl":
        for field in _FROM_PURL:
            value = kw.get(field)
            if isinstance(value, str) and "%" in value:
                kw[field] = unquote(value)
    return tuple(kw.get(c) for c in COLS)


def delete_scope(conn, origin: str) -> None:
    """Drop one extractor's slice so it can be cleanly re-derived."""
    with conn.cursor() as cur:
        cur.execute("DELETE FROM affected WHERE origin = %s", (origin,))
    conn.commit()


def flush(cur, rows: list, table: str = "affected") -> None:
    if rows:
        execute_values(cur, f"INSERT INTO {table} (" + ",".join(COLS) + ") VALUES %s", rows)
