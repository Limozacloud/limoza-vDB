"""Oracle patch update advisories (CSAF) → affected (coord=cpe), Oracle Database Server only.

Oracle gives version ranges ("19.3-19.32": affected up to and including) and no fixed version; the fix is
the release update of the advisory. Only components that are part of every database
(``affected_mapper.ORACLE_DATABASE_COMPONENTS``) become rows: a host reports "a database of version X", so
a row for an optional component or a bundled client tool would flag every database.
"""
from collections import Counter
from pathlib import Path

from ingest import affected_mapper
from ingest.advisories.oracle_cpu.csaf import database_entries, documents, version_range
from ingest.affected import cpe_norm, row
from ingest.affected import status as st
from ingest.core.cveid import normalize

ORIGIN = SOURCE = "oracle_cpu"


def extract(conn, dirs):
    cpe_norm.load(conn)
    cpe = cpe_norm.canonical(affected_mapper.ORACLE_DATABASE_CPE)[0]
    if not cpe:
        print("  oracle_cpu: database CPE not in the NVD dictionary, no rows")
        return
    seen, other, unreadable = set(), Counter(), Counter()
    for _, doc in documents(Path(dirs["oracle_cpu"])):
        for cve, component, versions in database_entries(doc):
            cid = normalize(cve)
            if component not in affected_mapper.ORACLE_DATABASE_COMPONENTS:
                other[component] += 1
                continue
            bounds = version_range(versions)
            if not bounds:
                unreadable[versions] += 1
                continue
            if not cid or (cid, *bounds) in seen:
                continue
            seen.add((cid, *bounds))
            yield row(cve_id=cid, coord="cpe", cpe23=cpe, package=cpe.split(":")[4],
                      introduced=bounds[0], last_affected=bounds[1], version_scheme="generic",
                      status=st.AFFECTED, source=SOURCE, status_source="own", origin=ORIGIN)
    if other:
        print(f"  oracle_cpu: {sum(other.values())} entries of {len(other)} other components skipped, "
              f"e.g. {[c for c, _ in other.most_common(8)]}")
    if unreadable:
        print(f"  oracle_cpu: {sum(unreadable.values())} entries without a version range skipped: {dict(unreadable)}")
