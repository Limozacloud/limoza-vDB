"""CVE List → affected (coord=cpe) — the unmanaged / binary lane.

From each CVE record's `containers.cna.affected[]` we take entries that carry a CPE,
and turn their `versions[]` into cpe-coordinate ranges:
    version          → introduced
    lessThan         → fixed         (exclusive upper)
    lessThanOrEqual  → last_affected (inclusive upper)
    bare version     → exact (last_affected = that version)
The CPE is normalised to its vendor:product identity (version field → *); the range
lives in the introduced/fixed columns. status maps affected/unaffected → canonical.

Some CNAs give no `cpes` but carry the same facts in `cpeApplicability` (NVD-style CPE
ranges) or `affected[].packageURL`. Those are read only as a fill-in: when the record
yields nothing from `cpes`, and no generic source (nvd, ghsa, osv, github_repo, nodejs)
has a row for the CVE yet. So they never add a second opinion next to an existing one.
"""
import glob
import json
from pathlib import Path

from ingest.affected import cpe_norm, row
from ingest.affected import status as st
from ingest.affected.sources.ghsa import _eco_name, _purl_base

ORIGIN = SOURCE = "cvelistv5"

# Some CNAs identify the product by NAME only (no `cpes` field) but carry rich per-branch
# version ranges that NVD collapses to a single mainline fix — e.g. the PSF/CPython records
# give the real backport fix per branch ("< 3.13.14", "< 3.14.5") where NVD keeps only
# "fixed 3.15.0". Map those (vendor, product) names to a CPE we can validate against NVD so the
# per-branch ranges land in the cpe lane. The matcher's reach-any-fix-track logic then lets a
# patched 3.13.14 host clear the NVD "< 3.15.0" row. Conservative/curated — extend per verified CNA.
_CNA_CPE = {
    ("python software foundation", "cpython"): "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*",
    # JetBrains' CNA lists the IDEs by name with exact per-branch ranges (2026.2 < 2026.2.4, ...);
    # NVD analysis follows weeks later. Only the products glance detects are mapped.
    ("jetbrains", "pycharm"): "cpe:2.3:a:jetbrains:pycharm:*:*:*:*:*:*:*:*",
    # The Apache CNA gives the exact range (e.g. 2.4.17 through 2.4.71) the day the CVE is published; NVD adds its
    # CPE configuration days or weeks later. Until then the binary-walk (L2) Apache would not match at all.
    ("apache software foundation", "apache http server"): "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
}

_VT = {"semver": "semver", "maven": "maven", "rpm": "rpm",
       "python": "pep440", "pep440": "pep440", "git": "git"}
_VAGUE = {"*", "-", "unspecified", "n/a", "na", "unknown", "publication", "various", "all", ""}
_STATUS = {"affected": st.AFFECTED, "unaffected": st.NOT_AFFECTED}
_GENERIC = ("nvd", "ghsa", "osv", "github_repo", "nodejs")   # sources whose rows make the fill-in unnecessary


def _norm_cpe(cpe: str):
    """Resolve+validate a CNA-provided CPE against the NVD catalog (cpe_norm); None when
    its (vendor, product) isn't a real NVD CPE. Microsoft is excluded — MSRC is the
    authoritative source for all Microsoft products."""
    p = cpe.split(":")
    if len(p) < 6 or p[0] != "cpe" or p[3].lower() == "microsoft":
        return None
    return cpe_norm.canonical(cpe)[0]


def _clean(v):
    return None if str(v).strip().lower() in _VAGUE else v


def _ranges(a: dict):
    """affected[].versions[] → (introduced, fixed, last_affected, status, scheme)."""
    default = a.get("defaultStatus")
    scheme_default = _VT.get((a.get("versionType") or "").lower(), "generic")
    for v in a.get("versions") or []:
        status = _STATUS.get(v.get("status") or default)
        if not status:
            continue
        lt_raw, lte_raw = v.get("lessThan"), v.get("lessThanOrEqual")
        lt, lte = _clean(lt_raw), _clean(lte_raw)
        ver = _clean(v.get("version"))
        if lt:
            intro, fixed, last = ver or "0", lt, None
        elif lte:
            intro, fixed, last = ver or "0", None, lte
        elif lt_raw or lte_raw:                         # a range was meant but the bound is vague
            if not ver:                                #   ("publication", …) → open-ended affected
                continue
            intro, fixed, last = ver, None, None
        elif ver:
            intro, fixed, last = ver, None, ver        # bare = exact version
        else:
            continue
        yield intro, fixed, last, status, _VT.get((v.get("versionType") or "").lower(), scheme_default)


def _cpe_applicability_rows(cid: str, cna: dict, seen: set):
    """cna.cpeApplicability (NVD-style) → cpe rows, same bounds as the nvd source. Only plain OR
    nodes are read: an AND node pairs the product with a platform, a negated one is an exclusion."""
    for block in cna.get("cpeApplicability") or []:
        nodes = list(block.get("nodes") or [])
        if block.get("negate") or ((block.get("operator") or "OR").upper() == "AND" and len(nodes) > 1):
            continue
        stack = nodes
        while stack:
            n = stack.pop()
            if n.get("negate") or (n.get("operator") or "OR").upper() != "OR":
                continue
            stack.extend(n.get("children") or [])
            for m in n.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                cpe = _norm_cpe(m.get("criteria") or "")
                if not cpe:
                    continue
                start = m.get("versionStartIncluding") or m.get("versionStartExcluding")
                end_excl, end_incl = m.get("versionEndExcluding"), m.get("versionEndIncluding")
                crit = (m.get("criteria") or "").split(":")
                bare = crit[5] if len(crit) > 5 and crit[5] not in _VAGUE else None
                if end_excl:
                    intro, fixed, last = start or "0", end_excl, None
                elif end_incl:
                    intro, fixed, last = start or "0", None, end_incl
                elif start:
                    intro, fixed, last = start, None, None
                elif bare:
                    intro, fixed, last = bare, None, bare
                else:
                    continue
                key = (cpe, intro, fixed, last, st.AFFECTED)
                if key in seen:
                    continue
                seen.add(key)
                yield row(cve_id=cid, coord="cpe", cpe23=cpe, package=cpe.split(":")[4],
                          introduced=intro, fixed=fixed, last_affected=last,
                          version_scheme="generic", status=st.AFFECTED,
                          source=SOURCE, status_source="own", origin=ORIGIN)


def _purl_rows(cid: str, cna: dict, seen: set):
    """cna.affected[].packageURL → purl rows (managed / ecosystem packages)."""
    for a in cna.get("affected") or []:
        purl = a.get("packageURL")
        if not purl:
            continue
        base = _purl_base(purl)
        eco, name = _eco_name(base)
        if not name:
            continue
        if eco == "maven":
            name = name.replace("/", ":")          # matched as group:artifact, like GHSA and OSV rows
        for intro, fixed, last, status, scheme in _ranges(a):
            key = (base, intro, fixed, last, status)
            if key in seen:
                continue
            seen.add(key)
            yield row(cve_id=cid, coord="purl", ecosystem=eco, package=name, purl=base,
                      introduced=intro, fixed=fixed, last_affected=last,
                      version_scheme=st.scheme(eco) if scheme == "generic" else scheme, status=status,
                      source=SOURCE, status_source="own", origin=ORIGIN)


def _file_rows(d: dict, covered=frozenset()):
    cid = (d.get("cveMetadata") or {}).get("cveId")
    cna = (d.get("containers") or {}).get("cna") or {}
    if not cid:
        return
    seen = set()
    got = False
    for a in cna.get("affected") or []:
        cpes = list(dict.fromkeys(c for c in (_norm_cpe(c) for c in (a.get("cpes") or [])) if c))
        if not cpes:                                       # no cpes field → try the curated name map
            mapped = _CNA_CPE.get(((a.get("vendor") or "").strip().lower(),
                                   (a.get("product") or "").strip().lower()))
            cpes = [c for c in [_norm_cpe(mapped)] if c] if mapped else []
        if not cpes:
            continue
        for cpe in cpes:
            for intro, fixed, last, status, scheme in _ranges(a):
                key = (cpe, intro, fixed, last, status)
                if key in seen:
                    continue
                seen.add(key)
                got = True
                yield row(cve_id=cid, coord="cpe", cpe23=cpe, package=cpe.split(":")[4],
                          introduced=intro, fixed=fixed, last_affected=last,
                          version_scheme=scheme, status=status,
                          source=SOURCE, status_source="own", origin=ORIGIN)
    if got or cid in covered:
        return
    yield from _cpe_applicability_rows(cid, cna, seen)
    yield from _purl_rows(cid, cna, seen)


def extract(conn, dirs):
    cpe_norm.load(conn)
    with conn.cursor() as cur:                             # CVEs a generic source already describes
        cur.execute("SELECT DISTINCT cve_id FROM affected WHERE source = ANY(%s)", (list(_GENERIC),))
        covered = {r[0] for r in cur.fetchall()}
    base = Path(dirs["cvelistv5"]) / "repo" / "cves"
    for f in glob.iglob(str(base / "**" / "CVE-*.json"), recursive=True):
        try:
            d = json.loads(Path(f).read_bytes())
        except Exception:
            continue
        yield from _file_rows(d, covered)
