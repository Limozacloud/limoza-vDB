"""Microsoft MSRC CVRF → affected (coord=cpe) — the Windows / Microsoft-product lane.

Microsoft patches by BUILD number, not package version: a product (a Windows release
or an app like SQL Server) is identified by its CPE, and a CVE is fixed at a specific
build. We read each monthly CVRF document:

    ProductTree.FullProductName  →  ProductID → CPE (or, when MSRC gives none, the name)
    Vulnerability[].Remediations →  FixedBuild + the ProductID[] it applies to

and emit one affected row per (CVE, product): coord='cpe', cpe23 resolved+validated
against the NVD catalog (see :mod:`ingest.affected.cpe_norm`), fixed=<build>. Only
CVE-bearing entries are kept; every remediation SubType that carries a FixedBuild counts.
Products whose CPE can't be validated against NVD (and Microsoft's own Linux, CBL/Azure
Linux) are dropped — we only store CPEs a scanner can actually produce.
"""
import glob
import json
import re
from collections import defaultdict
from pathlib import Path

from psycopg2.extras import Json

from ingest.affected import COLS, cpe_norm, row
from ingest.affected import status as st
from ingest.core.cveid import normalize

_CVE_I, _CPE_I, _INTRO_I, _FIXED_I, _KB_I = (
    COLS.index("cve_id"), COLS.index("cpe23"), COLS.index("introduced"),
    COLS.index("fixed"), COLS.index("fix_kb"))

ORIGIN = SOURCE = "microsoft"

_DOTNET_PRODUCTS = {".net", ".net_framework", "dotnet_framework"}
# A .NET 5+ SDK version (8.0.427: feature band + patch) MSRC sometimes gives as FixedBuild, while a
# host reports the runtime (8.0.33). Mapped via the .NET release metadata the microsoft sync stores
# in microsoft/dotnet/; an SDK version not found there stays as it is.
_DOTNET_SDK = re.compile(r"(?:[5-9]|1\d)\.\d+\.\d{3,}")
_DOTNET_SDK_RUNTIME: dict = {}

# Office family uses the 16.0.MMMM.PPPP build scheme; MSRC sometimes drops the "16.0."
_OFFICE = ("office", "excel", "word", "outlook", "powerpoint", "onenote", "visio",
           "project", "access", "publisher", "skype", "365")
_BUILD = re.compile(r"^\d+(\.\d+)+$")

# Rolling products: no parallel supported versions and no back-ports — MSRC gives only the
# FixedBuild ("update to X or later"), so the whole history below the fix is affected and the
# major.minor scope (which fragments the single line → false negatives) is wrong. Two flavours:
#   _ROLLING_FULL  — ONE monotonic scheme, fully cumulative, introduced="0" so any older build
#                    matches a later fix. Covers Chromium (edge_chromium, majors 91→148) and
#                    standalone single-line apps/agents that ship one linear version train with no
#                    parallel supported versions and no back-ports — azure_data_studio (1.x),
#                    azure_site_recovery (9.x). Without this they hit the default major.minor scope,
#                    which keys `introduced` to the fix's own minor and so drops every host on an
#                    earlier minor (e.g. ADS 1.47.0 missed CVE-2024-26203, fixed 1.48.0).
#   _ROLLING_MAJOR — the CPE mixes SCHEMES (VS Code editor 1.x + extensions 0.x/2024.x/2025.x;
#                    legacy EdgeHTML 10.x + Chromium 97+): scope to the major so a host is cumulative
#                    WITHIN its scheme but can't cross-match another (1.123 must not hit a 2025.x fix).
# Curated + conservative — extend only after checking a product's real version shape. Do NOT add a
# product that carries parallel lines under one CPE (office_2019 mixes Windows 16.0 + Mac 16.76;
# remote_desktop ships 1.2/2.0/10.2 platform clients; powershell has parallel 7.x LTS channels) —
# introduced="0" would cross-match those lines and false-positive.
_ROLLING_FULL  = ("edge_chromium", "azure_data_studio", "azure_site_recovery")
_ROLLING_MAJOR = ("visual_studio_code", "edge")


# MSRC joins the per-component builds of one remediation in five ways (all seen in the CVRF data):
# "2.0.50727.9068 & 3.0.30729.9065 & 4.8.4801.0", "… AND …", "4.8.9334.0 and 4.8.4802.0",
# "3.0.6920.8954; 2.0.50727.8970", "9.0.319, 9.0.122". Only "&" used to be split, so every
# .NET Framework remediation written with AND/and/; was dropped (no affected row at all) — e.g.
# all "Microsoft .NET Framework 3.5 AND 4.8 on Windows Server 2019" fixes since 2026-Aug.
_BUILD_LIST_SEP = re.compile(r"\s*(?:&|;|,|\band\b)\s*", re.IGNORECASE)


# .NET Framework packages list one build per CLR in a remediation ("2.0.50727.8990 AND 4.7.4152.0": the 3.5 package carries the
# 2.0 CLR, the 4.x package its own). Each build is its own affected range, scoped by its major.minor (2.0, 3.0, 4.7, 4.8 ...).
_DOTNET_CLR_BUILD = re.compile(r"^(?:2\.0\.50727|3\.0\.30729|3\.5\.30729|4\.\d+\.\d+)\.\d+$")


def _is_481_clr(build: str) -> bool:
    """True for a CLR build of .NET Framework 4.8.1 (4.8.9xxx and above; the 4.8 CLR stays 4.8.3xxx-4.8.4xxx)."""
    p = (build or "").split(".")
    return len(p) >= 3 and p[0] == "4" and p[1] == "8" and p[2].isdigit() and int(p[2]) >= 9000


def _norm_builds(fb: str, product: str) -> list:
    """All comparable builds of one MSRC FixedBuild: one per CLR for the .NET Framework, otherwise the single build of _norm_build."""
    fb = (fb or "").strip()
    if product in _DOTNET_PRODUCTS and _BUILD_LIST_SEP.search(fb):
        out = []
        for part in (x for x in _BUILD_LIST_SEP.split(fb) if x):
            if _DOTNET_CLR_BUILD.match(part) and part not in out:
                out.append(part)
        return out
    one = _norm_build(fb, product)
    return [one] if one else []


def _framework_lines(product_name: str) -> list:
    """The .NET Framework lines an MSRC product name covers: "... Framework 3.5 AND 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2016" -> 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2
    (+ 2.0 and 3.0, which ship inside the 3.5 package); [] when the name is no .NET Framework package."""
    m = re.search(r"\.NET Framework ([0-9][0-9A-Za-z./ ]*?) on ", product_name or "", re.IGNORECASE)
    if not m:
        return []
    lines = [x for x in re.split(r"\s+AND\s+|\s*/\s*", m.group(1), flags=re.IGNORECASE) if x]
    if "3.5" in lines:
        lines += [x for x in ("2.0", "3.0") if x not in lines]
    return lines


def _norm_build(fb: str, product: str):
    """MSRC FixedBuild → a comparable build, or None when it isn't build-matchable.

    - Click-to-Run Office auto-updates → MSRC gives a URL (not a build) → None (dropped;
      C2R has no fixed build to compare, so a build verdict would be a false positive).
    - MSI Office sometimes drops the leading "16.0." (e.g. "5215.1000") → restore it so it
      compares against the scanner's full build (16.0.MMMM.PPPP).
    """
    fb = (fb or "").strip()
    if _BUILD_LIST_SEP.search(fb):
        builds = [part for part in _BUILD_LIST_SEP.split(fb) if part]
        if product in _DOTNET_PRODUCTS:
            builds = [build for build in builds if build.startswith("4.")]
        if len(builds) != 1:
            return None
        fb = builds[0]
    if not _BUILD.match(fb):                       # URL / prose → not a build
        return None
    if fb.count(".") == 1 and any(o in product for o in _OFFICE):
        return "16.0." + fb
    if product in _DOTNET_PRODUCTS and _DOTNET_SDK.fullmatch(fb):
        return _DOTNET_SDK_RUNTIME.get(fb, fb)
    return fb


def _build_key(b: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in b.split("."))


def _product_cpes(doc: dict) -> dict:
    """ProductID → canonical CPE plus the source identity used to establish applicability."""
    out = {}
    for p in (doc.get("ProductTree") or {}).get("FullProductName") or []:
        pid, raw, name = p.get("ProductID"), p.get("CPE"), p.get("Value") or ""
        if not pid or "mariner" in name.lower():        # MS Linux → own distro, not a CPE
            continue
        key, source_version = cpe_norm.canonical(raw) if raw else (None, None)
        # A raw MSRC CPE can be syntactically valid but use a product spelling absent
        # from NVD (notably versioned SQL driver names). Its descriptive product name
        # remains useful only after the strict CPE lookup failed; `from_name` validates
        # its result against the same NVD dictionary.
        if not key:
            key = cpe_norm.from_name(name)
        if key:
            out[pid] = {
                "cpe": key,
                "product_id": str(pid),
                "product_name": name,
                "raw_cpe": raw,
                "source_version": source_version,
            }
    return out


def _platform_from_name(name: str) -> str | None:
    value = name.lower()
    server = re.search(r"windows server (\d{4})(\s*r2)?", value)
    if server:
        # Preserve the R2 identity: Server 2012 and 2012 R2 are distinct products with distinct KBs,
        # so the windows_product token must keep them apart (windows_server_2012 vs …_2012_r2).
        return f"windows_server_{server.group(1)}" + ("_r2" if server.group(2) else "")
    desktop = re.search(r"windows (\d+) version ([0-9a-z]+)", value)
    if desktop:
        return f"windows_{desktop.group(1)}_{desktop.group(2)}"
    return None


def _architecture_from_name(name: str) -> str | None:
    value = name.lower()
    if "arm64" in value:
        return "arm64"
    if "x64" in value:
        return "x64"
    if "32-bit" in value or "x86" in value:
        return "x86"
    return None


def _source_data(product: dict, remediation: dict) -> Json:
    subtype = str(remediation.get("SubType") or "")
    product_name = product["product_name"]
    cpe_product = product["cpe"].split(":")[4]
    framework_product = product["source_version"] if cpe_product in _DOTNET_PRODUCTS else None
    return Json({
        "msrc_product_id": product["product_id"],
        "msrc_product_name": product_name,
        "raw_cpe": product["raw_cpe"],
        "product_version": product["source_version"],
        "dotnet_framework_product": framework_product,
        "dotnet_framework_lines": _framework_lines(product_name) or None,
        "windows_product": _platform_from_name(product_name),
        "architecture": _architecture_from_name(product_name),
        "windows_installation_type": (
            "server_core" if "server core installation" in product_name.lower() else None
        ),
        "servicing_channel": "hotpatch" if "hotpatch" in subtype.lower() else "standard",
        "remediation_url": remediation.get("URL"),
    })


def _doc_rows(doc: dict):
    pmap = _product_cpes(doc)
    if not pmap:
        return
    for v in doc.get("Vulnerability") or []:
        cid = normalize(v.get("CVE") or "")
        if not cid:
            continue
        seen = set()
        for r in v.get("Remediations") or []:
            fb_raw = r.get("FixedBuild")
            if not fb_raw:
                # No FixedBuild → no comparable version. For Edge (Chromium) this is common: MSRC
                # only stamps a build for CVEs fixed in THIS release, leaving earlier-fixed Chromium
                # CVEs build-less. We can't tell which Edge release fixed a build-less CVE (that lives
                # only in Edge's release notes), so we don't invent one — inferring it caused false
                # positives on hosts already past the real (earlier) fix.
                continue
            sub = r.get("SubType")
            # the remediation carries the KB article that ships this FixedBuild (Type 2 →
            # Description.Value = "5043050"); surface it so the matcher can name the fix.
            kb_raw = str((r.get("Description") or {}).get("Value") or "").strip()
            kb = f"KB{kb_raw}" if kb_raw.isdigit() else None
            for pid in r.get("ProductID") or []:
                product = pmap.get(pid)
                if not product:
                    continue
                cpe = product["cpe"]
                for fb in _norm_builds(fb_raw, cpe.split(":")[4]):    # empty: URL (C2R auto-update) / non-build → not matchable, dropped
                    # Product IDs can share a CPE/build while differing by architecture,
                    # installation type, or servicing applicability. Keep those variants.
                    key = (cpe, fb, product["product_id"])
                    if key in seen:
                        continue
                    seen.add(key)
                    # scope to this build lineage so a different scheme under the same product
                    # can't cross-match (e.g. Office-for-Mac 16.55.x vs Windows-Office 16.0.x: a
                    # 16.0 host is below the 16.55 `introduced` and is skipped). Releases are keyed
                    # by major.minor (Office 16.0, SQL 15.0, Exchange 15.2) — EXCEPT the SQL drivers,
                    # whose release line is the major alone (ODBC 17.x, 18.x; .10 is a patch, not a
                    # release), so major.minor would wrongly drop e.g. a 17.5 host below a 17.10 fix.
                    prod = cpe.split(":")[4]
                    if prod in _ROLLING_FULL:
                        intro = "0"                       # monotonic single line → fully cumulative
                    elif prod in _ROLLING_MAJOR:
                        intro = fb.split(".")[0]          # mixed schemes → cumulative WITHIN the major
                    else:
                        n = 1 if ("odbc_driver" in prod or "ole_db_driver" in prod) else 2
                        intro = ".".join(fb.split(".")[:n])
                        # a 4.x build of a package that names several lines ("4.6.2/4.7/4.7.1/4.7.2") covers all of them: the range starts at the lowest
                        four = [l for l in _framework_lines(product["product_name"]) if l.startswith("4.")]
                        if prod in _DOTNET_PRODUCTS and fb.startswith("4.") and four:
                            # one range per CLR line: the 4.8.1 CLR is 4.8.9xxx, the 4.8 CLR 4.8.4xxx. A package can name builds of both ("4.8.4802.0 AND 4.8.9334.0"); they
                            # are two lines, not two fix tracks, so they must not share a range (a host that reaches the lower build would count as patched)
                            if _is_481_clr(fb):
                                intro = "4.8.9000"
                            else:
                                intro = min((".".join(l.split(".")[:2]) for l in four), key=_build_key)
                    yield row(cve_id=cid, coord="cpe", cpe23=cpe, package=cpe.split(":")[4],
                              introduced=intro, fixed=fb, fix_kb=kb, version_scheme="generic",
                              status=st.FIXED, status_raw=sub,
                              source=SOURCE, status_source="own", origin=ORIGIN,
                              source_data=_source_data(product, r))


def _derive_sql_tracks(rows: list) -> list:
    """Fill SQL Server's missing GDR/CU sibling build.

    SQL Server ships every monthly security update under TWO build numbers — GDR (security-only,
    15.0.2xxx) and CU (cumulative, 15.0.4xxx) — that fix the same CVEs. MSRC sometimes lists only
    one for a given CVE (e.g. CVE-2024-29047 → only the CU build 15.0.4360.2), so a host on the
    other track is a false positive: it is patched, but only the other track's fix build is known.

    Both builds of one update always co-occur on the CVEs that DO carry both, giving a 1:1
    build pairing (15.0.4360.2 ↔ 15.0.2110.4, …). Learn that pairing and, for any (CVE, product)
    that lists only one build, add the proven sibling. Strictly data-driven (the sibling is the
    real build MSRC itself shipped for that update) and ambiguity-guarded (a build that pairs
    with more than one distinct sibling is skipped).
    """
    def is_sql(r):
        return r[_CPE_I] and "sql_server" in r[_CPE_I] and r[_FIXED_I]

    builds_by_cp = defaultdict(set)          # (cve, cpe) -> {fixed builds}
    for r in rows:
        if is_sql(r):
            builds_by_cp[(r[_CVE_I], r[_CPE_I])].add(r[_FIXED_I])

    sib = defaultdict(set)                    # build -> co-occurring builds (same major.minor)
    for builds in builds_by_cp.values():
        for a in builds:
            for b in builds:
                if a != b and a.split(".")[:2] == b.split(".")[:2]:
                    sib[a].add(b)
    pair = {a: next(iter(s)) for a, s in sib.items() if len(s) == 1}   # unambiguous 1:1 only

    extra, seen = [], set()
    for r in rows:
        if not is_sql(r):
            continue
        s = pair.get(r[_FIXED_I])
        if not s or s in builds_by_cp[(r[_CVE_I], r[_CPE_I])]:
            continue
        key = (r[_CVE_I], r[_CPE_I], s)
        if key in seen:
            continue
        seen.add(key)
        d = list(r)
        d[_FIXED_I] = s
        d[_INTRO_I] = ".".join(s.split(".")[:2])
        d[_KB_I] = None          # sibling build ships under its own KB, which we don't know here
        extra.append(tuple(d))
    return extra


def _collapse_cumulative(rows: list) -> list:
    """Cumulative products (Edge, VS Code — ONE linear line) get the same CVE re-published across
    monthly MSRC files with a HIGHER fix build (e.g. VS Code CVE-2026-41109 → 1.119.1 in May, then
    1.128.1 in July). Both become fix tracks under the same `introduced`, and match_cpe only flags
    when the host is below ALL of them — so a host between the old and new fix (1.121.0 ≥ 1.119.1)
    is wrongly cleared by the stale build. Keep only the highest fix per line so the authoritative
    (latest) build wins. _ROLLING_FULL → per (cve, cpe); _ROLLING_MAJOR → per (cve, cpe, major),
    since different majors are genuinely separate ranges there. Non-cumulative products (Office
    parallel lines) are untouched — their multiple fixes are real distinct tracks.
    """
    def _line_key(r):
        # Only _ROLLING_MAJOR (VS Code): MSRC re-publishes the same CVE across months with a higher
        # build and the earlier one is superseded → keep the max within the major. Edge
        # (_ROLLING_FULL) is NOT collapsed — one MSRC file lists many real Edge releases, each the
        # true fix for its CVEs; collapsing would clobber a CVE's real (earlier) build with a later
        # unrelated one and false-positive hosts in between.
        prod = (r[_CPE_I] or "").split(":")[4] if r[_CPE_I] else ""
        if prod in _ROLLING_MAJOR:
            return (r[_CVE_I], r[_CPE_I], r[_FIXED_I].split(".")[0])
        return None                                    # Edge / non-cumulative → never collapsed

    best = {}
    for r in rows:
        if not r[_FIXED_I]:
            continue
        k = _line_key(r)
        if k and (k not in best or _build_key(r[_FIXED_I]) > _build_key(best[k])):
            best[k] = r[_FIXED_I]
    out = []
    for r in rows:
        k = _line_key(r) if r[_FIXED_I] else None
        if k and r[_FIXED_I] != best[k]:               # drop the stale (non-max) fix on this line
            continue
        out.append(r)
    return out


def _load_dotnet_sdk_runtime(base: Path) -> None:
    """SDK version → runtime version from the stored .NET releases.json files."""
    _DOTNET_SDK_RUNTIME.clear()
    for f in glob.glob(str(base / "dotnet" / "*.json")):
        try:
            releases = json.loads(Path(f).read_bytes()).get("releases") or []
        except Exception:
            continue
        for rel in releases:
            runtime = (rel.get("runtime") or {}).get("version")
            for sdk in [rel.get("sdk") or {}, *(rel.get("sdks") or [])]:
                if runtime and sdk.get("version"):
                    _DOTNET_SDK_RUNTIME[sdk["version"]] = runtime


def extract(conn, dirs):
    cpe_norm.load(conn)
    base = Path(dirs["microsoft"])
    _load_dotnet_sdk_runtime(base)
    rows = []
    for f in sorted(glob.glob(str(base / "*.json"))):
        try:
            doc = json.loads(Path(f).read_bytes())
        except Exception:
            continue
        rows.extend(_doc_rows(doc))
    rows.extend(_derive_sql_tracks(rows))     # add SQL GDR/CU sibling builds MSRC left out
    rows = _collapse_cumulative(rows)         # Edge/VS Code: keep only the latest fix per line
    yield from rows
