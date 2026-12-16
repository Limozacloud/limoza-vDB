"""The one place for names the MATCHER translates: what a scanner calls a component -> what its advisories
are filed under. The counterpart for the import is ``ingest.affected_mapper``.

Glance reports a component as a PURL and/or a CPE. The VDB files advisories under names that do not
always match (NVD renamed ``f5:nginx`` to ``f5:nginx_open_source``; EPEL ``ansible`` only exists as a
CPE). A row in ``ENTRIES`` below closes such a gap:

    (kind, key, target, mode, version, reason)

kind     what ``key`` is matched against (lower case, backslashes ignored)
           cpe        vendor:product of the component's CPE        "f5:nginx"
           purl_name  purl type/name, any namespace                "rpm/ansible"
           purl_base  purl without version and qualifiers          "pkg:npm/@next/env"
           file       file name of the component (name or path)    "curl.exe"
target   the identity to ask in addition: a CPE or a PURL, ``{version}`` is replaced (see version)
mode     "fallback"  ask only when the component's own identity found nothing
         "merge"     always ask and add the CVEs that are new
version  "as-is"          the component version
         "upstream"       version without epoch and distro release (1:2.8.0-2.el7 -> 2.8.0)
         "as-is-or-purl"  the component version, else the version written in the purl
reason   short text shown as ``identity_source`` (the evidence for the row: advisory, NVD name, ticket)

A mapped component also lifts the "third-party build" shortcut (see ``match.is_third_party_build``).
Rules that need logic instead of a name (a jar file name that must carry the same version) stay in
``_rules`` below the table, so there is still one place.

Before adding a row run the identity through ``/match`` and check that the CVEs are the right ones:
a CPE with another version scheme (libjpeg-turbo 3.x vs IJG libjpeg) produces false positives.
``tests/test_matcher_mapper.py`` checks every row for a valid kind, mode, version rule and target.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

from ingest.affected_mapper import MS_DOTNET_ALIASES

# Oracle Java: NVD names (jre, jdk, openjdk) are read together with the records of Oracle's own CNA.
JAVA_PRODUCTS = {"jre", "jdk", "openjdk"}
JAVA_CNA_PRODUCT = "java_se"


def cpe_product(vendor: str, product: str, update: str) -> tuple:
    """(product, update) of a scanned CPE as ``affected`` stores it."""
    # Modern .NET (Core) is filed under the shared `.net_framework` product in our affected rows
    # (the import folds `.net`/`dotnet_framework`, see affected_mapper). Mirror that here so a scanned
    # `.net` CPE (glance's modern-runtime identity) lands on those rows instead of missing entirely.
    if vendor == "microsoft" and product in MS_DOTNET_ALIASES:
        product = ".net_framework"
    # INTERMEDIATE (remove with GH #66): glance bakes R2/SP into the Windows product name
    # (windows_server_2012_r2) instead of the NVD form our affected rows use (product
    # windows_server_2012 + update field r2 / sp2). Fold the suffix into the update field so it
    # resolves. 2008 R2 -> update r2, 2008 SP2 -> update sp2 (data-confirmed).
    if vendor == "microsoft" and product.startswith("windows") and update == "*":
        m = re.match(r"(.+?)_(r2|sp\d+)$", product)
        if m:
            product, update = m.group(1), m.group(2)
    return product, update

KINDS = {"cpe", "purl_name", "purl_base", "file"}
MODES = {"fallback", "merge"}
VERSIONS = {"as-is", "upstream", "as-is-or-purl"}


@dataclass(frozen=True)
class Mapped:
    identity: str      # CPE or PURL to ask
    version: str       # version to ask it with
    reason: str
    mode: str          # fallback | merge


def _plain(value: str) -> str:
    return (value or "").replace("\\", "").strip().lower()


_N = "nvd_renamed_nginx_open_source"
_NGINX = "cpe:2.3:a:f5:nginx_open_source:{version}:*:*:*:*:*:*:*"
_CURL = "cpe:2.3:a:haxx:curl:{version}:*:*:*:*:*:*:*"
_ODBC = "cpe:2.3:a:microsoft:odbc_driver_for_sql_server:{version}:*:*:*:*:windows:*:*"
_OLEDB = "cpe:2.3:a:microsoft:ole_db_driver_for_sql_server:{version}:*:*:*:*:*:*:*"

# (kind, key, target, mode, version, reason)
_TABLE: list[tuple[str, str, str, str, str, str]] = [
    # --- carried over from the old component_map.py ---
    # EPEL/Fedora build of Ansible; RHSA-2019:3928 (CVE-2019-14864) is filed under redhat:ansible.
    ("purl_name", "rpm/ansible", "cpe:2.3:a:redhat:ansible:{version}:*:*:*:*:*:*:*", "fallback", "upstream", "component_map"),
    # --- carried over from the old component_alias.py (legacy inventory identities) ---
    ("purl_base", "pkg:npm/@next/env", "pkg:npm/next@{version}", "fallback", "as-is-or-purl", "legacy_next_env"),
    ("purl_base", "pkg:maven/log4j/log4j", "cpe:2.3:a:apache:log4j:{version}:*:*:*:*:*:*:*", "fallback", "as-is", "legacy_maven_log4j"),
    ("purl_base", "pkg:generic/curl", _CURL, "fallback", "as-is", "legacy_curl"),
    ("file", "curl.exe", _CURL, "fallback", "as-is", "legacy_curl"),
    ("purl_base", "pkg:generic/odbc-driver-sql-server", _ODBC, "fallback", "as-is", "legacy_sql_odbc_driver"),
    ("file", "msodbcsql17.dll", _ODBC, "fallback", "as-is", "legacy_sql_odbc_driver"),
    ("file", "msodbcsql18.dll", _ODBC, "fallback", "as-is", "legacy_sql_odbc_driver"),
    ("purl_base", "pkg:generic/oledb-driver-sql-server", _OLEDB, "fallback", "as-is", "legacy_sql_ole_db_driver"),
    ("file", "msoledbsql.dll", _OLEDB, "fallback", "as-is", "legacy_sql_ole_db_driver"),
    # (log4j-<version>.jar is a rule with logic, see _rules below)
    # --- Glance writes the old NVD names, NVD files the CVEs under the new ones ---
    # nginx: glance classifier nginx-binary writes f5:nginx and nginx:nginx; NVD files the current CVEs under
    # f5:nginx_open_source (nginx.org/en/security_advisories.html: vulnerable 1.25.0-1.31.8 for CVE-2026-121810).
    ("cpe", "f5:nginx", _NGINX, "merge", "as-is", _N),
    ("cpe", "nginx:nginx", _NGINX, "merge", "as-is", _N),
    # Oracle Database: glance writes oracle:database, NVD and Oracle file the CVEs under oracle:database_server.
    ("cpe", "oracle:database", "cpe:2.3:a:oracle:database_server:{version}:*:*:*:*:*:*:*", "merge", "as-is", "oracle_database_server"),
    # Trend Micro Deep Security: glance reads the display name "Deep Security Agent", NVD files it as deep_security_agent.
    ("cpe", "trendmicro:deep_security", "cpe:2.3:a:trendmicro:deep_security_agent:{version}:*:*:*:*:*:*:*", "merge", "as-is", "deep_security_agent"),
]

ENTRIES: list[dict] = [
    {"kind": k, "key": _plain(key), "target": t, "mode": m, "version": v, "reason": r}
    for (k, key, t, m, v, r) in _TABLE
]


def upstream_version(version: str) -> str:
    """Package version without epoch and distro release: ``1:2.8.0-2.el7`` -> ``2.8.0``."""
    version = re.sub(r"^\d+:", "", (version or "").strip())
    return re.split(r"[-~+]", version, maxsplit=1)[0]


def _purl_base(value: str) -> str:
    """purl without qualifiers and version. Only the LAST segment carries ``@version``: scoped npm
    names (``pkg:npm/@next/env@14.2.3``) have an ``@`` in the namespace."""
    head, sep, last = value.split("?", 1)[0].rpartition("/")
    return (head + sep + last.split("@", 1)[0]).lower()


def _purl_version(value: str) -> str:
    last = value.split("?", 1)[0].rsplit("/", 1)[-1]
    return unquote(last.split("@", 1)[1]) if "@" in last else ""


def _names(component: dict) -> set[str]:
    values = {str(component.get("name") or "").strip().lower()}
    path = str(component.get("path") or "").strip()
    if path:
        values.add(path.replace("\\", "/").rsplit("/", 1)[-1].lower())
    return values - {""}


def _cpe_vp(cpe: str) -> str:
    p = (cpe or "").split(":")
    return "%s:%s" % (_plain(p[3]), _plain(p[4])) if len(p) > 5 and p[0].lower() == "cpe" else ""


_LOG4J_JAR = re.compile(r"^log4j-(\d+(?:\.\d+)+)\.jar$", re.I)


def _numeric_parts(value: str) -> tuple[int, ...] | None:
    parts = value.split(".")
    if not parts or not all(p.isdigit() for p in parts):
        return None
    nums = [int(p) for p in parts]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    return tuple(nums)


def _rules(component: dict, version: str) -> list[Mapped]:
    """Rules that need logic. log4j-<v>.jar maps to Apache log4j only when <v> is the component version."""
    out = []
    for name in _names(component):
        m = _LOG4J_JAR.fullmatch(name)
        if m and version and _numeric_parts(m.group(1)) is not None \
                and _numeric_parts(m.group(1)) == _numeric_parts(version):
            out.append(Mapped(f"cpe:2.3:a:apache:log4j:{version}:*:*:*:*:*:*:*", version, "legacy_log4j_filename", "fallback"))
    return out


def mapped_identities(component: dict, ident: str, version: str) -> list[Mapped]:
    """Extra identities to ask for this component, in table order. Empty when it is not in the table."""
    from ingest.match import parse_purl

    version = (version or "").strip()
    raw_purl = str(component.get("purl") or "")
    cpe = str(component.get("cpe") or "") or (ident if ident.startswith("cpe:") else "")
    base, names, vp = _purl_base(raw_purl), _names(component), _cpe_vp(cpe)
    ptype = pname = ""
    if ident.startswith("pkg:"):
        try:
            ptype, pname, _, _, _ = parse_purl(ident)
            ptype, pname = ptype.lower(), (pname or "").lower()
        except Exception:
            pass
    out: list[Mapped] = []
    for e in ENTRIES:
        k = e["key"]
        hit = ((e["kind"] == "cpe" and vp == k) or (e["kind"] == "purl_name" and f"{ptype}/{pname}" == k)
               or (e["kind"] == "purl_base" and base == k) or (e["kind"] == "file" and k in names))
        if not hit:
            continue
        if e["version"] == "upstream":
            ver = upstream_version(version or _purl_version(ident))
        elif e["version"] == "as-is-or-purl":
            ver = version or _purl_version(raw_purl)
        else:
            ver = version
        if not ver:
            continue
        target = e["target"].replace("{version}", ver)
        if target != ident:
            out.append(Mapped(target, ver, e["reason"], e["mode"]))
    out += _rules(component, version)
    seen, uniq = set(), []
    for m in out:                                   # a purl and a file rule may name the same target
        if m.identity not in seen:
            seen.add(m.identity)
            uniq.append(m)
    return uniq
