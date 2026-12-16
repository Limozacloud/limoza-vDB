"""The one place for names the IMPORT translates: what a source calls a product -> what ``affected`` stores.

The counterpart for /match requests (what a scanner calls a component -> what ``affected`` stores) is
``ingest.matcher_mapper``. A change here shows after the next import (``vdb affected``).

No imports from the rest of the package: extractors and the matcher both read it.
"""
from __future__ import annotations

import re

# --- CNA records without a CPE: (vendor, product) of the record -> NVD CPE ---------------------------
# Some CNAs identify the product by NAME only (no `cpes` field) but carry rich per-branch
# version ranges that NVD collapses to a single mainline fix — e.g. the PSF/CPython records
# give the real backport fix per branch ("< 3.13.14", "< 3.14.5") where NVD keeps only
# "fixed 3.15.0". Map those (vendor, product) names to a CPE we can validate against NVD so the
# per-branch ranges land in the cpe lane. The matcher's reach-any-fix-track logic then lets a
# patched 3.13.14 host clear the NVD "< 3.15.0" row. Conservative/curated — extend per verified CNA.
VENDOR_CPE = {
    ("python software foundation", "cpython"): "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*",
    # JetBrains' CNA lists the IDEs by name with exact per-branch ranges (2026.2 < 2026.2.4, ...);
    # NVD analysis follows weeks later. Only the products glance detects are mapped.
    ("jetbrains", "pycharm"): "cpe:2.3:a:jetbrains:pycharm:*:*:*:*:*:*:*:*",
    # The Apache CNA gives the exact range (e.g. 2.4.17 through 2.4.71) the day the CVE is published; NVD adds its
    # CPE configuration days or weeks later. Until then the binary-walk (L2) Apache would not match at all.
    ("apache software foundation", "apache http server"): "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
}

# --- CPE product names that are not in the NVD dictionary --------------------------------------------
# Modern .NET is filed under `.net_framework`; the matcher mirrors this fold for scanned CPEs.
MS_DOTNET_ALIASES = {".net", "dotnet_framework"}


# (vendor, product) as a source writes it -> the product ``affected`` stores. For names that are not in
# the NVD dictionary and would be dropped.
CPE_PRODUCT_RENAMES = {
    # Oracle's CNA builds "<family>_-_<component>". XML DB is a mandatory part of every database since
    # 12.1, so this component (and only this one) is the database itself.
    ("oracle", "database_-_xml_database"): "database_server",
}


def rename_product(vendor: str, product: str) -> str:
    """Spellings that are replaced before anything else is tried."""
    if vendor == "microsoft" and re.fullmatch(r"\.net_\d+\.\d+_installed_on_[a-z_]+", product):
        # MSRC 2026-Oct per-OS products (".NET 8.0 installed on Linux") are plain .NET; the
        # platform stays in the MSRC product name the matcher reads.
        return ".net"
    return CPE_PRODUCT_RENAMES.get((vendor, product), product)


def preferred_products(vendor: str, product: str) -> list:
    """Names tried BEFORE the product's own name."""
    out = []
    if vendor == "microsoft" and product in MS_DOTNET_ALIASES:
        # MSRC uses `.net` for framework bundles while Glance and NVD use
        # `.net_framework`. Keep one scanner-facing identity for both spellings.
        out.append(".net_framework")
    if vendor == "microsoft" and product in {".windows_sdk", "windows_sdk"}:
        # MSRC writes the SDK as ".windows_sdk" (and "Windows SDK" by name); NVD and scanners
        # use the long product name. Without this alias MSRC's SDK fixes are dropped as
        # "not in the NVD dictionary" (CVE-2025-47962, CVE-2026-21219).
        out.append("windows_software_development_kit")
    return out


def fallback_products(product: str) -> list:
    """Names tried AFTER every other spelling."""
    # MSRC names the supported SharePoint editions `sharepoint_server_2016` / `_2019`, while
    # NVD and scanners use the shared `sharepoint_server` product (the edition lives outside the
    # product field). Keep this SharePoint-only and last-resort: products whose year-suffixed name
    # exists in NVD (for example sql_server_2019 and office_2019) must retain their exact identity.
    sharepoint = re.fullmatch(r"(sharepoint_server)_(?:2016|2019)", product)
    return [sharepoint.group(1)] if sharepoint else []


# --- human product names (MSRC entries without a CPE): (vendor, words that must all occur, product) ----
# MSRC occasionally supplies a versioned/non-NVD CPE for these driver products. Do not let their human
# name collapse into the SQL Server engine family: the drivers have independent version lines and
# fixes. The product must still exist in the NVD CPE dictionary.
NAMED_PRODUCTS = [
    ("microsoft", ("odbc", "driver", "sql server"), "odbc_driver_for_sql_server"),
    ("microsoft", ("ole db", "driver", "sql server"), "ole_db_driver_for_sql_server"),
]

# --- Broadcom (VMware) ---------------------------------------------------------------------------------
# matrix product / component name (lower case) → NVD vendor:product. Extend per product after checking
# that its fixed versions are plain versions.
BROADCOM_PRODUCTS = {
    "vmware tools": ("vmware", "tools"),
    "vmware workstation": ("vmware", "workstation"),
    "vmware workstation pro": ("vmware", "workstation"),
    "vcenter": ("vmware", "vcenter_server"),
    "vmware vcenter": ("vmware", "vcenter_server"),
    "esx": ("vmware", "esxi"),
    "vmware esx": ("vmware", "esxi"),
}
# NVD files ESXi as an operating system (cpe:2.3:o:vmware:esxi), everything else here as an application
BROADCOM_PART = {"esxi": "o"}

# --- Oracle patch update advisories (CSAF) --------------------------------------------------------------
ORACLE_DATABASE_CPE = "cpe:2.3:a:oracle:database_server:*:*:*:*:*:*:*:*"
# The components of "Oracle Database Server" that every installation has ("" = none named). Optional ones
# (Java VM, Spatial, Text, ...), clusterware and bundled tools stay out until a scanner reports them.
ORACLE_DATABASE_COMPONENTS = {"", "RDBMS", "Core RDBMS", "Database", "Database Core", "Oracle Database",
                              "Oracle Database Core", "XML Database"}

# --- Node.js security-wg has no CPE of its own --------------------------------------------------------
NODEJS_CPE = "cpe:2.3:a:nodejs:node.js:0:*:*:*:*:*:*:*"

# --- advisory ecosystem name -> purl type --------------------------------------------------------------
# GHSA and OSV ecosystem names:
ECOSYSTEM_PURL_TYPE = {
    "PyPI": "pypi", "npm": "npm", "Maven": "maven", "Go": "golang",
    "RubyGems": "gem", "crates.io": "cargo", "NuGet": "nuget",
    "Packagist": "composer", "Pub": "pub", "Hex": "hex", "Hackage": "hackage",
    "SwiftURL": "swift", "Bitnami": "bitnami", "GitHub Actions": "github",
}
# the lower-case names of GitHub's per-repository advisory API:
REPO_ECOSYSTEM_PURL_TYPE = {
    "pip": "pypi", "npm": "npm", "maven": "maven", "go": "golang", "rubygems": "gem",
    "cargo": "cargo", "nuget": "nuget", "composer": "composer", "pub": "pub",
    "erlang": "hex", "swift": "swift",
}
