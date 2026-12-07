"""Strict evidence scope for CPE products with a reviewed inventory-to-vendor identity."""
import re

from univers.versions import MavenVersion, NugetVersion

from ingest.affected.cpe_norm import msrc_runtime


_RELEASE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:\.0)?")
_PREVIEW = re.compile(r"11\.0\.[0-9]+-(?:preview|rc)\.[0-9]+(?:\.[0-9]+)*")


def _platform(value):
    if re.fullmatch(r"windows(?:_[a-z0-9_]+)?", value):
        return "windows"
    return {"linux": "linux", "mac_os": "macos", "macos": "macos", "mac_os_x": "macos"}.get(value)


def installation_scope(cpe, supplied):
    """Reconcile only this installation's CPE and inventory, never request-level host defaults."""
    fields = cpe.lower().split(":")
    target, arch, installation = ("" if fields[i] in ("*", "-") else fields[i] for i in (10, 11, 9))
    values = {"platform": _platform(target), "architecture": arch,
              "windows_product": target if target.startswith("windows_") else "",
              "windows_installation_type": installation}
    if supplied is not None and not isinstance(supplied, dict):
        return {}, "invalid_installation_context"
    for k, v in (supplied or {}).items():
        if k not in values or not isinstance(v, str) or not re.fullmatch(r"[\w-]+", v, re.ASCII):
            return {}, "invalid_installation_context"
        v = v.lower()
        if k == "platform":
            if v not in {"windows", "linux", "macos", "mac_os", "mac_os_x"}:
                return {}, "invalid_installation_context"
            v = _platform(v)
        if k == "windows_product" and not re.fullmatch(r"windows_[a-z0-9_]+", v):
            return {}, "invalid_installation_context"
        if k == "windows_installation_type" and v not in {"client", "server", "server_core"}:
            return {}, "invalid_installation_context"
        if values[k] and v != values[k]:
            return {}, f"{k}_conflict"
        values[k] = v
    if target and not _platform(target):
        return {}, "missing_or_unknown_platform"
    if values["windows_product"]:
        if values["platform"] not in (None, "windows"):
            return {}, "platform_conflict"
        values["platform"] = "windows"
    if (supplied or {}).get("windows_installation_type") and values["platform"] != "windows":
        return {}, "platform_conflict"
    if fields[3:5] == ["microsoft", ".net"] and not values["platform"]:
        return {}, "missing_or_unknown_platform"
    return {k: v for k, v in values.items() if v}, None


def observation_reason(cpe, purl, version):
    """The findings matcher accepts abbreviated CPEs and version overrides; proof does not."""
    fields = cpe.lower().split(":")
    if (len(fields) != 13 or fields[:2] != ["cpe", "2.3"] or fields[2] not in {"a", "o", "h"}
            or "\\" in cpe or any(not f for f in fields)):
        return "invalid_cpe"
    product = {("a", "microsoft", ".net"): "dotnet", ("a", "google", "brotli"): "brotli"}.get(tuple(fields[2:5]))
    if not product:
        return "cpe_identity"
    observed = fields[5]
    if not (_RELEASE.fullmatch(observed) or (product == "dotnet" and _PREVIEW.fullmatch(observed))):
        return "uncomparable_version"
    if version and version != observed:
        return "version_conflict"
    if product == "dotnet" and not purl:
        return "ambiguous_runtime_identity"  # desktop inventory can carry the very same CPE
    if purl and purl != f"pkg:generic/{product}@{observed}":
        return "version_conflict" if purl.startswith(f"pkg:generic/{product}@") else "generic_identity"
    if fields[6:9] != ["*", "*", "*"]:
        return "unsupported_cpe_qualifiers"
    if not all(re.fullmatch(r"[a-z0-9._-]+|\*", f) for f in fields[9:]):
        return "invalid_cpe"
    if product == "brotli":
        return None
    # Glance _runtime_family emits MAJOR.0.0, including for e.g. 3.1.32.
    # It corroborates identity only; it is never a version or a release stream.
    if fields[12] not in ("*", "-", observed.split(".")[0] + ".0.0"):
        return "product_conflict"
    return None


def record_scope(version, record, context):
    """Return no record for a demonstrably foreign product, not for an ambiguous one."""
    data = record["applicability"]["source_data"]
    stream = ".".join(version.split(".")[:2])
    if record["cpe23"].startswith("cpe:2.3:a:google:brotli:"):
        if record["source"] != "nvd" or data.get("criteria") != record["cpe23"]:
            return "unverified_product"
        # A range that crosses streams cannot be dismissed as someone else's range.
        bounds = [v for v in (record["introduced"], record["fixed"], record["last_affected"]) if v]
        if (len(bounds) == 2 and all(_RELEASE.fullmatch(v) for v in bounds)
                and len({tuple(v.split(".")[:2]) for v in bounds}) == 1):
            if ".".join(bounds[0].split(".")[:2]) != stream:
                return None
        return "in_scope"
    runtime = msrc_runtime(data.get("raw_cpe"), data.get("msrc_product_name"))
    if record["source"] != "microsoft" or not runtime or not data.get("msrc_product_id"):
        return "unverified_product"
    platform = context.get("platform")
    if platform == "macos":
        platform = "mac_os"
    if runtime != (stream, platform):
        return None
    if record["applicability"]["state"] != "applicable":
        return "ambiguous_applicability"
    return "in_scope"


def range_outcome(version, record):
    """Compare only complete, consistent numeric bounds from the installed stream."""
    lo, fix, last = (record[k] for k in ("introduced", "fixed", "last_affected"))
    stream = version.split(".")[:2]
    source_lo = record["applicability"]["source_data"].get("affected_from")
    if not lo or not source_lo:
        return "missing_lower_bound"
    nuget = record["version_scheme"] == "nuget"
    compare = NugetVersion if nuget else MavenVersion
    if (record["version_scheme"] not in ("generic", "nuget") or (fix and last)
            or any(not (re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+){0,2}", v) or (nuget and _PREVIEW.fullmatch(v)))
                   or v.split(".")[:2] != stream for v in (version, lo, source_lo, fix, last) if v)):
        return "uncomparable"
    installed, lower = compare(version), compare(lo)
    if (compare(source_lo) != lower or (fix and compare(fix) <= lower)
            or (last and compare(last) < lower)):
        return "uncomparable"
    meets_fix = bool(fix and installed >= compare(fix))
    inside = installed >= lower and not meets_fix and not (last and installed > compare(last))
    status = record["status"]
    if status in ("not_affected", "wont_fix"):
        return status if inside else "statement_out_of_range"
    if status not in ("affected", "fixed") or (status == "fixed" and not fix):
        return "unknown_status"
    if inside:
        return "affected"
    return "meets_fix" if meets_fix else "outside_range"


def verdict(records, finding):
    outcomes = {r["outcome"] for r in records}
    if not outcomes:
        return "no_record"
    if "affected" in outcomes:
        return "vulnerable" if finding and not outcomes & {"meets_fix", "not_affected"} else "inconclusive"
    if finding:
        return "inconclusive"
    if outcomes == {"suppressed"}:
        return "suppressed"
    if outcomes == {"wont_fix"}:
        return "wont_fix"
    if outcomes <= {"meets_fix", "outside_range", "not_affected"}:
        return "fixed" if "meets_fix" in outcomes else "not_affected"
    return "inconclusive"
