"""Published .NET 11 package ranges from Microsoft's Brotli advisory (not SDK build numbers)."""
from collections import defaultdict

from psycopg2.extras import Json

from ingest.affected import row

CVE = "CVE-2026-111497"
REFERENCE = "https://github.com/dotnet/announcements/issues/494"
FIX = "11.0.0-rc.3.26522.148"
RUNTIME_FROM = "11.0.0-preview.1"
AOT_FROM = "11.0.0-preview.1.26104.118"
RUNTIME = "Microsoft.NETCore.App.Runtime."
_RIDS = {
    "": """android-arm android-arm64 android-x64 browser-wasm ios-arm64 iossimulator-arm64 iossimulator-x64
           linux-arm linux-arm64 linux-bionic-arm64 linux-bionic-x64 linux-musl-arm linux-musl-arm64 linux-musl-x64
           linux-x64 maccatalyst-arm64 maccatalyst-x64 osx-arm64 osx-x64 tvos-arm64 tvossimulator-arm64
           tvossimulator-x64 win-arm64 win-x64 win-x86""",
    "Mono.": """android-arm android-arm64 android-x64 android-x86 browser-wasm ios-arm64 iossimulator-arm64
                iossimulator-x64 maccatalyst-arm64 maccatalyst-x64 multithread.browser-wasm tvos-arm64
                tvossimulator-arm64 tvossimulator-x64 wasi-wasm""",
    "NativeAOT.": """android-arm android-arm64 android-x64 ios-arm64 iossimulator-arm64 iossimulator-x64
                     linux-arm linux-arm64 linux-bionic-arm linux-bionic-arm64 linux-bionic-x64 linux-musl-arm
                     linux-musl-arm64 linux-musl-x64 linux-x64 maccatalyst-arm64 maccatalyst-x64 osx-arm64
                     osx-x64 tvos-arm64 tvossimulator-arm64 tvossimulator-x64 win-arm64 win-x64 win-x86""",
}


def package_ranges():
    yield "Microsoft.DotNet.ILCompiler", AOT_FROM
    for flavor, rids in _RIDS.items():
        for rid in rids.split():
            yield RUNTIME + flavor + rid, AOT_FROM if flavor == "NativeAOT." else RUNTIME_FROM


def nuget_rows():
    for package, lower in package_ranges():
        yield row(cve_id=CVE, coord="purl", ecosystem="nuget", package=package, purl="pkg:nuget/" + package,
                  introduced=lower, fixed=FIX, version_scheme="nuget", status="fixed",
                  source="microsoft", status_source="own", origin="microsoft",
                  source_data=Json({"range_reference": REFERENCE, "package": package, "affected_from": lower}))


def runtime_rows(product, remediation, source_data, kb):
    """Project only the ordinary shared runtime. All listed Linux ABIs in each group have the same bounds."""
    platform = {"windows": "win", "linux": "linux", "mac_os": "osx"}[product["runtime"][1]]
    by_arch = defaultdict(list)
    for rid in _RIDS[""].split():
        if rid.startswith(platform + "-"):
            by_arch[rid.rsplit("-", 1)[1]].append(RUNTIME + rid)
    for arch, packages in by_arch.items():
        data = dict(source_data, architecture=arch, runtime_packages=packages, affected_from=RUNTIME_FROM,
                    range_reference=REFERENCE, msrc_fixed_build=remediation["FixedBuild"])
        yield row(cve_id=CVE, coord="cpe", cpe23=product["cpe"], package=product["cpe"].split(":")[4],
                  introduced=RUNTIME_FROM, fixed=FIX, fix_kb=kb, version_scheme="nuget", status="fixed",
                  status_raw=remediation.get("SubType"), source="microsoft", status_source="own",
                  origin="microsoft", source_data=Json(data))
