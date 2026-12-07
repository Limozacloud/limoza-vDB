import pytest

from ingest import api
from ingest.affected import COLS, cpe_norm
from ingest.affected.sources import dotnet_brotli, microsoft, nvd


CVE = "CVE-2026-111497"
OTHER = "CVE-2026-12345"


def runtime(version="8.0.33", target="windows_server_2022", arch="x64", name="dotnet"):
    return {"purl": f"pkg:generic/{name}@{version}", "version": version,
            "cpe": f"cpe:2.3:a:microsoft:.net:{version}:*:*:*:server:{target}:{arch}:*"}


def record(stream="8.0", fixed="8.0.33", platform="windows", rid=101, **fields):
    source = {"msrc_product_id": str(rid), "msrc_product_name": f".NET {stream} installed on {platform.replace('_', ' ')}",
              "raw_cpe": f"cpe:2.3:a:microsoft:.net_{stream}_installed_on_{platform}:*:*:*:*:*:*:*:*",
              "affected_from": stream + ".0", **fields}
    return (CVE, "microsoft", stream, fixed, None, "generic", "fixed", None, ".net_framework", source, rid)


@pytest.fixture
def bulk(monkeypatch):
    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def cursor(self):
            return self

        def execute(self, sql, params):
            self.cpe = "FROM affected WHERE coord = 'cpe'" in sql
            self.with_ids = "source_data, id" in sql
            self.package = params[1] if not self.cpe else None
            self.source_data = "id, source_data" in sql

        def fetchall(self):
            if not self.cpe:
                selected = (rows.get(self.package, []) if isinstance(rows, dict) else [])
                return selected if self.source_data else [r[:-1] for r in selected]
            return rows if self.with_ids else [r[:-1] for r in rows]

        def close(self):
            pass

    def run(vendor_rows, components, cves=(CVE,), curations=None, host=None):
        nonlocal rows
        rows = vendor_rows
        monkeypatch.setattr(api, "get_conn", Connection)
        monkeypatch.setattr(api, "load_curations", lambda _: curations or {})
        return api._bulk_match(components, host=host, evidence_cves=list(cves))

    rows = []
    return run


@pytest.mark.parametrize("version,verdict", [
    ("8.0.32", "vulnerable"), ("8.0.33", "fixed"), ("8.0.34", "fixed"),
    ("6.0.36", "no_record"), ("11.0.0", "no_record"),
])
def test_runtime_evidence_is_per_stream_and_cve(bulk, version, verdict):
    component = runtime(version)
    rows = [record(), record(platform="linux", rid=102), record("9.0", "9.0.22", rid=103)]
    result, = bulk(rows, [component], (OTHER, CVE))
    missing, evidence = result["evidence"]
    assert (missing["id"], missing["verdict"]) == (OTHER, "no_record")
    assert evidence["verdict"] == verdict
    assert result["observed_purl"] == component["purl"] and result["observed_cpe"] == component["cpe"]
    if verdict == "no_record":
        assert evidence["records"] == []
    else:
        rec, = evidence["records"]
        assert (rec["affected_id"], rec["introduced"], rec["fixed"]) == (101, "8.0", "8.0.33")
        assert rec["applicability"]["source_data"]["msrc_product_id"] == "101"


def test_same_cpe_and_version_do_not_share_proof_across_products(bulk):
    components = [runtime(name=n) for n in ("dotnet", "dotnet-desktop-runtime", "dotnet-sdk", "dotnet-targeting-pack")]
    components += [{"cpe": components[0]["cpe"]}, runtime(), runtime(arch="x86"), runtime(target="linux")]
    rows = [record(architecture="x64")]
    legacy = bulk(rows, components, ())
    results = bulk(rows, components)
    assert [r["evidence"][0]["verdict"] for r in results] == [
        "fixed", "unsupported", "unsupported", "unsupported", "unsupported", "fixed", "no_record", "no_record"]
    for old, new in zip(legacy, results):
        assert {k: v for k, v in new.items() if k in old} == old


@pytest.mark.parametrize("change", [
    {"cpe": ""}, {"cpe": ["one", "two"]}, {"version": "8.0.32"}, {"purl": "pkg:generic/dotnet@6.0.36"},
    {"purl": "pkg:generic/powershell@8.0.33"}, {"cpe": runtime()["cpe"].replace(":.net:", ":.net_framework:")},
    {"cpe": runtime()["cpe"][:-2]}, {"cpe": runtime()["cpe"].replace("server:", r"server\:")},
    {"cpe": runtime()["cpe"].replace(":*:*:", ":rc:*:", 1)}, runtime("8.0.33-preview.1"),
    runtime(target="*"), {"cpe": runtime()["cpe"].removesuffix("*") + "6.0.0"},
])
def test_unproven_observations_never_close(bulk, change):
    result, = bulk([record()], [runtime() | change])
    assert result["evidence"][0]["verdict"] == "unsupported"
    assert result["evidence"][0]["reason"]


@pytest.mark.parametrize("row,reason", [
    (record(affected_from=None), "missing_lower_bound"), (record(affected_from="8.0.2"), "uncomparable"),
    (record(fixed="9.0.22"), "uncomparable"), (record(fixed="rtm"), "uncomparable"),
    (record(architecture="x64"), "ambiguous_applicability"),
    (record(raw_cpe=None), "unverified_product"), (record(msrc_product_name=".NET SDK"), "unverified_product"),
])
def test_ambiguous_applicable_rows_block_a_met_fix(bulk, row, reason):
    result, = bulk([record(rid=102), row], [runtime(arch="*")])
    ev, = result["evidence"]
    assert ev["verdict"] == "inconclusive"
    assert {r["outcome"] for r in ev["records"]} == {"meets_fix", reason}


def test_conflicts_and_suppression_are_not_fixes(bulk):
    result, = bulk([record(), record(fixed="8.0.34", rid=102)], [runtime()])
    assert result["evidence"][0]["verdict"] == "inconclusive"
    suppress = dict.fromkeys(("coord", "ecosystem", "package", "cpe23", "release", "source"))
    result, = bulk([record()], [runtime()], curations={CVE: [dict(suppress, action="suppress")]})
    assert result["evidence"][0]["verdict"] == "suppressed"


@pytest.mark.parametrize("status,expected", [
    ("wont_fix", "wont_fix"), ("not_affected", "not_affected"), ("under_investigation", "inconclusive"),
])
def test_curated_status_applies_only_inside_its_range(bulk, status, expected):
    rule = dict.fromkeys(("coord", "ecosystem", "package", "cpe23", "release", "source"))
    rule.update(action="set_status", status=status)
    inside, outside = bulk([record()], [runtime("8.0.32"), runtime("8.0.33")], curations={CVE: [rule]})
    assert inside["evidence"][0]["verdict"] == expected
    assert inside["evidence"][0]["records"][0]["curated"] is True
    assert outside["evidence"][0]["verdict"] == "inconclusive"


def test_host_product_install_type_and_hotpatch_guard(bulk):
    row = record(windows_product="windows_server_2022", windows_installation_type="server_core")
    core = runtime()
    core["cpe"] = core["cpe"].replace(":server:", ":server_core:")
    results = bulk([row], [core, runtime(), runtime(target="windows_server_2019")])
    assert [r["evidence"][0]["verdict"] for r in results] == ["fixed", "no_record", "no_record"]
    unresolved, = bulk([record(servicing_channel="hotpatch")], [core])
    assert unresolved["evidence"][0]["verdict"] == "inconclusive"


@pytest.mark.parametrize("version", ["1.1.2", "2.1.13", "2.2.8", "3.1.32"])
def test_glance_major_token_is_not_the_release_stream(bulk, version):
    major = version.split(".")[0]
    observed = runtime(version)
    observed["cpe"] = observed["cpe"][:-1] + major + ".0.0"
    result, = bulk([record(major + ".0", major + ".0.1")], [observed])
    assert result["evidence"][0]["verdict"] == "no_record"
    observed["cpe"] = observed["cpe"].rsplit(":", 1)[0] + ":8.0.0"
    result, = bulk([record()], [observed])
    assert result["evidence"][0]["reason"] == "product_conflict"


def test_installation_context_does_not_leak_or_rewrite_the_observation(bulk):
    base = runtime(target="*", arch="*")
    base["cpe"] = base["cpe"].replace(":server:", ":*:")
    rows = [record(architecture="x64", windows_product="windows_server_2022", windows_installation_type="server_core"),
            record(platform="linux", rid=102, architecture="arm64", fixed="8.0.34"),
            record(platform="mac_os", rid=103, architecture="arm64")]
    win = {"platform": "windows", "architecture": "x64", "windows_product": "windows_server_2022",
           "windows_installation_type": "server_core"}
    contexts = [win, {"platform": "linux", "architecture": "arm64"}, {"platform": "macOS", "architecture": "arm64"},
                {}, {"platform": "windows", "architecture": "x64"}, {**win, "windows_installation_type": "server"}]
    results = bulk(rows, [dict(base, installation_context=c) for c in contexts], host=win)
    assert [r["evidence"][0]["verdict"] for r in results] == [
        "fixed", "vulnerable", "fixed", "unsupported", "inconclusive", "no_record"]
    assert all(r["observed_cpe"] == base["cpe"] for r in results)
    assert [r["installation_context"] for r in results] == contexts


@pytest.mark.parametrize("context,reason", [
    ({"platform": "linux"}, "platform_conflict"), ({"architecture": "arm64"}, "architecture_conflict"),
    ({"windows_product": "windows_server_2019"}, "windows_product_conflict"),
    ({"windows_installation_type": "server_core"}, "windows_installation_type_conflict"),
    ({"platform": "unix"}, "invalid_installation_context"),
])
def test_contradiction_blocks_proof(bulk, context, reason):
    result, = bulk([record()], [dict(runtime(), installation_context=context)])
    assert result["evidence"] == [{"id": CVE, "records": [], "verdict": "unsupported", "reason": reason}]


def test_runtime_preview_cvrf_is_not_an_sdk_threshold(monkeypatch, bulk):
    monkeypatch.setattr(cpe_norm, "_VP", {("microsoft", ".net_framework")})
    monkeypatch.setattr(cpe_norm, "_VPU", set())
    source = record(stream="11.0")[9]
    doc = {"ProductTree": {"FullProductName": [{"ProductID": "1", "Value": source["msrc_product_name"],
                                                "CPE": source["raw_cpe"]}]}, "Vulnerability": [
        {"CVE": CVE, "Remediations": [{"ProductID": ["1"], "FixedBuild": "11.0.100-rc.3.26522.148"}]}]}
    rows = list(map(selected_row, microsoft._doc_rows(doc)))
    versions = ["11.0.0-preview.0", "11.0.0-preview.1", "11.0.0-rc.3.26522.147", dotnet_brotli.FIX,
                "11.0.0-rc.10.1", "11.0.0"]
    components = [runtime(v) for v in versions] + [
        runtime(dotnet_brotli.FIX, name="dotnet-desktop-runtime"), runtime(dotnet_brotli.FIX, name="dotnet-sdk"),
        runtime(dotnet_brotli.FIX, arch="*"), runtime("10.0.14")]
    results = bulk(rows, components)
    assert [r["evidence"][0]["verdict"] for r in results] == [
        "not_affected", "vulnerable", "vulnerable", "fixed", "fixed", "fixed",
        "unsupported", "unsupported", "inconclusive", "no_record"]
    proof, = results[3]["evidence"][0]["records"]
    data = proof["applicability"]["source_data"]
    assert (proof["introduced"], proof["fixed"]) == ("11.0.0-preview.1", "11.0.0-rc.3.26522.148")
    assert data["msrc_fixed_build"] == "11.0.100-rc.3.26522.148"
    assert data["runtime_packages"] == ["Microsoft.NETCore.App.Runtime.win-x64"]
    assert data["range_reference"] == dotnet_brotli.REFERENCE


def test_exact_nuget_preview_packages_keep_their_own_range(bulk):
    rows = {}
    for rid, row in enumerate(dotnet_brotli.nuget_rows(), 1):
        d = dict(zip(COLS, row))
        rows[d["package"].lower()] = [(CVE, d["source"], None, d["introduced"], d["fixed"], None, d["version_scheme"],
                                       d["status"], None, None, rid, d["source_data"].adapted)]
    assert len(rows) == 66
    for package in rows:
        aot = ".nativeaot." in package or package == "microsoft.dotnet.ilcompiler"
        lower = dotnet_brotli.AOT_FROM if aot else dotnet_brotli.RUNTIME_FROM
        versions = ["11.0.0-preview.0", dotnet_brotli.RUNTIME_FROM, lower, "11.0.0-rc.3.26522.147",
                    dotnet_brotli.FIX, "11.0.0", "6.0.36", "12.0.0"]
        results = bulk(rows, [{"purl": f"pkg:nuget/{package}@{v}"} for v in versions])
        assert [r["evidence"][0]["verdict"] for r in results] == [
            "not_affected", "not_affected" if aot else "vulnerable", "vulnerable", "vulnerable",
            "fixed", "fixed", "no_record", "no_record"], package
        proof, = results[4]["evidence"][0]["records"]
        assert proof["introduced"] == lower and proof["source_data"]["range_reference"] == dotnet_brotli.REFERENCE
    desktop, conflict = bulk(rows, [{"purl": "pkg:nuget/Microsoft.WindowsDesktop.App.Runtime.win-x64@11.0.0"},
                                    {"purl": "pkg:nuget/Microsoft.DotNet.ILCompiler@11.0.0-preview.1", "version": "11.0.0"}])
    assert desktop["evidence"][0]["verdict"] == "no_record"
    assert conflict["evidence"][0]["reason"] == "version_conflict"
    package = "microsoft.netcore.app.runtime.win-x64"
    complete = rows[package][0]
    rows[package].append((*complete[:3], None, *complete[4:10], 900, None))
    incomplete, foreign = bulk(rows, [{"purl": f"pkg:nuget/{package}@11.0.0"},
                                      {"purl": f"pkg:nuget/desktop@11.0.0?upstream={package}"}])
    assert incomplete["evidence"][0]["verdict"] == "inconclusive"
    assert foreign["evidence"][0]["verdict"] == "no_record"


@pytest.mark.parametrize("upper,at_upper,above_upper", [
    ("fixed", ("fixed", "meets_fix"), ("fixed", "meets_fix")),
    ("last_affected", ("vulnerable", "affected"), ("not_affected", "outside_range")),
])
def test_nuget_curated_boundaries_and_original_vendor_range(bulk, upper, at_upper, above_upper):
    package = "Microsoft.NETCore.App.Runtime.win-x64"
    original = {"introduced": dotnet_brotli.RUNTIME_FROM, "fixed": None, "last_affected": None}
    original[upper] = dotnet_brotli.FIX
    data = {"package": package, "affected_from": original["introduced"], "range_reference": dotnet_brotli.REFERENCE}
    row = (CVE, "microsoft", None, original["introduced"], original["fixed"], original["last_affected"],
           "nuget", "fixed" if upper == "fixed" else "affected", None, None, 123, data)
    effective = {**original, "introduced": "11.0.0-rc.1", upper: "11.0.0-rc.2"}
    rule = dict.fromkeys(("coord", "ecosystem", "package", "cpe23", "release", "source"))
    rule.update(effective, action="set_fixed", package=package.lower(), source="microsoft")
    cases = [(original["introduced"], ("not_affected", "outside_range")),
             (effective["introduced"], ("vulnerable", "affected")),
             (effective[upper], at_upper), ("11.0.0-rc.2.1", above_upper)]
    components = [{"purl": f"pkg:nuget/{package}@{version}"} for version, _ in cases]
    results = bulk({package.lower(): [row]}, components, curations={CVE: [rule]})
    for result, (_, expected) in zip(results, cases, strict=True):
        ev, = result["evidence"]
        rec, = ev["records"]
        assert (ev["verdict"], rec["outcome"]) == expected
        assert {k: rec[k] for k in effective} == effective
        assert rec["curated"] and rec["vendor_range"] == original
        assert rec["source_data"]["affected_from"] == original["introduced"]

    # A curation cannot supply missing vendor corroboration, even if its own bound matches the advisory.
    unverified = (*row[:-1], {**data, "affected_from": effective["introduced"]})
    result, = bulk({package.lower(): [unverified]}, components[:1], curations={CVE: [rule]})
    ev, = result["evidence"]
    assert (ev["verdict"], ev["records"][0]["outcome"]) == ("inconclusive", "unverified_range")


def selected_row(row):
    data = dict(zip(COLS, row))
    return (data["cve_id"], data["source"], data["introduced"], data["fixed"], data["last_affected"],
            data["version_scheme"], data["status"], data["fix_kb"], data["package"],
            data["source_data"].adapted if data["source_data"] else None, 123)


@pytest.mark.parametrize("stream,fix", [("8.0", "8.0.33"), ("9.0", "9.0.22"), ("10.0", "10.0.14")])
def test_msrc_product_and_explicit_range_survive_ingestion(monkeypatch, bulk, stream, fix):
    monkeypatch.setattr(cpe_norm, "_VP", {("microsoft", ".net_framework")})
    monkeypatch.setattr(cpe_norm, "_VPU", set())
    raw = record(stream, fix)[9]
    product = {"ProductID": "1", "CPE": raw["raw_cpe"], "Value": raw["msrc_product_name"]}
    remediation = {"ProductID": ["1"], "FixedBuild": fix}
    doc = {"ProductTree": {"FullProductName": [product]}, "Vulnerability": [
        {"CVE": cid, "Remediations": [remediation]} for cid in (CVE, OTHER)]}
    rows = list(map(selected_row, microsoft._doc_rows(doc)))
    below, equal, above = bulk(rows, [runtime(stream + ".0"), runtime(fix), runtime(stream + ".100")], (CVE, OTHER))
    for result, verdict in [(below, "vulnerable"), (equal, "fixed"), (above, "fixed")]:
        supported, unreviewed = result["evidence"]
        assert supported["verdict"] == verdict
        assert supported["records"][0]["applicability"]["source_data"]["range_reference"].endswith("/494")
        assert unreviewed["verdict"] == "inconclusive"  # FixedBuild alone is not an introduced boundary


@pytest.mark.parametrize("end,verdicts", [
    ("versionEndExcluding", ["not_affected", "vulnerable", "vulnerable", "fixed", "fixed"]),
    ("versionEndIncluding", ["not_affected", "vulnerable", "vulnerable", "vulnerable", "not_affected"]),
])
def test_google_brotli_uses_explicit_simple_nvd_range(monkeypatch, bulk, end, verdicts):
    monkeypatch.setattr(cpe_norm, "_VP", {("google", "brotli")})
    monkeypatch.setattr(cpe_norm, "_VPU", set())
    key = "cpe:2.3:a:google:brotli:*:*:*:*:*:*:*:*"
    match = {"vulnerable": True, "criteria": key, "versionStartIncluding": "1.0.3", end: "1.0.10"}
    node = {"operator": "OR", "cpeMatch": [match]}
    doc = {"id": CVE, "configurations": [{"nodes": [node]}]}
    components = [{"cpe": key.replace(":*:", f":1.0.{patch}:", 1), "purl": f"pkg:generic/brotli@1.0.{patch}"}
                  for patch in (2, 3, 9, 10, 11)]
    results = bulk(list(map(selected_row, nvd._file_rows(doc))), components)
    assert [r["evidence"][0]["verdict"] for r in results] == verdicts
    node["operator"] = "AND"
    results = bulk(list(map(selected_row, nvd._file_rows(doc))), components)
    assert all(r["evidence"][0]["verdict"] == "inconclusive" for r in results)
