"""Oracle patch update advisories: only components every database has, ranges as Oracle writes them."""
import json

from ingest import affected_mapper, matcher_mapper
from ingest.affected import COLS, cpe_norm
from ingest.affected.sources import oracle_cpu

CPE = "cpe:2.3:a:oracle:database_server:*:*:*:*:*:*:*:*"


def _doc(*products):
    branches = [{"category": "product_version", "name": p, "product": {"product_id": str(i), "name": p}}
                for i, p in enumerate(products)]
    return {"product_tree": {"branches": [{"category": "vendor", "name": "Oracle", "branches": branches}]},
            "vulnerabilities": [{"cve": "CVE-2026-127507",
                                 "product_status": {"known_affected": [str(i) for i in range(len(products))]}}]}


def test_core_component_becomes_a_row_and_optional_ones_do_not(monkeypatch, tmp_path):
    monkeypatch.setattr(cpe_norm, "load", lambda conn: None)
    monkeypatch.setattr(cpe_norm, "canonical", lambda cpe: (CPE, None))
    (tmp_path / "cspudec2026.json").write_text(json.dumps(_doc(
        "Oracle Database Server(XML Database) Version 19.3-19.32",
        "Oracle Database Server(Java VM) Version 19.3-19.32",
        "Oracle Database Server(RDBMS) Version 19c",
        "Oracle Essbase Version 21.8")), encoding="utf-8")
    rows = [dict(zip(COLS, r)) for r in oracle_cpu.extract(None, {"oracle_cpu": str(tmp_path)})]
    assert [(r["cve_id"], r["cpe23"], r["introduced"], r["fixed"], r["last_affected"]) for r in rows] == [
        ("CVE-2026-127507", CPE, "19.3", None, "19.32")]


def test_names_that_oracle_and_glance_use_reach_database_server():
    assert affected_mapper.rename_product("oracle", "database_-_xml_database") == "database_server"
    assert affected_mapper.rename_product("oracle", "database_-_java_vm") == "database_-_java_vm"
    cpe = "cpe:2.3:a:oracle:database:19.21:*:*:*:*:*:*:*"
    mapped = matcher_mapper.mapped_identities({"cpe": cpe}, cpe, "19.21")
    assert [m.identity for m in mapped] == ["cpe:2.3:a:oracle:database_server:19.21:*:*:*:*:*:*:*"]
