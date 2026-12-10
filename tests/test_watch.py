"""CVE watcher: filter rules and reading of an hourly delta zip."""
import io
import json
import zipfile

from ingest.watch import decide, delta_cves, out_of_scope, record_score

CFG = {"critical_cvss": 9.0, "pending_days": 14}


def test_decide():
    assert decide(9.8, False, CFG, 0)[0] == "candidate"
    assert decide(5.0, True, CFG, 0) == ("candidate", "KEV")
    assert decide(8.9, False, CFG, 0)[0] == "skipped"
    assert decide(None, False, CFG, 1)[0] == "pending"
    assert decide(None, False, CFG, 15)[0] == "skipped"


def test_out_of_scope():
    assert out_of_scope("TOTOLINK router buffer overflow")
    assert not out_of_scope("Apache Tomcat remote code execution")


def _record(cve_id, published, state="PUBLISHED", score=9.8):
    return {"cveMetadata": {"cveId": cve_id, "state": state, "datePublished": published},
            "containers": {"cna": {"title": "t", "descriptions": [{"lang": "en", "value": "d"}], "metrics": [{"cvssV3_1": {"baseScore": score}}, {"cvssV2_0": {"baseScore": 10}}]}}}


def test_delta_cves_keeps_only_published_and_recent_records():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.json", json.dumps(_record("CVE-2026-1000", "2026-12-09T10:00:00Z")))
        z.writestr("b.json", json.dumps(_record("CVE-2026-1001", "2020-01-01T00:00:00Z")))
        z.writestr("c.json", json.dumps(_record("CVE-2026-1002", "2026-12-09T10:00:00Z", state="REJECTED")))
    got = list(delta_cves(buf.getvalue(), 1_700_000_000))
    assert [(g[0], g[3]) for g in got] == [("CVE-2026-1000", 9.8)]
    assert record_score({}) is None
