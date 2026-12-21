import json

import pytest

from ingest import overlay

GOOD_CPE = "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*"
canon = lambda c: c.lower() if c.startswith("cpe:2.3:a:nodejs:") else None


def doc(**kw):
    d = {"cve_id": "CVE-2026-143945", "status": "proposed", "created_by": "ai", "reason": "r", "evidence": [],
         "affected": [{"cpe": GOOD_CPE, "introduced": "26.0.0-alpha", "fixed": "26.15.1", "last_affected": None,
                       "status": "affected"}]}
    d.update(kw)
    return d


def test_valid_document():
    assert overlay.validate(doc(), canon) == []


@pytest.mark.parametrize("change,fragment", [
    ({"cve_id": "nope"}, "cve_id"),
    ({"status": "maybe"}, "status must be"),
    ({"affected": []}, "non-empty"),
    ({"affected": [{"cpe": "cpe:2.3:a:evil:thing:*:*:*:*:*:*:*:*", "fixed": "1", "status": "affected"}]}, "NVD dictionary"),
    ({"affected": [{"cpe": GOOD_CPE, "status": "affected"}]}, "at least one"),
    ({"affected": [{"cpe": GOOD_CPE, "fixed": "1", "last_affected": "1", "status": "affected"}]}, "exclusive"),
    ({"affected": [{"cpe": GOOD_CPE, "introduced": "27.0.0", "fixed": "26.15.1", "status": "affected"}]}, "above"),
    ({"affected": [{"cpe": "not a cpe", "fixed": "1", "status": "affected"}]}, "CPE 2.3"),
])
def test_invalid_documents(change, fragment):
    assert any(fragment in e for e in overlay.validate(doc(**change), canon))


def test_prerelease_lower_bound_orders_below_release():
    # the reason for 26.0.0-alpha as lower bound: it sits below every pre-release of 26.0.0 and below 26.0.0
    from univers.versions import MavenVersion as V
    assert V("26.0.0-alpha") <= V("26.0.0-alpha.1") < V("26.0.0-rc.1") < V("26.0.0") < V("26.15.1")
    assert V("25.9.9") < V("26.0.0-alpha")


def test_rows_for_builds_cpe_rows():
    rows = overlay.rows_for(doc(), canon)
    assert len(rows) == 1
    r = dict(zip(overlay.row.__globals__["COLS"], rows[0]))
    assert (r["cve_id"], r["coord"], r["package"], r["introduced"], r["fixed"], r["source"], r["origin"]) == \
        ("CVE-2026-143945", "cpe", "node.js", "26.0.0-alpha", "26.15.1", "overlay", "overlay")


def test_write_and_read_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("OVERLAY_DIR", str(tmp_path))
    overlay.write(doc())
    assert overlay.read("CVE-2026-143945")["affected"][0]["introduced"] == "26.0.0-alpha"
    assert overlay.list_all()[0]["rows"] == 1
    assert not list(tmp_path.glob("*.tmp"))


def test_path_rejects_traversal(tmp_path, monkeypatch):
    monkeypatch.setenv("OVERLAY_DIR", str(tmp_path))
    with pytest.raises(ValueError):
        overlay.path_for("../../etc/passwd")


@pytest.mark.parametrize("url", ["http://example.com/x", "https://127.0.0.1/x", "https://169.254.169.254/x",
                                 "https://10.0.0.5/x", "https://[::1]/x", "file:///etc/passwd", "https:///x"])
def test_public_url_refuses_internal_targets(url):
    assert overlay._public_url(url) is False


class FakeAI:
    model = "fake"

    def __init__(self, answer):
        self.answer, self.calls = answer, 0

    def complete(self, system, user):
        self.calls += 1
        return self.answer if isinstance(self.answer, str) else "```json\n" + json.dumps(self.answer) + "\n```"


def facts(rows):
    return {"cve_id": "CVE-2026-143945", "state": "PUBLISHED", "db_rows": rows, "cna_affected": [], "pages": [],
            "references": [], "descriptions": ["A bug that affects Node.js 26.x in some way."]}


def run_draft(monkeypatch, tmp_path, db_rows, ai, force=False):
    monkeypatch.setenv("OVERLAY_DIR", str(tmp_path))
    monkeypatch.setattr(overlay, "build_facts", lambda *a, **k: facts(db_rows))
    return overlay.draft(None, "CVE-2026-143945", ai, None, force=force, canonical_cpe=canon)


GAP = [{"source": "ghsa", "coord": "purl", "status": "fixed", "rows": 1, "example": "pkg:npm/node"}]
ANSWER = {"complete": False, "reason": "range 26.x", "evidence": [{"url": "u", "quote": "affects Node.js 26.x"}],
          "affected": doc()["affected"]}


def test_draft_asks_the_ai_when_the_cpe_lane_is_missing(monkeypatch, tmp_path):
    ai = FakeAI(ANSWER)
    out = run_draft(monkeypatch, tmp_path, GAP, ai)
    assert out["result"] == "proposed" and ai.calls == 1
    assert overlay.read("CVE-2026-143945")["status"] == "proposed"


def test_draft_does_not_ask_when_the_cpe_lane_exists(monkeypatch, tmp_path):
    ai = FakeAI(ANSWER)
    out = run_draft(monkeypatch, tmp_path, GAP + [{"source": "nvd", "coord": "cpe", "status": "affected", "rows": 3,
                                                   "example": GOOD_CPE}], ai)
    assert out["result"] == "complete" and ai.calls == 0
    assert overlay.read("CVE-2026-143945") is None


def test_draft_force_asks_anyway(monkeypatch, tmp_path):
    ai = FakeAI(ANSWER)
    out = run_draft(monkeypatch, tmp_path, [{"source": "nvd", "coord": "cpe", "status": "affected", "rows": 1,
                                             "example": GOOD_CPE}], ai, force=True)
    assert out["result"] == "proposed" and ai.calls == 1


def test_draft_refuses_a_cpe_outside_the_dictionary(monkeypatch, tmp_path):
    bad = dict(ANSWER, affected=[{"cpe": "cpe:2.3:a:made:up:*:*:*:*:*:*:*:*", "fixed": "1", "status": "affected"}])
    out = run_draft(monkeypatch, tmp_path, GAP, FakeAI(bad))
    assert out["result"] == "invalid" and overlay.read("CVE-2026-143945") is None


def test_draft_refuses_a_quote_that_is_not_in_the_sources(monkeypatch, tmp_path):
    made_up = dict(ANSWER, evidence=[{"url": "u", "quote": "Node.js 26 up to 26.15.0 is affected"}])
    out = run_draft(monkeypatch, tmp_path, GAP, FakeAI(made_up))
    assert out["result"] == "invalid" and any("quote" in e for e in out["errors"])
    assert overlay.read("CVE-2026-143945") is None


def test_draft_refuses_an_answer_without_evidence(monkeypatch, tmp_path):
    out = run_draft(monkeypatch, tmp_path, GAP, FakeAI(dict(ANSWER, evidence=[])))
    assert out["result"] == "invalid"


def test_written_file_is_readable_by_the_daily_user(tmp_path, monkeypatch):
    import stat
    monkeypatch.setenv("OVERLAY_DIR", str(tmp_path))
    p = overlay.write(doc())
    assert p.stat().st_mode & stat.S_IROTH or __import__("os").name == "nt"


def test_draft_nothing_to_add(monkeypatch, tmp_path):
    out = run_draft(monkeypatch, tmp_path, GAP, FakeAI({"complete": True, "reason": "ok", "evidence": [], "affected": []}))
    assert out["result"] == "nothing_to_add" and overlay.read("CVE-2026-143945") is None


def test_draft_garbage_answer_raises_and_writes_nothing(monkeypatch, tmp_path):
    with pytest.raises(ValueError):
        run_draft(monkeypatch, tmp_path, GAP, FakeAI("I cannot help with that"))
    assert overlay.read("CVE-2026-143945") is None
