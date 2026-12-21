import json
import stat
import sys

import pytest

from ingest import overlay

CPE = "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*"
def canon(c):
    return c.lower() if c.startswith("cpe:2.3:a:nodejs:") else None


PAGE = "https://nodejs.org/en/blog/vulnerability/x"
Q26 = "Node.js 26, up to 26.15.0, is affected. The fix is available in 26.15.1."
Q27 = "Node.js 27 alpha releases up to 27.0.0-alpha.0.3.0 are affected. The fix is available in 27.0.0-alpha.0.4.0."
TEXT = f"Intro. {Q26} Also {Q27} Node.js 24 is not affected."
GOOD_ROWS = [
    {"cpe": CPE, "introduced": "26.0.0", "fixed": "26.15.1", "last_affected": None, "status": "affected", "evidence": [0]},
    {"cpe": CPE, "introduced": "27.0.0-alpha", "fixed": "27.0.0-alpha.0.4.0", "last_affected": None,
     "status": "affected", "evidence": [1]},
]
EVIDENCE = [{"url": PAGE, "quote": Q26}, {"url": PAGE, "quote": Q27}]


def doc(**kw):
    d = {"cve_id": "CVE-2026-143945", "status": "draft", "revision": 1, "created_by": "ai", "reason": "r",
         "evidence": [dict(e) for e in EVIDENCE], "affected": [dict(r) for r in GOOD_ROWS]}
    d.update(kw)
    d["fingerprint"] = overlay.fingerprint(d)
    return d


@pytest.fixture(autouse=True)
def _dir(tmp_path, monkeypatch):
    monkeypatch.setenv("OVERLAY_DIR", str(tmp_path))
    return tmp_path


# ---- validation ----------------------------------------------------------------------------------------

def test_valid_document():
    assert overlay.validate(doc(), canon) == []


def bad_row(**kw):
    r = dict(GOOD_ROWS[0]); r.update(kw)
    return doc(affected=[r])


@pytest.mark.parametrize("d,fragment", [
    (doc(cve_id="nope"), "cve_id"),
    (doc(status="maybe"), "status must be"),
    (doc(affected=[]), "non-empty"),
    (doc(evidence=[]), "evidence must be"),
    (bad_row(cpe="cpe:2.3:a:evil:thing:*:*:*:*:*:*:*:*"), "NVD dictionary"),
    (bad_row(cpe="not a cpe"), "CPE 2.3"),
    (bad_row(introduced=None, fixed=None), "at least one"),
    (bad_row(fixed="26.15.1", last_affected="26.15.0"), "exclusive"),
    (bad_row(introduced="27.0.0"), "above"),
    (bad_row(evidence=[]), "indices"),
    (bad_row(evidence=[5]), "indices"),
    (bad_row(evidence="0"), "indices"),
    # the review case: a wide range backed by a quote that names none of its bounds
    (bad_row(introduced="1.0", fixed="999.0"), "upper bound"),
    (bad_row(introduced="1.0.0"), "lower bound"),
    ([], "not an object"),
])
def test_invalid_documents(d, fragment):
    assert any(fragment in e for e in overlay.validate(d, canon)), overlay.validate(d, canon)


def test_a_row_cannot_borrow_the_quote_of_another_row():
    rows = [dict(GOOD_ROWS[0], evidence=[1])]       # the 26 range cites the quote about 27
    assert any("upper bound" in e for e in overlay.validate(doc(affected=rows), canon))


def test_the_product_has_to_be_a_candidate_of_the_cve():
    assert overlay.validate(doc(), canon, allowed_products={"nodejs:node.js"}) == []
    assert any("not a candidate" in e for e in overlay.validate(doc(), canon, allowed_products={"other:thing"}))


def test_prerelease_lower_bound_orders_below_release():
    from univers.versions import MavenVersion as V
    assert V("26.0.0-alpha") <= V("26.0.0-alpha.1") < V("26.0.0-rc.1") < V("26.0.0") < V("26.15.1")
    assert V("25.9.9") < V("26.0.0-alpha")


@pytest.mark.parametrize("text,v,ok", [
    ("fix is available in 26.15.1.", "26.15.1", True),
    ("fix is available in 26.15.10.", "26.15.1", False),
    ("fix is available in 126.15.1", "26.15.1", False),
    ("up to 27.0.0-alpha.0.3.0 are affected", "27.0.0-alpha.0.3.0", True),
    ("up to 27.0.0-alpha.0.3.0 are affected", "27.0.0-alpha", False),
])
def test_version_has_to_stand_whole_in_the_quote(text, v, ok):
    assert overlay._has_version(text, v) is ok


@pytest.mark.parametrize("text,v,ok", [
    ("affects Node.js 26.x", "26.0.0", True), ("Node.js 26, up to", "26.0.0", True),
    ("Node.js 27 alpha releases", "27.0.0-alpha", True), ("up to 26.15.0", "26.0.0", False),
    ("Node.js 260 only", "26.0.0", False),
])
def test_lower_bound_may_stand_as_its_version_line(text, v, ok):
    assert overlay._has_major(text, v) is ok


# ---- storage, review, approval -----------------------------------------------------------------------------

def write_draft(**kw):
    d = doc(**kw)
    overlay._atomic_write(overlay.draft_path(d["cve_id"], d["revision"]), d)
    return d


def test_write_and_read_roundtrip(_dir):
    d = write_draft()
    assert overlay.drafts("CVE-2026-143945")[0]["fingerprint"] == d["fingerprint"]
    assert not list(_dir.rglob("*.tmp"))
    if sys.platform != "win32":
        assert overlay.draft_path("CVE-2026-143945", 1).stat().st_mode & stat.S_IROTH


def test_path_rejects_traversal():
    for bad in ("../../etc/passwd", "CVE-2026-1/../x", ""):
        with pytest.raises(ValueError):
            overlay.approved_path(bad)


class FakeConn:
    """apply() needs a connection: record what it does."""

    def __init__(self):
        self.sql, self.rows = [], None

    def cursor(self):
        outer = self

        class C:
            def __enter__(s): return s
            def __exit__(s, *a): return False
            def execute(s, q, p=None): outer.sql.append((q, p))
            def __iter__(s): return iter([])
        return C()

    def commit(self): pass


@pytest.fixture
def conn(monkeypatch):
    monkeypatch.setattr(overlay, "_cpe_canon", lambda c: canon)
    monkeypatch.setattr(overlay, "apply", lambda c, cid: {"cve_id": cid, "rows": len(
        [1 for i, d in overlay.approved_documents(canon) if i == cid for _ in d["affected"]])})
    return FakeConn()


def test_approval_needs_the_fingerprint_that_was_reviewed(conn):
    d = write_draft()
    with pytest.raises(ValueError, match="fingerprint"):
        overlay.approve(conn, d["cve_id"], 1, "0" * 64, "me")
    assert overlay.read_approved(d["cve_id"]) is None


def test_approval_makes_the_draft_active(conn):
    d = write_draft()
    out = overlay.approve(conn, d["cve_id"], 1, d["fingerprint"], "me")
    assert out["rows"] == 2
    a = overlay.read_approved(d["cve_id"])
    assert a["status"] == "approved" and a["reviewed_by"] == "me" and a["revision"] == 1
    assert overlay.drafts(d["cve_id"])[0]["status"] == "approved"


def test_a_draft_edited_after_review_cannot_be_approved(conn):
    d = write_draft()
    p = overlay.draft_path(d["cve_id"], 1)
    edited = json.loads(p.read_text())
    edited["affected"][0]["fixed"] = "26.15.9"
    p.write_text(json.dumps(edited))
    with pytest.raises(ValueError, match="fingerprint"):
        overlay.approve(conn, d["cve_id"], 1, d["fingerprint"], "me")


def test_a_new_draft_leaves_the_approved_revision_active(conn):
    d1 = write_draft()
    overlay.approve(conn, d1["cve_id"], 1, d1["fingerprint"], "me")
    write_draft(revision=2, reason="a replacement")
    assert overlay.read_approved(d1["cve_id"])["revision"] == 1
    assert [i for i, _ in overlay.approved_documents(canon)] == [d1["cve_id"]]


def test_approving_a_replacement_archives_the_previous_revision(conn, _dir):
    d1 = write_draft()
    overlay.approve(conn, d1["cve_id"], 1, d1["fingerprint"], "me")
    d2 = write_draft(revision=2, reason="replacement")
    overlay.approve(conn, d2["cve_id"], 2, d2["fingerprint"], "you")
    assert overlay.read_approved(d2["cve_id"])["revision"] == 2
    old = [json.loads(p.read_text()) for p in (_dir / "history").glob("*.json")]
    assert len(old) == 1 and old[0]["revision"] == 1 and "replaced" in old[0]["archived_because"]


def test_reject_keeps_the_approved_revision(conn):
    d1 = write_draft()
    overlay.approve(conn, d1["cve_id"], 1, d1["fingerprint"], "me")
    write_draft(revision=2)
    assert overlay.reject(d1["cve_id"], 2, "me")["status"] == "rejected"
    assert overlay.read_approved(d1["cve_id"])["revision"] == 1
    with pytest.raises(ValueError):
        overlay.approve(conn, d1["cve_id"], 2, overlay.drafts(d1["cve_id"])[1]["fingerprint"], "me")


def test_withdraw_removes_the_active_overlay(conn, _dir):
    d = write_draft()
    overlay.approve(conn, d["cve_id"], 1, d["fingerprint"], "me")
    assert overlay.withdraw(conn, d["cve_id"], "me")["rows"] == 0
    assert overlay.read_approved(d["cve_id"]) is None and len(list((_dir / "history").glob("*.json"))) == 1
    with pytest.raises(LookupError):
        overlay.withdraw(conn, d["cve_id"], "me")


def test_list_all(conn):
    d = write_draft()
    overlay.approve(conn, d["cve_id"], 1, d["fingerprint"], "me")
    write_draft(revision=2)
    assert overlay.list_all() == [{"cve_id": "CVE-2026-143945", "approved_revision": 1,
                                   "latest_draft": {"revision": 2, "status": "draft"}}]


# ---- the extractor reads approved/ only and survives bad files ---------------------------------------------

def put_approved(name, content):
    p = overlay.overlay_dir() / "approved" / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content if isinstance(content, str) else json.dumps(content))


def approved_doc(**kw):
    return doc(status="approved", **kw)


def test_extractor_reads_approved_only(_dir):
    write_draft()
    put_approved("CVE-2026-143945.json", approved_doc())
    rows = list(overlay.approved_documents(canon))
    assert [i for i, _ in rows] == ["CVE-2026-143945"]
    assert len(overlay.rows_for(rows[0][1], canon)) == 2


def test_rows_for_builds_cpe_rows():
    r = dict(zip(overlay.row.__globals__["COLS"], overlay.rows_for(approved_doc(), canon)[0]))
    assert (r["cve_id"], r["coord"], r["package"], r["introduced"], r["fixed"], r["origin"]) == \
        ("CVE-2026-143945", "cpe", "node.js", "26.0.0", "26.15.1", "overlay")


@pytest.mark.parametrize("content", ["[]", "null", '"text"', "7", "{not json", "{}", json.dumps({"cve_id": "CVE-2026-143945"})])
def test_malformed_files_are_skipped_not_fatal(content, capsys):
    put_approved("CVE-2026-1.json", content)
    put_approved("CVE-2026-143945.json", approved_doc())
    assert [i for i, _ in overlay.approved_documents(canon)] == ["CVE-2026-143945"]
    assert "CVE-2026-1.json" in capsys.readouterr().out


def test_a_file_whose_cve_id_or_content_does_not_match_is_skipped(capsys):
    put_approved("CVE-2026-777.json", approved_doc())                       # named for another CVE
    tampered = approved_doc()
    tampered["affected"][0]["fixed"] = "26.15.9"                            # changed after the fingerprint
    put_approved("CVE-2026-143945.json", tampered)
    assert list(overlay.approved_documents(canon)) == []
    out = capsys.readouterr().out
    assert "does not match the file name" in out and "fingerprint" in out


def test_a_file_that_is_only_a_draft_is_not_used_from_approved(capsys):
    put_approved("CVE-2026-143945.json", doc())                             # status draft
    assert list(overlay.approved_documents(canon)) == []


# ---- fetching: public addresses, bound to the connection ---------------------------------------------------

@pytest.mark.parametrize("url", ["http://example.com/x", "file:///etc/passwd", "https:///x", "https://user:pw@example.com/",
                                 "https://example.com:8443/x"])
def test_fetch_refuses_other_schemes_ports_and_credentials(url):
    assert overlay.fetch_text(url) is None


@pytest.mark.parametrize("ip", ["127.0.0.1", "169.254.169.254", "10.0.0.5", "192.168.1.1", "::1"])
def test_fetch_refuses_internal_addresses(monkeypatch, ip):
    monkeypatch.setattr(overlay.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", (ip, 443))])
    assert overlay._resolve_public("example.com", 443) is None
    assert overlay.fetch_text("https://example.com/x") is None


def test_one_internal_answer_among_public_ones_refuses_the_host(monkeypatch):
    monkeypatch.setattr(overlay.socket, "getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443)), (2, 1, 6, "", ("10.0.0.5", 443))])
    assert overlay._resolve_public("example.com", 443) is None


def test_the_connection_goes_to_the_validated_address_and_does_not_resolve_again(monkeypatch):
    seen = {}
    monkeypatch.setattr(overlay, "_resolve_public", lambda host, port: ["93.184.216.34"])
    monkeypatch.setattr(overlay.socket, "getaddrinfo", lambda *a, **k: pytest.fail("resolved a second time"))

    def fake_connect(self):
        seen["target"] = (self._ip, self.port or 443, self.host)
        raise OSError("stop here")

    monkeypatch.setattr(overlay._PinnedHTTPS, "connect", fake_connect)
    assert overlay.fetch_text("https://example.com/page") is None
    assert seen["target"] == ("93.184.216.34", 443, "example.com")


# ---- drafting ---------------------------------------------------------------------------------------------

class FakeAI:
    model = "fake"

    def __init__(self, answer):
        self.answer, self.calls = answer, 0

    def complete(self, system, user):
        self.calls += 1
        return self.answer if isinstance(self.answer, str) else "```json\n" + json.dumps(self.answer) + "\n```"


def facts(rows=(), lane=0, pages=((PAGE, TEXT),), products=("nodejs:node.js",)):
    return {"cve_id": "CVE-2026-143945", "state": "PUBLISHED", "db_rows": list(rows), "cpe_lane_rows": lane,
            "cna_affected": [{"cpe_candidates": list(products)}], "references": [], "descriptions": ["A bug."],
            "pages": [{"url": u, "text": t} for u, t in pages]}


ANSWER = {"complete": False, "reason": "range 26 and 27", "evidence": EVIDENCE, "affected": GOOD_ROWS}


def run_draft(monkeypatch, ai, force=False, **fk):
    monkeypatch.setattr(overlay, "build_facts", lambda *a, **k: facts(**fk))
    made = []
    out = overlay.draft(None, "CVE-2026-143945", lambda: made.append(1) or ai, None, force=force, canonical_cpe=canon)
    return out, made


def test_draft_asks_the_model_when_the_cpe_lane_is_missing(monkeypatch):
    ai = FakeAI(ANSWER)
    out, _ = run_draft(monkeypatch, ai)
    assert out["result"] == "draft" and out["revision"] == 1 and ai.calls == 1
    assert overlay.drafts("CVE-2026-143945")[0]["fingerprint"] == out["fingerprint"]
    assert overlay.read_approved("CVE-2026-143945") is None


def test_draft_does_not_even_build_the_provider_when_the_cpe_lane_exists(monkeypatch):
    out, made = run_draft(monkeypatch, FakeAI(ANSWER), lane=3)
    assert out["result"] == "complete" and made == []


def test_draft_force_asks_anyway(monkeypatch):
    out, made = run_draft(monkeypatch, FakeAI(ANSWER), force=True, lane=3)
    assert out["result"] == "draft" and made == [1]


def test_a_forced_draft_does_not_touch_the_approved_revision(monkeypatch, conn):
    d = write_draft()
    overlay.approve(conn, d["cve_id"], 1, d["fingerprint"], "me")
    out, _ = run_draft(monkeypatch, FakeAI(ANSWER), force=True, lane=2)
    assert out["revision"] == 2
    assert overlay.read_approved(d["cve_id"])["revision"] == 1
    assert [i for i, _ in overlay.approved_documents(canon)] == [d["cve_id"]]


def test_draft_refuses_a_range_the_quote_does_not_support(monkeypatch):
    wide = dict(ANSWER, affected=[dict(GOOD_ROWS[0], introduced="1.0", fixed="999.0")])
    out, _ = run_draft(monkeypatch, FakeAI(wide))
    assert out["result"] == "invalid" and any("upper bound" in e for e in out["errors"])
    assert overlay.drafts("CVE-2026-143945") == []


def test_draft_refuses_a_quote_that_is_not_on_the_cited_page(monkeypatch):
    other = [dict(EVIDENCE[0], quote="Node.js 26, up to 26.15.0, is NOT affected."), EVIDENCE[1]]
    out, _ = run_draft(monkeypatch, FakeAI(dict(ANSWER, evidence=other)))
    assert out["result"] == "invalid" and any("not found" in e for e in out["errors"])


def test_draft_refuses_a_quote_that_cites_an_unrelated_url(monkeypatch):
    other = [dict(e, url="https://evil.example/x") for e in EVIDENCE]
    out, _ = run_draft(monkeypatch, FakeAI(dict(ANSWER, evidence=other)))
    assert out["result"] == "invalid" and any("neither a fetched page" in e for e in out["errors"])


def test_draft_accepts_a_quote_from_the_cve_text(monkeypatch):
    ev = [{"url": overlay.CVE_RECORD, "quote": "A bug."}]
    # the quote is in the record, but it names no version: the row is not backed
    out, _ = run_draft(monkeypatch, FakeAI(dict(ANSWER, evidence=ev, affected=[dict(GOOD_ROWS[0], evidence=[0])])))
    assert out["result"] == "invalid" and not any("neither" in e for e in out["errors"])


def test_draft_refuses_a_product_that_is_not_a_candidate(monkeypatch):
    out, _ = run_draft(monkeypatch, FakeAI(ANSWER), products=("other:thing",))
    assert out["result"] == "invalid" and any("not a candidate" in e for e in out["errors"])


def test_draft_nothing_to_add(monkeypatch):
    out, _ = run_draft(monkeypatch, FakeAI({"complete": True, "reason": "ok", "evidence": [], "affected": []}))
    assert out["result"] == "nothing_to_add" and overlay.drafts("CVE-2026-143945") == []


def test_draft_garbage_answer_raises_and_writes_nothing(monkeypatch):
    with pytest.raises(ValueError):
        run_draft(monkeypatch, FakeAI("I cannot help with that"))
    assert overlay.drafts("CVE-2026-143945") == []


def test_revisions_count_up(monkeypatch):
    run_draft(monkeypatch, FakeAI(ANSWER))
    out, _ = run_draft(monkeypatch, FakeAI(ANSWER), force=True)
    assert out["revision"] == 2
