import http.client
import io
import json

import pytest

from ingest.advisories.rocky import sync


def _api(monkeypatch, failures):
    calls = []

    def urlopen(req, timeout):
        calls.append(req.full_url)
        if len(calls) <= failures:
            raise http.client.IncompleteRead(b"x", 5)
        return io.BytesIO(json.dumps({"advisories": [{"name": "RLSA-1"}], "total": 1}).encode())

    monkeypatch.setattr(sync.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(sync.time, "sleep", lambda s: None)
    return calls


def test_broken_page_is_asked_again(monkeypatch, tmp_path):
    calls = _api(monkeypatch, failures=2)
    assert sync.run({"rocky": tmp_path}) == 1
    assert len(calls) == 3


def test_gives_up_and_keeps_the_old_file(monkeypatch, tmp_path):
    (tmp_path / "advisories.json").write_text("old")
    _api(monkeypatch, failures=99)
    with pytest.raises(http.client.IncompleteRead):
        sync.run({"rocky": tmp_path})
    assert (tmp_path / "advisories.json").read_text() == "old"
