"""A sync must recover on its own from an interrupted run, a rewritten upstream or a broken download."""
import os
import subprocess

import pytest

from ingest.core import gitsync
from ingest.core.files import readable_json, write_atomic


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=cwd, check=True,
                   capture_output=True)


def _commit(repo, name, text, *extra):
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(text)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", name, *extra)


@pytest.fixture
def upstream(tmp_path, monkeypatch):
    monkeypatch.setattr(gitsync, "retry", lambda fn, **kw: fn())
    up = tmp_path / "up"
    up.mkdir()
    _git(up, "init", "-b", "main")
    _commit(up, "data/a.json", "1")
    return up


def _url(repo):
    return repo.as_uri()


@pytest.mark.parametrize("sparse", [None, ["data"]])
def test_leftovers_of_an_interrupted_update(upstream, tmp_path, sparse):
    dest = tmp_path / "mirror"
    gitsync.clone_or_pull(_url(upstream), dest, sparse=sparse)
    (dest / "data" / "a.json").write_text("half written")
    (dest / "data" / "b.json").write_text("not in the index")
    _git(dest, "add", "data/a.json")
    _commit(upstream, "data/b.json", "2")
    gitsync.clone_or_pull(_url(upstream), dest, sparse=sparse)
    assert (dest / "data" / "a.json").read_text() == "1"
    assert (dest / "data" / "b.json").read_text() == "2"


def test_diverged_history(upstream, tmp_path):
    dest = tmp_path / "mirror"
    gitsync.clone_or_pull(_url(upstream), dest)
    _commit(dest, "local.txt", "x")
    _commit(upstream, "data/a.json", "rewritten", "--amend")
    gitsync.clone_or_pull(_url(upstream), dest)
    assert (dest / "data" / "a.json").read_text() == "rewritten"
    assert not (dest / "local.txt").exists()


def test_clone_that_cannot_be_updated_is_replaced(upstream, tmp_path):
    dest = tmp_path / "mirror"
    gitsync.clone_or_pull(_url(upstream), dest)
    old = gitsync.head(dest)
    (dest / ".git" / "index.lock").write_text("")          # a killed git process
    _commit(upstream, "data/a.json", "2")
    gitsync.clone_or_pull(_url(upstream), dest)
    assert (dest / "data" / "a.json").read_text() == "2"
    assert not (dest / ".reclone").exists()
    assert not gitsync.has_commit(dest, old)              # the importers then read everything


def test_failed_download_keeps_the_old_clone(upstream, tmp_path):
    dest = tmp_path / "mirror"
    gitsync.clone_or_pull(_url(upstream), dest)
    _git(dest, "remote", "set-url", "origin", _url(tmp_path / "gone"))
    with pytest.raises(subprocess.CalledProcessError):
        gitsync.clone_or_pull(_url(tmp_path / "gone"), dest)
    assert (dest / "data" / "a.json").read_text() == "1"
    assert gitsync.head(dest)


@pytest.mark.parametrize("name,broken", [("m.json", b'{"a": "unterminated'), ("e.zip", b"PK half a zip")])
def test_broken_download_keeps_the_old_file(tmp_path, name, broken):
    path = tmp_path / name
    path.write_bytes(b"old")
    with pytest.raises(ValueError):
        write_atomic(path, broken)
    assert path.read_bytes() == b"old"
    assert os.listdir(tmp_path) == [name]


def test_broken_old_month_is_fetched_again(tmp_path, monkeypatch):
    from ingest.advisories.microsoft import sync

    (tmp_path / "2026-Sep.json").write_bytes(b'{"cut off')
    assert not readable_json(tmp_path / "2026-Sep.json")
    listing = (b'{"value": [{"ID": "2026-Sep", "CurrentReleaseDate": "2026-09"},'
               b' {"ID": "2026-Oct", "CurrentReleaseDate": "2026-10"},'
               b' {"ID": "2026-Nov", "CurrentReleaseDate": "2026-11"}]}')
    monkeypatch.setattr(sync, "_get", lambda url, timeout: listing if url.endswith("/updates") else b"{}")
    monkeypatch.setattr(sync, "_sync_dotnet", lambda dest: None)
    assert sync.run({"microsoft": tmp_path}) == 3
    assert readable_json(tmp_path / "2026-Sep.json")
