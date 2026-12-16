"""Central git helpers for repo-based syncs.

Thin wrappers around the `git` CLI (the same thing GitPython shells out to, minus
the extra dependency). One place for shallow/sparse clone + update, so each
source's sync.py stays a one-liner.

A synced repo is a pure mirror of its upstream: an update takes the upstream state as it is. An
interrupted run, local leftovers or a rewritten upstream history must never block later runs, and a
clone that cannot be updated is replaced by a fresh one.

  clone_or_pull(repo, dest)                       shallow clone, else update
  clone_or_pull(repo, dest, branch="develop")     pin a branch
  clone_or_pull(repo, dest, sparse=["json_repo/W"])  partial + sparse checkout

Pair with incremental.git_changed_paths() when you need the exact changeset.
"""
import os
import shutil
import stat
import subprocess
from pathlib import Path

from ingest.core.retry import retry

_ENV = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}


def _git(*args) -> None:
    subprocess.run(["git", *args], check=True, env=_ENV)


def _git_net(*args) -> None:
    """A network git op (clone/fetch) — retried on transient failures."""
    retry(lambda: _git(*args), label=f"git {args[0]}")


def head(dest) -> str | None:
    """Current HEAD sha, or None if not a repo (use before a pull to diff later)."""
    dest = Path(dest)
    if not (dest / ".git").exists():
        return None
    out = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"],
                         capture_output=True, text=True, env=_ENV)
    return out.stdout.strip() or None


def has_commit(dest, ref: str) -> bool:
    """False after a fresh clone for a commit the older clone was at."""
    return subprocess.run(["git", "-C", str(dest), "cat-file", "-e", f"{ref}^{{commit}}"],
                          capture_output=True, env=_ENV).returncode == 0


def _rmtree(path: Path) -> None:
    def _writable(func, target, _):          # git marks object files read-only (matters on Windows)
        os.chmod(target, stat.S_IWRITE)
        func(target)
    if path.exists():
        shutil.rmtree(path, onerror=_writable)


def _checkout(dest: Path, sparse) -> None:
    """Make the work tree exactly what the current branch holds."""
    if sparse:
        _git("-C", str(dest), "sparse-checkout", "set", *sparse)
    _git("-C", str(dest), "reset", "--quiet", "--hard")
    _git("-C", str(dest), "clean", "--quiet", "-fdx")


def _update(dest: Path, sparse) -> None:
    _git_net("-C", str(dest), "fetch", "origin")                      # network
    _git("-C", str(dest), "reset", "--quiet", "--hard", "@{upstream}")
    _checkout(dest, sparse)


def _clone(repo: str, dest: Path, branch, sparse) -> None:
    """Clone beside the existing content and swap only `.git`, so a failed download changes nothing.
    Works when `dest` is a mount point, which cannot be renamed."""
    dest.mkdir(parents=True, exist_ok=True)
    tmp = dest / ".reclone"
    cmd = ["clone", "--depth=1", "--no-checkout"]
    if branch:
        cmd += ["--branch", branch]
    if sparse:
        cmd += ["--filter=blob:none", "--sparse"]

    def _do():
        _rmtree(tmp)
        _git(*cmd, repo, str(tmp))

    retry(_do, label="git clone")                                     # network
    _rmtree(dest / ".git")
    os.replace(tmp / ".git", dest / ".git")
    _rmtree(tmp)
    _checkout(dest, sparse)


def clone_or_pull(repo: str, dest, *, branch: str | None = None, sparse: list[str] | None = None) -> None:
    """Shallow-clone `repo` into `dest` if absent, else bring it to the upstream state.

    branch : restrict clone to a single branch.
    sparse : subdirs for a blob-less sparse checkout (only those paths materialise).
    """
    dest = Path(dest)
    if (dest / ".git").exists():
        try:
            _update(dest, sparse)
            return
        except subprocess.CalledProcessError as e:
            print(f"  {dest}: update failed ({' '.join(map(str, e.cmd[3:5]))}), cloning again")
    _clone(repo, dest, branch, sparse)
