"""Download Oracle's patch update advisories as CSAF JSON.

The advisory index page links every Critical Patch Update (cpu<month><year>) and Critical Security Patch
Update (cspu<month><year>). Each has a CSAF file (published since April 2022, older ones answer 404).
Oracle revises advisories in place, so every file is fetched on each run and written when it changed.
Layout: <dir>/<name>.json
"""
import json
import re
import urllib.error
import urllib.request
from pathlib import Path

_INDEX = "https://www.oracle.com/security-alerts/"
_CSAF = "https://www.oracle.com/docs/tech/security-alerts/{}csaf.json"
_NAME = re.compile(r"/security-alerts/((?:cpu|cspu)[a-z]{3}20\d{2})\.html", re.I)
_HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; limoza-ingest/1.0)", "Accept": "*/*"}


def _get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=_HEADERS), timeout=300) as r:
        return r.read()


def run(dirs: dict):
    base = Path(dirs["oracle_cpu"])
    base.mkdir(parents=True, exist_ok=True)
    print("── sync oracle_cpu (patch update advisories) ──")
    names = sorted({n.lower() for n in _NAME.findall(_get(_INDEX).decode("utf-8", "replace"))})
    if not names:
        raise ValueError("no advisories found on the Oracle index page")
    changed, failed = 0, []
    for name in names:
        try:
            raw = _get(_CSAF.format(name))
            json.loads(raw.decode("utf-8", "replace"))          # an error page must not replace a file
        except urllib.error.HTTPError as ex:
            if ex.code != 404:
                failed.append(f"{name}: {ex}")
            continue
        except Exception as ex:
            failed.append(f"{name}: {ex}")
            continue
        path = base / f"{name}.json"
        if not path.exists() or path.read_bytes() != raw:
            path.write_bytes(raw)
            changed += 1
    if failed:
        print(f"  WARNING: {len(failed)} advisories failed, e.g. {failed[:3]}; retried next run")
    print(f"  oracle_cpu: {len(names)} advisories listed, {changed} new or changed")
    if not changed:
        return {"status": "no_new_data", "message": "no changed Oracle advisories"}
    return changed
