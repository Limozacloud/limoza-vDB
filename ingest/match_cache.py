"""Shared result cache for the matcher (Redis).

Key   = sha1(identifier + NUL + version)  — the identifier is the purl (or cpe) exactly as sent, with
        all its qualifiers / cpe fields, so it carries everything the matcher uses; plus the DATA
        VERSION, so a data change invalidates every entry at once (the keys simply stop matching).
Value = the result row the API returns for that component.
Data version = latest run of the  step (the matcher reads only , rebuilt by atomic swaps;
        a failed run counts too), number of curations / lve / cve rows, and a counter
        that /add-cve, /lve and /curation bump. TTL (MATCH_CACHE_TTL_HOURS, default 24) is only a
        safety net against stale keys piling up; entries are never served across a data change.

Not cached: requests with a request-level `host`, components with release / servicing_track /
repository_version, and answers that are not a plain vulnerable/compliant verdict.
If Redis is unavailable every call degrades to "not cached" — matching still works.
"""
import hashlib
import json
import os
import threading
import time

from ingest.core.db import get_conn

URL = os.environ.get("REDIS_URL", "")
TTL = int(os.environ.get("MATCH_CACHE_TTL_HOURS", "24")) * 3600
_DV_SECONDS = 30                      # how long a process trusts its computed data version
_lock = threading.Lock()
_client = {"pid": None, "r": None}
_dv = {"t": 0.0, "v": ""}


def enabled() -> bool:
    return bool(URL)


def _r():
    """One redis client per process (the job workers are forked)."""
    pid = os.getpid()
    if _client["pid"] != pid:
        import redis
        _client["r"] = redis.Redis.from_url(URL, socket_timeout=2, socket_connect_timeout=2)
        _client["pid"] = pid
    return _client["r"]


def data_version() -> str:
    now = time.time()
    with _lock:
        if _dv["v"] and now - _dv["t"] < _DV_SECONDS:
            return _dv["v"]
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("""SELECT (SELECT coalesce(max(id), 0) FROM sync_log WHERE source = 'affected' AND phase = 'ingest'),
                                  (SELECT count(*) FROM curation), (SELECT count(*) FROM lve),
                                  (SELECT count(*) FROM cve)""")
            parts = list(cur.fetchone())
    finally:
        conn.close()
    try:
        parts.append(int(_r().get("vdb:epoch") or 0))
    except Exception:
        parts.append(-1)
    v = hashlib.sha1(json.dumps(parts).encode()).hexdigest()[:12]
    with _lock:
        _dv.update(t=now, v=v)
    return v


def bump() -> None:
    """Data changed through this API (add-cve / lve / curation): invalidate everything."""
    try:
        _r().incr("vdb:epoch")
    except Exception:
        pass
    with _lock:
        _dv.update(t=0.0, v="")


def make_key(ident: str, version: str) -> str:
    return hashlib.sha1((ident + "\x00" + version).encode()).hexdigest()


def mget(keys: list) -> list:
    """Cached rows (or None) for the given keys."""
    if not keys:
        return []
    try:
        dv = data_version()
        out = []
        r = _r()
        for i in range(0, len(keys), 2000):
            vals = r.mget(["m:%s:%s" % (dv, k) for k in keys[i:i + 2000]])
            out += [json.loads(x) if x else None for x in vals]
        hits = sum(1 for x in out if x is not None)
        r.incrby("vdb:stat:hits", hits)
        r.incrby("vdb:stat:misses", len(out) - hits)
        return out
    except Exception:
        return [None] * len(keys)


def mset(items: dict) -> None:
    if not items:
        return
    try:
        dv = data_version()
        pipe = _r().pipeline(transaction=False)
        for k, row in items.items():
            pipe.set("m:%s:%s" % (dv, k), json.dumps(row), ex=TTL)
        pipe.execute()
    except Exception:
        pass


def stats() -> dict:
    out = {"enabled": enabled()}
    if enabled():
        try:
            r = _r()
            h, m = int(r.get("vdb:stat:hits") or 0), int(r.get("vdb:stat:misses") or 0)
            out.update(data_version=data_version(), entries=r.dbsize(), hits=h, misses=m,
                       hit_rate=round(h / (h + m), 3) if h + m else None,
                       memory=r.info("memory").get("used_memory_human"), ttl_hours=TTL // 3600)
        except Exception as e:
            out["error"] = str(e)[:200]
    return out
