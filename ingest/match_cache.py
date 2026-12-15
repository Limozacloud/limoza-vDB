"""Result store for the matcher (Postgres table match_result).

Key   = sha1(identifier + NUL + version)  — the identifier is the purl (or cpe) exactly as sent, with
        all its qualifiers / cpe fields, so it carries everything the matcher uses.
Row   = the component as sent, the result row the API returns for it, and the DATA VERSION it was
        computed with. A row is served only while its data version is the current one; after a data
        change it is computed again on the next request, or ahead of it by `vdb match-warm`, the last
        step of the daily run.
Data version = latest run of the affected step, number of curations / lve / cve rows, a counter that
        /add-cve, /lve and /curation bump, and the matcher itself (its code, its table of name
        mappings, its switches), so a new matcher never serves the answers of the old one.
A row nobody asked for in MATCH_CACHE_KEEP_DAYS (default 30) is removed by `vdb match-warm`.

Not stored: requests with a request-level `host`, components with release / servicing_track /
repository_version, and components the matcher answers with no row or with several.

What the VDB cannot assess is in the same table: status = 'unknown', with the reason, the package name
and, for a build that is not the distribution's own, its vendor (the `vendor` qualifier glance sets):
    SELECT vendor, count(*) FROM match_result WHERE status = 'unknown' GROUP BY 1 ORDER BY 2 DESC;
If the store cannot be read or written the call degrades to "not stored" — matching still works.
"""
import hashlib
import json
import logging
import os
import threading
import time
from pathlib import Path
from urllib.parse import unquote

import psycopg2.extras

from ingest.core.db import get_conn

KEEP_DAYS = int(os.environ.get("MATCH_CACHE_KEEP_DAYS", "30"))
_DV_SECONDS = 30                      # how long a process trusts its computed data version
_COMPONENT_FIELDS = ("purl", "cpe", "version", "name", "path")      # what the matcher reads of a component
_lock = threading.Lock()
_dv = {"t": 0.0, "v": ""}
_code = {"v": ""}


def _warn(action: str, error: Exception) -> None:
    """Matching works without the store, so say that it failed: otherwise nobody notices."""
    logging.getLogger("vdb.match").warning("match store %s failed: %s", action, type(error).__name__)


def enabled() -> bool:
    return os.environ.get("MATCH_CACHE", "1").strip().lower() not in ("0", "false", "no", "off")


def _matcher_version() -> str:
    """The matcher as it runs in this process: its code, its name mappings, its switches."""
    if not _code["v"]:
        root = Path(__file__).resolve().parent
        files = sorted((root / "match").rglob("*.py")) + [root / "api.py", root / "component_map.py"]
        files += sorted((root.parent / "config").glob("component_map*"))
        h = hashlib.sha1()
        for f in files:
            if f.is_file():
                h.update(f.name.encode() + b"\x00" + f.read_bytes())
        for name in sorted(n for n in os.environ if n.startswith("MATCH_RHEL_")):
            h.update(f"{name}={os.environ[name].strip().lower()}".encode())
        _code["v"] = h.hexdigest()[:12]
    return _code["v"]


def data_version(fresh: bool = False) -> str:
    now = time.time()
    with _lock:
        if not fresh and _dv["v"] and now - _dv["t"] < _DV_SECONDS:
            return _dv["v"]
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("""SELECT (SELECT coalesce(max(id), 0) FROM sync_log WHERE source = 'affected' AND phase = 'ingest'),
                                  (SELECT count(*) FROM curation), (SELECT count(*) FROM lve),
                                  (SELECT count(*) FROM curation WHERE expires_at IS NULL OR expires_at > now()),
                                  (SELECT count(*) FROM cve),
                                  (SELECT coalesce(max(n), 0) FROM match_epoch)""")
            parts = list(cur.fetchone())
    finally:
        conn.close()
    parts.append(_matcher_version())
    v = hashlib.sha1(json.dumps(parts).encode()).hexdigest()[:12]
    with _lock:
        _dv.update(t=now, v=v, epoch=parts[5])
    return v


def _changed_elsewhere(cur) -> bool:
    """True when another process changed data through the API since this one computed its version."""
    cur.execute("SELECT coalesce(max(n), 0) FROM match_epoch")
    return cur.fetchone()[0] != _dv.get("epoch")


def data_version_or_none() -> str | None:
    """The current data version, None when it cannot be read (the answers are then computed, not stored)."""
    try:
        return data_version(fresh=True)
    except Exception as e:
        _warn("version", e)
        return None


def bump() -> None:
    """Data changed through this API (add-cve / lve / curation): every stored answer is out of date."""
    try:
        conn = get_conn()
        try:
            with conn, conn.cursor() as cur:
                cur.execute("INSERT INTO match_epoch (id, n) VALUES (1, 1) ON CONFLICT (id) DO UPDATE SET n = match_epoch.n + 1")
        finally:
            conn.close()
    except Exception as e:
        _warn("invalidate", e)
    with _lock:
        _dv.update(t=0.0, v="")


def _package_vendor(component: dict) -> tuple:
    """(package, vendor) of a component as sent: the name as the host knows it, and who built it when
    that is not the distribution (rpm `vendor` qualifier). For a cpe the name is vendor:product."""
    purl, cpe = component.get("purl") or "", component.get("cpe") or ""
    if purl.startswith("pkg:") and not purl.startswith("pkg:generic/"):
        body, _, qs = purl[4:].partition("?")
        at = body.rfind("@")
        if at > body.rfind("/"):
            body = body[:at]
        name = "/".join(body.split("/")[1:]) if body.startswith(("rpm/", "deb/", "apk/")) else body.partition("/")[2]
        if body.startswith(("rpm/", "deb/", "apk/")):
            name = name.partition("/")[2] or name           # without the distribution namespace
        vendor = next((kv[7:] for kv in qs.split("&") if kv.startswith("vendor=")), "")
        return unquote(name) or None, unquote(vendor) or None
    parts = (cpe or purl).split(":")
    if len(parts) > 4 and parts[0].lower() == "cpe":
        return f"{parts[3]}:{parts[4]}", None
    return None, None


def make_key(ident: str, version: str, *context: str) -> str:
    """`context` is whatever else changes the answer of this component: its other identifier and the
    identities the component map derives from its name or path. Without it two different questions
    would share one stored answer."""
    return hashlib.sha1("\x00".join((ident, version, *context)).encode()).hexdigest()


def mget(keys: list, asked: bool = True) -> list:
    """Stored rows (or None) for the given keys. `asked` notes that a caller wanted them today."""
    if not keys:
        return []
    try:
        conn = get_conn()
        try:
            with conn, conn.cursor() as cur:
                dv = data_version(fresh=_changed_elsewhere(cur))
                cur.execute("SELECT key, result FROM match_result WHERE key = ANY(%s) AND data_version = %s", (keys, dv))
                found = {k: json.loads(v) for k, v in cur.fetchall()}
                if asked:           # once a day per row; SKIP LOCKED: two requests never wait on each other
                    cur.execute("""UPDATE match_result SET last_asked = current_date WHERE key IN (
                                       SELECT key FROM match_result WHERE key = ANY(%s) AND last_asked < current_date
                                       FOR UPDATE SKIP LOCKED)""", (keys,))
        finally:
            conn.close()
        return [found.get(k) for k in keys]
    except Exception as e:
        _warn("read", e)
        return [None] * len(keys)


def mset(items: dict, computed_with: str | None) -> None:
    """Store {key: (component, result row)}. `computed_with` is the data version read before the answers
    were computed: if the data has changed since, they are dropped instead of being labelled as current."""
    if not items or computed_with is None:
        return
    try:
        dv = data_version(fresh=True)
        if dv != computed_with:
            return
        rows = []
        for k in sorted(items):         # one order for every writer, so two of them cannot block each other
            component, row = items[k]
            kept = {f: component[f] for f in _COMPONENT_FIELDS if component.get(f)}
            package, vendor = _package_vendor(kept)
            rows.append((k, json.dumps(kept), dv, json.dumps(row), row.get("status"), row.get("reason"), package, vendor))
        conn = get_conn()
        try:
            with conn, conn.cursor() as cur:
                psycopg2.extras.execute_values(cur, """
                    INSERT INTO match_result (key, component, data_version, result, status, reason, package, vendor) VALUES %s
                    ON CONFLICT (key) DO UPDATE SET component = EXCLUDED.component, data_version = EXCLUDED.data_version,
                        result = EXCLUDED.result, status = EXCLUDED.status, reason = EXCLUDED.reason,
                        package = EXCLUDED.package, vendor = EXCLUDED.vendor, computed_at = now()""", rows, page_size=200)
        finally:
            conn.close()
    except Exception as e:
        _warn("write", e)


def stats() -> dict:
    out = {"enabled": enabled()}
    if enabled():
        try:
            dv = data_version()
            conn = get_conn()
            try:
                with conn.cursor() as cur:
                    cur.execute("""SELECT count(*), count(*) FILTER (WHERE data_version = %s), min(computed_at), max(computed_at),
                                          pg_size_pretty(pg_total_relation_size('match_result')),
                                          count(*) FILTER (WHERE status = 'unknown') FROM match_result""", (dv,))
                    entries, current, oldest, newest, size, unknown = cur.fetchone()
            finally:
                conn.close()
            out.update(data_version=dv, entries=entries, current=current, unknown=unknown, size=size, keep_days=KEEP_DAYS,
                       oldest=oldest.isoformat() if oldest else None, newest=newest.isoformat() if newest else None)
        except Exception as e:
            out["error"] = str(e)[:200]
    return out


def _warm_chunk(components: list) -> None:
    from ingest import api              # imported in the worker process
    api._bulk_match_cached(components, asked=False)


def _rekey_plan(rows: list) -> tuple:
    """rows: [(key, new_key, last_asked)]. Returns (delete_keys, [(old_key, new_key, last_asked)]).

    One row per new key stays: the one that already has that key, else the first. It takes the latest
    `last_asked` of its group, so a component asked recently is not dropped as unused."""
    holder, latest = {}, {}
    for key, new, last in rows:
        if new not in holder or key == new:
            holder[new] = key
        latest[new] = max(latest.get(new, last), last)
    delete = [key for key, new, _ in rows if holder[new] != key]
    keep = [(key, new, latest[new]) for key, new, _ in rows if holder[new] == key]
    return delete, keep


def rekey(log=print) -> dict:
    """Bring stored rows to the current form of the key: one row per component, however it was asked.
    Idempotent; with nothing to change it only reads the table."""
    from ingest import api              # imported here: api imports this module
    conn = get_conn()
    try:
        with conn, conn.cursor() as cur:
            cur.execute("SELECT key, component, last_asked FROM match_result")
            rows = []
            for key, component, last in cur.fetchall():
                try:
                    ident, ver, context = api._asked(json.loads(component))
                except Exception:
                    continue
                if ident:
                    rows.append((key, make_key(ident, ver, *context), last))
            stale = [r for r in rows if r[0] != r[1]]
            if not stale:
                return {"rows": len(rows), "deleted": 0, "kept": 0}
            groups = {}
            for r in rows:
                groups.setdefault(r[1], []).append(r)
            todo = [r for g in groups.values() if len(g) > 1 or g[0][0] != g[0][1] for r in g]
            delete, move = _rekey_plan(todo)
            for i in range(0, len(delete), 5000):
                cur.execute("DELETE FROM match_result WHERE key = ANY(%s)", (delete[i:i + 5000],))
            psycopg2.extras.execute_batch(
                cur, "UPDATE match_result SET key = %s, last_asked = %s WHERE key = %s",
                [(new, last, key) for key, new, last in move], page_size=1000)
            log(f"  match-warm: rekey {len(delete):,} duplicate rows removed, {len(move):,} rows kept under their key")
            return {"rows": len(rows), "deleted": len(delete), "kept": len(move)}
    finally:
        conn.close()


def warm(workers: int = 0, chunk: int = 50, log=print) -> dict:
    """Compute every stored component whose answer is out of date, and drop what nobody asks for any more.
    Runs after the daily import, so the callers find their answers instead of waiting for them."""
    import multiprocessing
    workers = workers or int(os.environ.get("MATCH_WARM_WORKERS") or min(8, os.cpu_count() or 1))
    rekey(log)
    dv = data_version()
    conn = get_conn()
    try:
        with conn, conn.cursor() as cur:
            cur.execute("DELETE FROM match_result WHERE last_asked < current_date - %s", (KEEP_DAYS,))
            dropped = cur.rowcount
            cur.execute("SELECT key, component FROM match_result WHERE data_version <> %s ORDER BY key", (dv,))
            stale = cur.fetchall()
    finally:
        conn.close()
    log(f"  match-warm: {len(stale):,} answers out of date, {dropped:,} dropped (not asked for in {KEEP_DAYS} days), "
        f"{workers} processes")
    parts = [[json.loads(c) for _, c in stale[i:i + chunk]] for i in range(0, len(stale), chunk)]
    started, done = time.monotonic(), 0
    if parts:
        with multiprocessing.get_context("spawn").Pool(workers) as pool:
            for n, _ in enumerate(pool.imap_unordered(_warm_chunk, parts), 1):
                done = min(n * chunk, len(stale))
                if n % 500 == 0:
                    log(f"  match-warm: {done:,} of {len(stale):,} in {time.monotonic() - started:.0f}s")
    conn = get_conn()
    try:
        with conn, conn.cursor() as cur:
            # what still carries the old version got no single answer this time (or is no longer reported);
            # after a data change during the run it only was not stored, the next run computes it
            gone = 0
            if data_version(fresh=True) == dv:
                cur.execute("DELETE FROM match_result WHERE key = ANY(%s) AND data_version <> %s",
                            ([k for k, _ in stale], dv))
                gone = cur.rowcount
    finally:
        conn.close()
    seconds = time.monotonic() - started
    log(f"  match-warm: {len(stale) - gone:,} computed, {gone:,} removed (no single answer any more) in {seconds:.0f}s")
    return {"stale": len(stale), "computed": len(stale) - gone, "removed": gone, "dropped": dropped, "seconds": int(seconds)}
