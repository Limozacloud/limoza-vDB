"""Asynchronous bulk matching: submit any number of components, poll, fetch results paged.

POST   /match/jobs                       {components:[...], host?}  -> 202 {job_id, total, chunks}
GET    /match/jobs/{id}                  -> {status: queued|processing|done|failed, total, processed, ...}
GET    /match/jobs/{id}/results?page=&size=   -> one entry per submitted component, in input order,
                                            each with "index" (position in the submission);
                                            components the matcher does not report (e.g. inactive
                                            kernel packages) come back as status "skipped".
DELETE /match/jobs/{id}

State lives in Postgres, so any API container can answer any request. The work is split into
chunks; a pool of worker PROCESSES (not threads: the GIL pins a Python process to one core)
claims chunks with FOR UPDATE SKIP LOCKED. The number of workers (MATCH_WORKERS per container)
is the only load limit: more jobs queue, they do not add load.
"""
import json
import multiprocessing
import os
import threading
import time
import uuid

import psycopg2.extras

from ingest.core.db import get_conn

CHUNK = int(os.environ.get("MATCH_JOB_CHUNK", "50"))
WORKERS = int(os.environ.get("MATCH_WORKERS", "4"))
TTL_HOURS = int(os.environ.get("MATCH_JOB_TTL_HOURS", "24"))
STALE_MIN = 10
MAX_COMPONENTS = int(os.environ.get("MATCH_JOB_MAX_COMPONENTS", "200000"))

DDL = """
CREATE TABLE IF NOT EXISTS match_job (
    id          UUID PRIMARY KEY,
    total       INTEGER NOT NULL,
    host        JSONB,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS match_job_chunk (
    job_id      UUID NOT NULL REFERENCES match_job(id) ON DELETE CASCADE,
    chunk_no    INTEGER NOT NULL,
    start_idx   INTEGER NOT NULL,
    components  JSONB NOT NULL,
    status      TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','failed')),
    results     JSONB,
    error       TEXT,
    claimed_at  TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    PRIMARY KEY (job_id, chunk_no)
);
CREATE INDEX IF NOT EXISTS idx_match_job_chunk_queued ON match_job_chunk (job_id, chunk_no) WHERE status = 'queued';
"""


def ensure_tables():
    conn = get_conn()
    try:
        with conn, conn.cursor() as cur:
            cur.execute(DDL)
    finally:
        conn.close()


def submit(components: list, host=None) -> dict:
    if not isinstance(components, list) or not components:
        raise ValueError("components: non-empty list required")
    if len(components) > MAX_COMPONENTS:
        raise ValueError("components: at most %d per job" % MAX_COMPONENTS)
    job_id = str(uuid.uuid4())
    chunks = [(job_id, n, i, json.dumps(components[i:i + CHUNK]))
              for n, i in enumerate(range(0, len(components), CHUNK))]
    conn = get_conn()
    try:
        with conn, conn.cursor() as cur:
            cur.execute("DELETE FROM match_job WHERE created_at < now() - %s * interval '1 hour'", (TTL_HOURS,))
            cur.execute("INSERT INTO match_job (id, total, host) VALUES (%s, %s, %s)",
                        (job_id, len(components), json.dumps(host) if isinstance(host, dict) else None))
            psycopg2.extras.execute_values(
                cur, "INSERT INTO match_job_chunk (job_id, chunk_no, start_idx, components) VALUES %s",
                chunks, template="(%s, %s, %s, %s::jsonb)")
    finally:
        conn.close()
    return {"job_id": job_id, "total": len(components), "chunks": len(chunks)}


def status(job_id: str):
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT total, created_at FROM match_job WHERE id = %s", (job_id,))
            job = cur.fetchone()
            if not job:
                return None
            cur.execute("""SELECT count(*), count(*) FILTER (WHERE status = 'done'),
                                  count(*) FILTER (WHERE status = 'failed'),
                                  count(*) FILTER (WHERE status = 'running'),
                                  coalesce(sum(jsonb_array_length(components)) FILTER (WHERE status = 'done'), 0),
                                  min(error)
                           FROM match_job_chunk WHERE job_id = %s""", (job_id,))
            n, done, failed, running, processed, err = cur.fetchone()
    finally:
        conn.close()
    if failed:
        st = "failed"
    elif done == n:
        st = "done"
    elif running or done:
        st = "processing"
    else:
        st = "queued"
    out = {"job_id": job_id, "status": st, "total": job[0], "processed": int(processed),
           "chunks": n, "chunks_done": done, "created_at": job[1].isoformat()}
    if err:
        out["error"] = err
    return out


def results(job_id: str, page: int, size: int):
    """Entries for input indices [(page-1)*size, page*size); None if the job is unknown."""
    size = max(1, min(size, 2000))
    page = max(1, page)
    lo, hi = (page - 1) * size, page * size
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT total FROM match_job WHERE id = %s", (job_id,))
            row = cur.fetchone()
            if not row:
                return None
            total = row[0]
            cur.execute("""SELECT start_idx, jsonb_array_length(components), results
                           FROM match_job_chunk
                           WHERE job_id = %s AND status = 'done'
                             AND start_idx < %s AND start_idx + jsonb_array_length(components) > %s
                           ORDER BY chunk_no""", (job_id, hi, lo))
            rows = cur.fetchall()
    finally:
        conn.close()
    out = []
    for start, n, res in rows:
        by_idx = {r["index"]: r for r in (res or [])}
        for i in range(start, start + n):
            if lo <= i < hi:
                out.append(by_idx.get(i) or {"index": i, "status": "skipped"})
    return {"job_id": job_id, "total": total, "page": page, "size": size,
            "pages": (total + size - 1) // size, "results": out}


def delete(job_id: str) -> bool:
    conn = get_conn()
    try:
        with conn, conn.cursor() as cur:
            cur.execute("DELETE FROM match_job WHERE id = %s", (job_id,))
            return cur.rowcount > 0
    finally:
        conn.close()


_CLAIM = """
UPDATE match_job_chunk SET status = 'running', claimed_at = now()
WHERE (job_id, chunk_no) = (
    SELECT c.job_id, c.chunk_no FROM match_job_chunk c JOIN match_job j ON j.id = c.job_id
    WHERE c.status = 'queued' ORDER BY j.created_at, c.chunk_no
    LIMIT 1 FOR UPDATE OF c SKIP LOCKED)
RETURNING job_id, chunk_no, start_idx, components,
          (SELECT host FROM match_job WHERE id = match_job_chunk.job_id)
"""


def _work_one(bulk_match) -> bool:
    conn = get_conn()
    try:
        with conn, conn.cursor() as cur:
            cur.execute("""UPDATE match_job_chunk SET status = 'queued', claimed_at = NULL
                           WHERE status = 'running' AND claimed_at < now() - %s * interval '1 minute'""", (STALE_MIN,))
            cur.execute(_CLAIM)
            row = cur.fetchone()
        if not row:
            return False
        job_id, chunk_no, start, comps, host = row
        positions = []
        try:
            res = bulk_match(comps, host, positions)
            out = [{"index": start + p, **r} for p, r in zip(positions, res)]
            with conn, conn.cursor() as cur:
                cur.execute("""UPDATE match_job_chunk SET status = 'done', results = %s, finished_at = now()
                               WHERE job_id = %s AND chunk_no = %s""", (json.dumps(out), job_id, chunk_no))
        except Exception as e:
            with conn, conn.cursor() as cur:
                cur.execute("""UPDATE match_job_chunk SET status = 'failed', error = %s, finished_at = now()
                               WHERE job_id = %s AND chunk_no = %s""", (str(e)[:500], job_id, chunk_no))
        return True
    finally:
        conn.close()


def _worker(bulk_match):
    try:
        os.nice(5)                  # keep the HTTP threads of the container responsive
    except OSError:
        pass
    while True:
        try:
            if not _work_one(bulk_match):
                time.sleep(0.5)
        except Exception:
            time.sleep(2)           # database hiccup: retry


def start_workers(bulk_match, n: int = WORKERS):
    """Fork n worker processes and keep them alive. Call before serving, after ensure_tables()."""
    ctx = multiprocessing.get_context("fork")
    procs = []

    def spawn():
        p = ctx.Process(target=_worker, args=(bulk_match,), daemon=True)
        p.start()
        return p

    procs.extend(spawn() for _ in range(n))

    def supervise():
        while True:
            time.sleep(10)
            for i, p in enumerate(procs):
                if not p.is_alive():
                    procs[i] = spawn()

    threading.Thread(target=supervise, daemon=True).start()
