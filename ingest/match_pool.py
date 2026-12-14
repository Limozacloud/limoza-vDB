"""Match a large batch on several cores.

Threads do not help here (one Python process uses one core), so the batch is cut into small chunks
that worker processes compute. Components are independent of each other, so the chunk answers put
together in input order are the same as the answer of a single pass.
"""
import json
import multiprocessing
import os
import threading
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from concurrent.futures.process import BrokenProcessPool

WORKERS = int(os.environ.get("MATCH_PARALLEL_WORKERS") or min(4, os.cpu_count() or 1))
CHUNK = int(os.environ.get("MATCH_PARALLEL_CHUNK", "10"))
MIN_COMPONENTS = int(os.environ.get("MATCH_PARALLEL_MIN", "40"))     # smaller batches stay in-process

_pool = None
_lock = threading.Lock()


def _low_priority():
    try:
        os.nice(5)                      # keep the HTTP threads (health check, small requests) responsive
    except (AttributeError, OSError):
        pass


def _executor():
    global _pool
    with _lock:
        if _pool is None:
            # "spawn": forking a process that runs request threads can copy a held lock into the child
            _pool = ProcessPoolExecutor(WORKERS, mp_context=multiprocessing.get_context("spawn"),
                                        initializer=_low_priority)
        return _pool


def _reset():
    global _pool
    with _lock:
        pool, _pool = _pool, None
    if pool is not None:
        pool.shutdown(wait=False, cancel_futures=True)


def _chunk(components, kwargs, with_positions):
    from ingest import api              # imported in the worker process
    if not with_positions:
        return api._bulk_match(components, **kwargs), None
    positions = []
    return api._bulk_match(components, positions=positions, **kwargs), positions


def usable(components) -> bool:
    return WORKERS > 1 and len(components) >= MIN_COMPONENTS


def run(components, kwargs, gone=None, positions=None):
    """Like _run, but identical components are matched once, also when they would fall into different chunks."""
    keys = [json.dumps(c, sort_keys=True, default=str) for c in components]
    first = {}
    for key, component in zip(keys, components):
        first.setdefault(key, component)
    if len(first) == len(components):
        return _run(components, kwargs, gone, positions)
    unique, rows_at = list(first.values()), []
    results, done = _run(unique, kwargs, gone, rows_at)
    if results is None:
        return None, done
    rows_of = {}
    for row, at in zip(results, rows_at):
        rows_of.setdefault(at, []).append(row)
    number = {key: n for n, key in enumerate(first)}
    out = []
    for i, key in enumerate(keys):
        for row in rows_of.get(number[key], []):
            out.append(row)
            if positions is not None:
                positions.append(i)
    return out, len(components)


def _run(components, kwargs, gone=None, positions=None):
    """(results, components_done). results is None when `gone()` said the caller left.
    Only WORKERS chunks of one request are queued at a time, so concurrent requests take turns."""
    starts = range(0, len(components), CHUNK)
    answers = [None] * len(starts)
    running, following, done = {}, 0, 0
    pool = _executor()
    try:
        while following < len(starts) or running:
            if gone and gone():
                for future in running:
                    future.cancel()
                return None, done
            while following < len(starts) and len(running) < WORKERS:
                part = components[starts[following]:starts[following] + CHUNK]
                running[pool.submit(_chunk, part, kwargs, positions is not None)] = following
                following += 1
            ready, _ = wait(running, timeout=0.2, return_when=FIRST_COMPLETED)
            for future in ready:
                number = running.pop(future)
                answers[number] = future.result()
                done += min(CHUNK, len(components) - starts[number])
    except BrokenProcessPool:
        _reset()                        # a worker died; the next request gets a fresh pool
        raise
    results = []
    for start, (rows, rows_at) in zip(starts, answers):
        results.extend(rows)
        if positions is not None:
            positions.extend(start + p for p in rows_at)
    return results, done
