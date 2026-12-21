"""Plain REST API — bulk match + LVE create, no LLM, zero per-call cost.

Runs the same matcher core as `vdb match`, but as a direct HTTP service
for batch callers (a scanner / Windmill posting tens of thousands of components at once).
No model is involved, so there is no token cost — just a DB lookup.

    GET  /healthz
    GET  /watch[?since=ISO]  (any valid token) → new CVEs worth a look, as the watcher service (`vdb watch`) collected them.
    POST /match   (any valid token)   { "components": [ {purl|cpe, version, release?,
                                         repository_version?, servicing_track?}, … ] }
                                       → per component {status, cves} + summary. Deduped.
                                       repository_version → per-CVE repo_fixable + repo_fixed_cves
                                       (does the version in your repo close it? re-match & diff).
    POST /lve     (role lve_writer)    { "product", "title", "fixed"?, … } → create an LVE
                                       (a DB trigger materialises its affected row at once).
    POST /add-cve (role cve_writer)    { "cve_ids": ["CVE-…", …] } (max 50) → load brand-new CVEs now
                                       (CVE record + cvelistv5 affected rows, see `vdb add-cve`).

Auth: a Bearer HS256 JWT — the same token `vdb create-token` mints — verified locally with
the standard library (no external call). /match accepts any valid token; /lve requires the
lve_writer role, /add-cve the cve_writer role (mint with `vdb create-token --role cve_writer`). With no HASURA_JWT_SECRET set, auth is disabled (dev only).

Run: `vdb api` (or `python -m ingest.api`); listens on $API_PORT (default 8770).
"""
import base64
import datetime
import gzip
import hashlib
import hmac
import json
import logging
import os
import re
import select
import socket
import sys
import threading
import time
from concurrent.futures.process import BrokenProcessPool
from logging.handlers import TimedRotatingFileHandler
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import psycopg2

from ingest import match_cache, match_jobs, match_pool, watch
from ingest.matcher_mapper import mapped_identities
from ingest.core.cveid import normalize
from ingest.core.db import get_conn
from ingest.match import (_sharepoint_product_line, cpe_qualifiers, is_third_party_build,
                          load_curations, match, parse_cpe, parse_purl, remediation)

# Microsoft .NET CPE products whose `other` field carries the MSRC family (dotnet_framework_product).
_DOTNET_CPE_PRODUCTS = {".net_framework", ".net", ".net_core", "asp.net_core", "dotnet_framework"}

# INTERMEDIATE (remove with GH #66): glance used to bake R2/SP into the Windows product name
# (windows_server_2012_r2); the NVD form keeps them in the CPE update field (windows_server_2012 + r2).
# What the MSRC rows carry in source_data.windows_product: the R2 releases keep _r2
# (windows_server_2012_r2, windows_server_2008_r2), SP2 does not (windows_server_2008, checked on the
# stored rows). So _spN is folded off the host product and R2 is always present, whichever form the CPE has.
_WIN_SP = re.compile(r"(.+?)_(sp\d+)$")


def _win_host_product(prod: str, update: str = "") -> str:
    """The windows_product an MSRC row of this host's release carries."""
    m = _WIN_SP.match(prod or "")
    base = m.group(1) if m else (prod or "")
    if update == "r2" and not base.endswith("_r2"):
        base += "_r2"
    return base


_SECRET = os.environ.get("HASURA_JWT_SECRET", "")


def _verify(token: str):
    """Validate an HS256 JWT with stdlib only → claims payload, or None."""
    try:
        h, p, s = token.split(".")
        want = base64.urlsafe_b64encode(
            hmac.new(_SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
        if not hmac.compare_digest(want, s):
            return None
        payload = json.loads(base64.urlsafe_b64decode(p + "=="))
        if payload.get("exp", 0) < time.time():
            return None
        return payload
    except Exception:
        return None


def _roles(payload) -> list:
    return (payload or {}).get("https://hasura.io/jwt/claims", {}).get("x-hasura-allowed-roles", [])


def _fmt(findings: dict) -> list:
    out = []
    for cid, hits in sorted(findings.items()):
        applicable = [hit for hit in hits if len(hit) < 6 or hit[5].get("state") == "applicable"]
        selected = next((hit for hit in applicable if hit[2] or hit[3]), None)
        if selected is None and applicable:
            selected = applicable[0]
        candidates = [] if selected else [
            {"fixed": hit[2], "fix_kb": hit[3],
             "applicability": hit[5].get("source_data", {})}
            for hit in hits if len(hit) > 5 and hit[5].get("state") == "unknown"
        ]
        out.append({"id": cid,
                    "fixed": selected[2] if selected else None,
                    "fix_kb": selected[3] if selected else None,
                    "selection": "applicable" if selected else "ambiguous",
                    "candidates": candidates,
                    "status": hits[0][1],
                    "sources": sorted({hit[0] for hit in hits})})
    return out


def _cve_has_data(conn, cve: str) -> bool:
    with conn.cursor() as cur:
        cur.execute("SELECT EXISTS (SELECT 1 FROM affected WHERE cve_id = %s)", (cve,))
        return bool(cur.fetchone()[0])


def _cve_state(cve: str, entry: dict, has_data: bool = True) -> dict:
    """What one CVE means for one component: vulnerable, patched (the fix is reached), not_affected or unknown."""
    own = next((c for c in entry.get("cves", []) if c["id"] == cve), None)
    if own:
        return {"id": cve, "status": "vulnerable", "fixed": own["fixed"], "fix_kb": own["fix_kb"]}
    if entry["status"] == "unknown":
        return {"id": cve, "status": "unknown", "fixed": None, "fix_kb": None}
    fix = (entry.get("_patched") or {}).get(cve)
    if fix and fix[0] is None:      # a fix is reached only if the component runs on the platform we do not know
        return {"id": cve, "status": "unknown", "fixed": None, "fix_kb": None}
    if fix:
        return {"id": cve, "status": "patched", "fixed": fix[0], "fix_kb": fix[1]}
    # without a single affected row the CVE is not analysed yet: nothing can be ruled out
    return {"id": cve, "status": "not_affected" if has_data else "unknown", "fixed": None, "fix_kb": None}


_LOG, _LOG_LOCK = None, threading.Lock()


def _log(message: str) -> None:
    """Request log (sizes and durations, never content): a file, rotated at midnight UTC, one old day kept."""
    global _LOG
    with _LOG_LOCK:
        if _LOG is None:
            logger = logging.getLogger("vdb.match")
            logger.setLevel(logging.INFO)
            logger.propagate = False
            try:
                handler = TimedRotatingFileHandler(os.environ.get("MATCH_LOG_FILE", "/tmp/vdb-match.log"),
                                                   when="midnight", backupCount=1, utc=True, encoding="utf-8")
            except OSError:
                handler = logging.StreamHandler(sys.stdout)
            formatter = logging.Formatter("%(asctime)sZ %(message)s")
            formatter.converter = time.gmtime
            handler.setFormatter(formatter)
            logger.addHandler(handler)
            _LOG = logger
    _LOG.info(message)


class _ClientGone(Exception):
    """The caller closed the connection: nobody is waiting for this answer any more."""


def _client_gone(sock) -> bool:
    """True when the peer has closed the connection. Only valid after the request body was read:
    a readable socket then means end of stream (or a further request, which is left unread)."""
    try:
        readable, _, _ = select.select([sock], [], [], 0)
        return bool(readable) and not sock.recv(1, socket.MSG_PEEK)
    except OSError:
        return True


def _match_any(components: list, host=None, positions=None, cve=None, gone=None) -> list:
    """Large batches on several cores, small ones in this process. Only for HTTP requests: the job
    workers are daemon processes already running side by side and call _bulk_match directly."""
    if match_pool.usable(components):
        try:
            results, done = match_pool.run(components, {"host": host, "cve": cve}, gone, positions)
        except BrokenProcessPool:
            _log("match: a worker process died, computing in one process")
        else:
            if results is None:
                _log(f"match aborted: client gone after {done} of {len(components)} components")
                raise _ClientGone
            return results
    return _bulk_match(components, host, positions, cve=cve, gone=gone)


def _bulk_match(components: list, host=None, positions=None, cve=None, gone=None) -> list:
    """Match a batch; identical (ident, version, release) tuples are computed once. With `cve` every result also says
    what that CVE means for the component (field `cve`); everything else in the answer is the same as without it."""
    conn = get_conn()
    try:
        curations = load_curations(conn)          # load once, apply to every component
        cache, repo_cache, results = {}, {}, []
        has_data = _cve_has_data(conn, cve) if cve else True
        # An explicit request-level `host` is the fallback context (a caller may still pass one); each
        # component's own CPE fields override it below. There is NO shared batch-level host DERIVED from
        # other components' CPEs — a fleet-scale request is a deduplicated distinct-CPE list across many
        # machines, so deriving a shared host from them would contaminate results (an Azure record
        # making a Standard-Server record Hotpatch-applicable). glance stamps each component's own host
        # context into its CPE, so each is self-contained; the request-host only fills genuine gaps.
        request_host = dict(host) if isinstance(host, dict) else {}
        cur_pos = None
        for pos, c in enumerate(components):
            if gone and gone():
                _log(f"match aborted: client gone after {pos} of {len(components)} components")
                raise _ClientGone
            if positions is not None:   # results added since the last turn belong to the previous input
                positions.extend([cur_pos] * (len(results) - len(positions)))
            cur_pos = pos
            purl, cpe = c.get("purl") or "", c.get("cpe") or ""
            # a generic purl (pkg:generic/…) carries no ecosystem and never matches; prefer
            # the CPE then. A real ecosystem purl (rpm/deb/pypi/…) wins over the CPE.
            ident = purl if (purl and not purl.startswith("pkg:generic/")) else (cpe or purl)
            ver = _identifier_version(ident)     # the `version` field is ignored: the purl / cpe is the truth
            rel = c.get("release") or None
            mapped = mapped_identities(c, ident, ver)          # ingest/matcher_mapper.py: the one place for name gaps
            if ident.startswith("pkg:rpm/") or ident.startswith("pkg:deb/"):
                _, name, _, quals, _ = parse_purl(ident)
                # an installed-but-not-running kernel build (active=false, rpm or deb) — the
                # active main package already carries these CVEs.
                if quals.get("active") == "false":
                    continue
                # a satellite package of a bigger kernel build — the main kernel package
                # already covers it: rpm (upstream=kernel, e.g. kernel-tools, python3-perf on
                # a RHEL/SUSE build) or deb (upstream starts with "linux", e.g. linux-headers-*,
                # linux-*-gcp-6.17 — Ubuntu's per-flavor source names: linux, linux-meta,
                # linux-signed, linux-gcp-6.17, linux-meta-gcp-6.17, ...). rpm's bare kernel
                # roots (kernel, kernel-uek, kernel-rt, ...) carry no upstream qualifier (they
                # ARE their own upstream, so scanners skip the redundant tag) — caught instead
                # by name.startswith("kernel"). Safe because active=true always wins first:
                # this whole check only applies to non-active entries, so an actually-running
                # kernel-rt (or any other kernel-family root) is never hidden — only inactive/
                # duplicate installs are, exactly like an inactive standard kernel build. On deb
                # the running kernel image itself also carries an upstream qualifier
                # (linux-image-*-gcp?upstream=linux-signed-gcp-6.17&active=true), unlike rpm's
                # kernel-core which carries none — same active=true-wins logic applies there too.
                if quals.get("active") != "true":
                    upstream = quals.get("upstream") or ""
                    if ((ident.startswith("pkg:rpm/") and (upstream == "kernel" or name.startswith("kernel")))
                            or (ident.startswith("pkg:deb/") and upstream.startswith("linux"))):
                        continue
            preferred_track = c.get("servicing_track")
            # Per-component applicability context: start from the request-host fallback, then let THIS
            # component's own CPE fields override it (never derived from other components' CPEs). glance
            # encodes the context in the CPE's 2.3 fields; the metadata block is dropped fleet-side.
            host, metadata = dict(request_host), {}
            if cpe.startswith("cpe:"):
                cpe_fields = cpe.lower().split(":") + [""] * 8
                cpe_prod = cpe_fields[4]
                q = cpe_qualifiers(cpe)
                if cpe_prod.startswith("windows_"):
                    # An OS component: its own product + edition / installation type / Azure / arch.
                    host["windows_product"] = _win_host_product(cpe_prod, cpe_fields[6])   # INTERMEDIATE (GH #66)
                    if q.get("sw_edition"):
                        host["windows_edition_id"] = q["sw_edition"]
                    if q.get("target_sw"):
                        host["windows_installation_type"] = q["target_sw"]
                    if q.get("other"):
                        host["windows_composition_edition_id"] = q["other"]
                    if q.get("target_hw"):
                        host["architecture"] = q["target_hw"]
                else:
                    # An app component (e.g. .NET): its host OS product is stamped in target_sw, its
                    # own architecture in target_hw, its .NET family in other, and — since target_sw is
                    # taken by the OS product — the host installation type (server/server_core/client)
                    # in sw_edition, so a Server-Core-only .NET fix is scoped correctly.
                    if q.get("target_sw", "").startswith("windows"):
                        host["windows_product"] = _win_host_product(q["target_sw"])   # INTERMEDIATE (GH #66)
                    if q.get("sw_edition"):
                        host["windows_installation_type"] = q["sw_edition"]
                    if q.get("target_hw"):
                        host["architecture"] = q["target_hw"]
                    if cpe_prod in _DOTNET_CPE_PRODUCTS and q.get("other"):
                        metadata["dotnet_framework_product"] = q["other"]
            context_key = json.dumps({"host": host, "metadata": metadata}, sort_keys=True)
            k = (ident, cpe, tuple(m.identity for m in mapped), ver, rel, preferred_track, context_key)
            if k not in cache and is_third_party_build(ident) and not mapped:
                # Not assessable against distro advisories (see is_third_party_build) — report it as
                # such instead of "compliant". glance sends the build's upstream identity (e.g.
                # cpe:…:php:php:8.4.24, from the binary inside it) as a separate component.
                cache[k] = {"status": "unknown", "cves": [], "reason": "third_party_build",
                            "identity_source": "primary", "_matched_component": ident}
            if k not in cache:
                try:
                    fixes_met = {}
                    want = {"patched": fixes_met} if cve else {}
                    f = match(conn, ident, ver, rel, curations, servicing_track=preferred_track,
                              host=host, component_metadata=metadata, **want)
                    matched_ident = ident
                    identity_source = "primary"
                    # ingest/matcher_mapper.py: ask the extra identities of this component. `fallback` rows only
                    # when the own identity found nothing, `merge` rows always (only CVEs that are new are added).
                    also = []
                    had_own = bool(f)                              # the own identity found CVEs itself
                    todo = [m for m in mapped if m.mode == "merge" or not f]
                    decidable = None                               # CVEs a re-match of matched_ident can judge
                    if todo:
                        merged, first, first_added = dict(f), None, []
                        for m in todo:
                            try:
                                part = match(conn, m.identity, m.version, rel if m.identity.startswith("pkg:") else None,
                                             curations, servicing_track=preferred_track, host=host,
                                             component_metadata=metadata, **want)
                            except psycopg2.Error:
                                raise                              # no answer, not a clean one
                            except Exception:
                                part = {}                          # a mapped identity that cannot be asked
                            added = [cve_id for cve_id in part if cve_id not in merged]
                            for cve_id in added:
                                merged[cve_id] = list(part[cve_id])
                            if added:
                                if had_own:
                                    also.append(m.identity)        # only reported when it ADDED to the own answer
                                if first is None:
                                    first, first_added = m, added
                        if first is not None:
                            decidable = set(f) if f else set(first_added)
                            if f:                                  # own identity found CVEs too: it stays the answer's identity
                                identity_source = "primary"
                            else:
                                matched_ident, identity_source = first.identity, first.reason
                            f = merged
                    # mapped but nothing found: a third-party build stays 'unknown', not 'compliant'
                    unassessed = not f and bool(mapped) and is_third_party_build(ident)
                    cache[k] = {"status": "vulnerable" if f else ("unknown" if unassessed else "compliant"),
                                **({"reason": "third_party_build"} if unassessed else {}),
                                **({"also_matched": also} if also else {}),
                                "remediation": remediation(
                                    f, component=matched_ident, version=ver, preferred_track=preferred_track),
                                "cves": _fmt(f), "identity_source": identity_source,
                                "_matched_component": matched_ident, "_patched": fixes_met, "_decidable": decidable}
                except Exception as e:
                    cache[k] = {"status": "unknown", "cves": [], "error": str(e),
                                "identity_source": "primary", "_matched_component": ident}
            entry = cache[k]
            matched_ident = entry["_matched_component"]
            # an answer found through the component map is reported under the requested identity;
            # the CPE it was matched with goes into matched_component
            via_map = entry["_matched_component"] != ident     # found under a mapped identity: report the requested one
            report_ident = ident if via_map else matched_ident
            map_extra = {"matched_component": matched_ident} if via_map else {}

            def public_entry(value: dict) -> dict:
                return {field: item for field, item in value.items() if not field.startswith("_")}

            # repository_version: "would the version available in OUR repo close these CVEs?"
            # Re-match with that version as the installed one — a CVE that drops out is one the repo
            # version fixes (same comparator, vendor scoping, epoch, curations as the real match).
            repo_ver = c.get("repository_version")
            extra = {"cve": _cve_state(cve, entry, has_data)} if cve else {}
            if repo_ver:
                extra["repository_version"] = repo_ver
                extra["repo_fixed_cves"] = []
                if entry.get("cves"):
                    sharepoint_line_mismatch = False
                    if matched_ident.startswith("cpe:"):
                        cpe_key, _ = parse_cpe(matched_ident)
                        if cpe_key and cpe_key.split(":")[4] == "sharepoint_server":
                            sharepoint_line_mismatch = (
                                _sharepoint_product_line(ver) != _sharepoint_product_line(repo_ver))
                    if sharepoint_line_mismatch:
                        # The generic SharePoint CPE is shared by 2016, 2019 and Subscription
                        # Edition. A foreign edition's repository build is not an applicable
                        # upgrade even when independently matching it makes the CVE disappear.
                        entry = {**entry, "cves": [{**cv, "repo_fixable": False}
                                                   for cv in entry["cves"]]}
                        results.append({"component": report_ident, "version": c.get("version") or "", **map_extra, **public_entry(entry), **extra})
                        continue
                    rk = (matched_ident, repo_ver, rel, preferred_track, context_key)
                    if rk not in repo_cache:
                        try:
                            repo_cache[rk] = set(match(
                                conn, matched_ident, repo_ver, rel, curations,
                                servicing_track=preferred_track, host=host,
                                component_metadata=metadata,
                            ))
                        except Exception:
                            repo_cache[rk] = None            # unparseable repo version → can't decide
                    still_open = repo_cache[rk]
                    if still_open is not None:
                        judged = entry.get("_decidable")
                        fixedset = {cv["id"] for cv in entry["cves"]
                                    if cv["id"] not in still_open and (judged is None or cv["id"] in judged)}
                        entry = {**entry, "cves": [{**cv, "repo_fixable": cv["id"] in fixedset}
                                                   for cv in entry["cves"]]}
                        extra["repo_fixed_cves"] = sorted(fixedset)
            results.append({"component": report_ident, "version": c.get("version") or "", **map_extra, **public_entry(entry), **extra})
        if positions is not None:
            positions.extend([cur_pos] * (len(results) - len(positions)))
        return results
    finally:
        conn.close()


_NO_CACHE_FIELDS = ("release", "servicing_track", "repository_version")
# "unknown" is stored too: it is as much a result of the data as a verdict, and the stored rows are the
# list of what the VDB cannot assess yet (match_result WHERE status = 'unknown').
_STORED_STATUS = ("vulnerable", "compliant", "unknown")


def _real(value, prefix: str) -> str:
    """A purl / cpe as given, "" for what only stands in its place: the backend sends the text "BsonNull" for a
    missing cpe, and that must not make a second question out of a component."""
    value = value if isinstance(value, str) else ""
    return value if value.startswith(prefix) else ""


def _identifier_version(ident: str) -> str:
    """The version the matcher compares: the one in the purl (with the rpm epoch, as match() adds it) or in
    the cpe. The request's `version` field is not looked at."""
    try:
        if ident.startswith("cpe:"):
            return parse_cpe(ident)[1] or ""
        _, _, version, quals, _ = parse_purl(ident)
    except Exception:
        return ""
    if version and quals.get("epoch") and ident.startswith("pkg:rpm/") and ":" not in version:
        version = f"{quals['epoch']}:{version}"
    return version or ""


def _asked(component: dict) -> str:
    """The identifier a stored answer is for. The purl (never a generic one), else the cpe; it carries the
    version. A placeholder ("BsonNull") is no purl / cpe. A generic purl never matches, so it is no identifier."""
    purl, cpe = _real(component.get("purl"), "pkg:"), _real(component.get("cpe"), "cpe:")
    return purl if (purl and not purl.startswith("pkg:generic/")) else (cpe or purl)


def question_key(component: dict) -> str:
    """Two components with the same key get the same answer."""
    ident = _asked(component)
    if not ident:       # nothing to key on: only exact copies are the same question
        return json.dumps(component, sort_keys=True, default=str)
    return json.dumps([ident, *[component.get(f) for f in _NO_CACHE_FIELDS]], default=str)


def _bulk_match_cached(components: list, host=None, positions=None, compute=None, asked=True) -> list:
    """_bulk_match with the shared result cache in front: known components are answered from it, only
    the rest is computed (and then stored). Same rows, same order, same `positions` contract.
    `asked=False` is the nightly recomputation: it does not count as a caller asking for the component."""
    if host or not match_cache.enabled() or not components:
        return (compute or _bulk_match)(components, host, positions)
    n = len(components)
    keys = [None] * n
    for i, c in enumerate(components):
        if isinstance(c, dict) and not any(c.get(f) for f in _NO_CACHE_FIELDS):
            ident = _asked(c)
            if ident:
                keys[i] = match_cache.make_key(ident, "")
    idx = [i for i in range(n) if keys[i]]
    version_before = match_cache.data_version_or_none() if idx else None
    cached = {}
    for i, row in zip(idx, match_cache.mget([keys[i] for i in idx], asked)):
        if row is not None:
            # one stored answer serves every shape of the question; `version` echoes the caller's own field
            cached[i] = {**row, "version": components[i].get("version") or ""} if "version" in row else row
    miss = [i for i in range(n) if i not in cached]
    by_miss, pos_m = {}, []
    if miss:
        res_m = (compute or _bulk_match)([components[i] for i in miss], None, pos_m)
        for p, r in zip(pos_m, res_m):
            by_miss.setdefault(miss[p], []).append(r)
    out, out_pos, store = [], [], {}
    for i in range(n):
        rows = [cached[i]] if i in cached else by_miss.get(i, [])
        for r in rows:
            out.append(r)
            out_pos.append(i)
        if (i not in cached and keys[i] and len(rows) == 1 and rows[0].get("status") in _STORED_STATUS
                and not rows[0].get("error")):
            store[keys[i]] = (components[i], rows[0])
    match_cache.mset(store, version_before)
    if positions is not None:
        positions.extend(out_pos)
    return out


_CUR_ACTIONS = ("suppress", "set_status", "set_fixed")
_CUR_STATUS = ("not_affected", "under_investigation", "affected", "fixed", "wont_fix", "unknown")


def _create_curation(d: dict) -> dict:
    """Insert a curation rule. Required: cve_id, action, reason. Selector + new-value fields
    are optional per action (validated to mirror the table CHECKs)."""
    cve, action, reason = d.get("cve_id"), d.get("action"), d.get("reason")
    if not cve or not action or not reason:
        raise ValueError("cve_id, action and reason are required")
    if action not in _CUR_ACTIONS:
        raise ValueError(f"action must be one of {', '.join(_CUR_ACTIONS)}")
    if action == "set_status":
        if d.get("status") not in _CUR_STATUS:
            raise ValueError(f"set_status needs status ∈ {', '.join(_CUR_STATUS)}")
    if action == "set_fixed" and not any(d.get(f) for f in ("fixed", "introduced", "last_affected")):
        raise ValueError("set_fixed needs at least one of fixed / introduced / last_affected")
    cols = ("cve_id", "action", "coord", "ecosystem", "package", "cpe23", "release", "source",
            "status", "fixed", "introduced", "last_affected", "reason", "created_by", "expires_at")
    rec = {c: d.get(c) for c in cols if d.get(c) is not None}
    rec["cve_id"], rec["action"], rec["reason"] = cve, action, reason
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(f"INSERT INTO curation ({','.join(rec)}) "
                        f"VALUES ({','.join(['%s'] * len(rec))}) RETURNING id",
                        list(rec.values()))
            rec["id"] = cur.fetchone()[0]
        conn.commit()
        return rec
    finally:
        conn.close()


def _list_curations() -> list:
    conn = get_conn()
    try:
        cols = ("id", "cve_id", "action", "coord", "ecosystem", "package", "cpe23", "release",
                "source", "status", "fixed", "introduced", "last_affected", "reason",
                "created_by", "created_at", "expires_at")
        with conn.cursor() as cur:
            cur.execute(f"SELECT {','.join(cols)} FROM curation ORDER BY created_at DESC LIMIT 1000")
            return [{c: (v.isoformat() if hasattr(v, "isoformat") else v)
                     for c, v in zip(cols, row)} for row in cur.fetchall()]
    finally:
        conn.close()


def _create_lve(d: dict) -> dict:
    if d["product"].startswith("cpe:"):
        key, _ = parse_cpe(d["product"])
        if not key:
            raise ValueError("invalid cpe 2.3 string")
        ident = {"coord": "cpe", "cpe23": key}
    else:
        ptype, name, _, quals, _ = parse_purl(d["product"])
        if ptype == "generic":
            raise ValueError(
                "generic purls are not allowed for LVEs — a generic purl never matches a scanned "
                "component. Identify the product with a CPE 2.3 string (cpe:2.3:...) or an "
                "ecosystem/distro purl (pkg:rpm|deb|apk|pypi|npm|gem|golang|maven|cargo/...).")
        ident = {"coord": "purl", "ecosystem": ptype, "package": name, "purl": d["product"]}
        if quals.get("distro"):
            ident["release"] = quals["distro"]
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            year = datetime.datetime.now(datetime.timezone.utc).year
            cur.execute("SELECT id FROM lve WHERE id LIKE %s ORDER BY id DESC LIMIT 1", (f"LVE-{year}-%",))
            r = cur.fetchone()
            n = (int(r[0].rsplit("-", 1)[1]) + 1) if r else 1
            rec = {"id": f"LVE-{year}-{n:04d}", "title": d["title"], "description": d.get("description"),
                   "severity": d.get("severity"), "introduced": d.get("introduced"),
                   "fixed": d.get("fixed"), "last_affected": d.get("last_affected"),
                   "version_scheme": d.get("version_scheme") or "generic",
                   "status": d.get("status") or "affected", "created_by": d.get("created_by"), **ident}
            rec = {k: v for k, v in rec.items() if v is not None}
            cur.execute(f"INSERT INTO lve ({','.join(rec)}) VALUES ({','.join(['%s'] * len(rec))})",
                        list(rec.values()))
        conn.commit()
        return rec
    finally:
        conn.close()


_ADD_CVE_LOCK = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    def _json(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        # match answers are large and very repetitive; compress when the caller says it can read it
        if len(body) > 1024 and "gzip" in self.headers.get("Accept-Encoding", ""):
            body = gzip.compress(body, 5)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
        elif self.path == "/watch" or self.path.startswith("/watch?"):
            payload = _verify(self.headers.get("Authorization", "").removeprefix("Bearer ").strip())
            if _SECRET and not payload:
                return self._json(401, {"error": "unauthorized"})
            from urllib.parse import parse_qs, urlparse
            since = parse_qs(urlparse(self.path).query).get("since", [None])[0]
            try:
                out = watch.feed(since.replace(" ", "+") if since else None)
            except ValueError:
                return self._json(400, {"error": "since must be an ISO time"})
            self._json(200, out)
        elif self.path == "/overlay" or self.path.startswith("/overlay/"):
            payload = _verify(self.headers.get("Authorization", "").removeprefix("Bearer ").strip())
            if _SECRET and not payload:
                return self._json(401, {"error": "unauthorized"})
            from ingest import overlay
            if self.path == "/overlay":
                return self._json(200, {"overlays": overlay.list_all()})
            try:
                cid = self.path.rsplit("/", 1)[1]
                approved, drafts = overlay.read_approved(cid), overlay.drafts(cid)
            except ValueError as e:
                return self._json(400, {"error": str(e)})
            self._json(200 if (approved or drafts) else 404,
                       {"cve_id": cid, "approved": approved, "drafts": drafts} if (approved or drafts)
                       else {"error": "no overlay for this CVE"})
        elif self.path == "/curation":
            payload = _verify(self.headers.get("Authorization", "").removeprefix("Bearer ").strip())
            if _SECRET and not payload:
                return self._json(401, {"error": "unauthorized"})
            self._json(200, {"curations": _list_curations()})
        elif self.path == "/match/cache":
            payload = _verify(self.headers.get("Authorization", "").removeprefix("Bearer ").strip())
            if _SECRET and not payload:
                return self._json(401, {"error": "unauthorized"})
            self._json(200, match_cache.stats())
        elif self.path.startswith("/match/jobs/"):
            payload = _verify(self.headers.get("Authorization", "").removeprefix("Bearer ").strip())
            if _SECRET and not payload:
                return self._json(401, {"error": "unauthorized"})
            from urllib.parse import parse_qs, urlparse
            u = urlparse(self.path)
            parts = u.path.strip("/").split("/")          # match / jobs / <id> [/ results]
            q = parse_qs(u.query)
            try:
                job_id = str(__import__("uuid").UUID(parts[2]))
            except (IndexError, ValueError):
                return self._json(404, {"error": "unknown job"})
            if len(parts) == 3:
                st = match_jobs.status(job_id)
                return self._json(200, st) if st else self._json(404, {"error": "unknown job"})
            if len(parts) == 4 and parts[3] == "results":
                st = match_jobs.status(job_id)
                if not st:
                    return self._json(404, {"error": "unknown job"})
                if st["status"] != "done":
                    return self._json(409, {"error": "job not done", **st})
                try:
                    page, size = int(q.get("page", ["1"])[0]), int(q.get("size", ["500"])[0])
                except ValueError:
                    return self._json(400, {"error": "page and size must be integers"})
                return self._json(200, match_jobs.results(job_id, page, size))
            self._json(404, {"error": "not found"})
        else:
            self._json(404, {"error": "not found"})

    def do_DELETE(self):
        payload = _verify(self.headers.get("Authorization", "").removeprefix("Bearer ").strip())
        if _SECRET and not payload:
            return self._json(401, {"error": "unauthorized"})
        parts = self.path.strip("/").split("/")
        if len(parts) == 3 and parts[:2] == ["match", "jobs"]:
            try:
                job_id = str(__import__("uuid").UUID(parts[2]))
            except ValueError:
                return self._json(404, {"error": "unknown job"})
            return self._json(200, {"deleted": True}) if match_jobs.delete(job_id) else self._json(404, {"error": "unknown job"})
        self._json(404, {"error": "not found"})

    def do_POST(self):
        payload = _verify(self.headers.get("Authorization", "").removeprefix("Bearer ").strip())
        if _SECRET and not payload:
            return self._json(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return self._json(400, {"error": "invalid json"})

        if self.path == "/match/jobs":
            try:
                out = match_jobs.submit(body.get("components"), body.get("host"))
            except ValueError as e:
                return self._json(400, {"error": str(e)})
            return self._json(202, out)
        if self.path == "/match":
            cve = str(body.get("cve") or "").strip().upper()
            components = body.get("components") or []
            def gone():
                return _client_gone(self.connection)
            started = time.monotonic()
            try:
                if cve:      # not from the cache: the cached answers do not know which fixes are reached
                    res = _match_any(components, body.get("host"), cve=cve, gone=gone)
                else:
                    res = _bulk_match_cached(components, body.get("host"),
                                             compute=lambda c, h, p: _match_any(c, h, p, gone=gone))
            except _ClientGone:
                self.close_connection = True
                return
            # size and duration only, never the content of the request
            _log(f"match: {len(components)} components "
                 f"({sum(1 for c in components if isinstance(c, dict) and c.get('cpe'))} with cpe) "
                 f"in {time.monotonic() - started:.1f}s")
            self._json(200, {
                "total": len(res),
                "vulnerable": sum(1 for r in res if r["status"] == "vulnerable"),
                "compliant": sum(1 for r in res if r["status"] == "compliant"),
                "unknown": sum(1 for r in res if r["status"] == "unknown"),
                "results": res,
            })
        elif self.path == "/lve":
            if _SECRET and "lve_writer" not in _roles(payload):
                return self._json(403, {"error": "lve_writer role required"})
            if not body.get("product") or not body.get("title"):
                return self._json(400, {"error": "product and title required"})
            try:
                out = _create_lve(body)
                match_cache.bump()
                self._json(201, {"created": True, **out})
            except Exception as e:
                self._json(400, {"created": False, "error": str(e)})
        elif self.path == "/add-cve":
            if _SECRET and "cve_writer" not in _roles(payload):
                return self._json(403, {"error": "cve_writer role required"})
            ids = [normalize(c) for c in (body.get("cve_ids") or []) if isinstance(c, str)]
            if not ids or None in ids or len(ids) > 50:
                return self._json(400, {"error": "cve_ids: 1 to 50 valid CVE ids required"})
            from ingest.addcve import add_many
            with _ADD_CVE_LOCK:                 # one load at a time: two requests must not swap the same rows
                results = add_many(ids)
            match_cache.bump()
            self._json(200, {"results": results, "failed": sum(1 for r in results if "error" in r)})
        elif self.path in ("/overlay", "/overlay/approve", "/overlay/reject", "/overlay/withdraw", "/overlay/apply"):
            if _SECRET and "overlay_writer" not in _roles(payload):
                return self._json(403, {"error": "overlay_writer role required"})
            cid = normalize(body.get("cve_id") or "")
            if not cid:
                return self._json(400, {"error": "cve_id: a valid CVE id is required"})
            from ingest import overlay
            from ingest.addcve import fetch_record
            from ingest.core.db import get_conn
            who = (payload or {}).get("sub") or "unknown"
            conn = get_conn()
            try:
                with _ADD_CVE_LOCK:
                    if self.path == "/overlay":              # draft: the model is built only when it is needed
                        out = overlay.draft(conn, cid, overlay.get_ai, fetch_record, force=bool(body.get("force")))
                    elif self.path == "/overlay/approve":    # exactly the revision and fingerprint that was reviewed
                        out = overlay.approve(conn, cid, int(body.get("revision")), str(body.get("sha256") or ""), who)
                    elif self.path == "/overlay/reject":
                        out = overlay.reject(cid, int(body.get("revision")), who)
                    elif self.path == "/overlay/withdraw":
                        out = overlay.withdraw(conn, cid, who)
                    else:                                    # a file that was copied into approved/ by hand
                        out = overlay.apply(conn, cid)
                self._json(200, out)
            except overlay.NoProvider as e:
                self._json(503, {"error": f"AI provider not configured: {e}"})
            except LookupError as e:
                self._json(404, {"error": str(e)})
            except (ValueError, TypeError) as e:
                self._json(400, {"error": str(e)})
            except Exception as e:
                self._json(500, {"error": f"{type(e).__name__}: {e}"})
            finally:
                conn.close()
        elif self.path == "/curation":
            if _SECRET and "curation_writer" not in _roles(payload):
                return self._json(403, {"error": "curation_writer role required"})
            try:
                out = _create_curation(body)
                match_cache.bump()
                self._json(201, {"created": True, **out})
            except Exception as e:
                self._json(400, {"created": False, "error": str(e)})
        else:
            self._json(404, {"error": "not found"})

    def log_message(self, *_a):
        pass  # quiet — don't spam stdout per request


def main() -> int:
    port = int(os.environ.get("API_PORT", "8770"))
    if not _SECRET:
        print("WARNING: HASURA_JWT_SECRET not set — REST API is UNAUTHENTICATED", flush=True)
    print(f"limoza-vDB REST API on :{port}  "
          f"(POST /match · POST/GET/DELETE /match/jobs · POST /lve · POST /add-cve · POST/GET /curation · POST/GET /overlay · GET /healthz)", flush=True)
    match_jobs.ensure_tables()
    match_jobs.start_workers(_bulk_match_cached)
    watch.ensure_tables()
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    main()
