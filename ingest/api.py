"""Plain REST API — bulk match + LVE create, no LLM, zero per-call cost.

Runs the same matcher core as `vdb match` / the MCP tools, but as a direct HTTP service
for batch callers (a scanner / Windmill posting tens of thousands of components at once).
No model is involved, so there is no token cost — just a DB lookup.

    GET  /healthz
    POST /match   (any valid token)   { "components": [ {purl|cpe, version, release?,
                                         repository_version?, servicing_track?}, … ],
                                         evidence_cves?: ["CVE-…", …] }
                                       → per component {status, cves} + summary. Deduped.
                                       repository_version → per-CVE repo_fixable + repo_fixed_cves
                                       (does the version in your repo close it? re-match & diff).
                                       evidence_cves → per component canonical_component + per-CVE
                                       vendor evidence (fixed / not_affected / no_record / …).
    POST /lve     (role lve_writer)    { "product", "title", "fixed"?, … } → create an LVE
                                       (a DB trigger materialises its affected row at once).

Auth: a Bearer HS256 JWT — the same token `vdb create-token` mints — verified locally with
the standard library (no external call). /match accepts any valid token; /lve requires the
lve_writer role. With no HASURA_JWT_SECRET set, auth is disabled (dev only).

Run: `vdb api` (or `python -m ingest.api`); listens on $API_PORT (default 8770).
"""
import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ingest.component_alias import temporary_cpe_alias
from ingest.core.cveid import normalize as normalize_cve
from ingest.core.db import get_conn
from ingest.match import (_sharepoint_product_line, cpe_qualifiers, is_third_party_build,
                          load_curations, match, match_with_evidence, parse_cpe, parse_purl, remediation)
from ingest.match.vendor_alias import canonical_purl

# Per-request cap on `evidence_cves`: evidence is an audit aid for a handful of CVEs, not a bulk export.
_MAX_EVIDENCE_CVES = 25

# Microsoft .NET CPE products whose `other` field carries the MSRC family (dotnet_framework_product).
_DOTNET_CPE_PRODUCTS = {".net_framework", ".net", ".net_core", "asp.net_core", "dotnet_framework"}

# INTERMEDIATE (remove with GH #66): glance bakes R2/SP into the Windows product name
# (windows_server_2012_r2), but our affected rows key the host by the BASE product in source_data
# (windows_server_2012 — the R2/SP distinction lives in the CPE update field). Fold the suffix off
# the host's windows_product so Microsoft applicability matches. Verified: _r2/_sp never appears in
# source_data.windows_product, so this only aligns the host, it never loses a real distinction.
_WIN_R2_SP = re.compile(r"(.+?)_(r2|sp\d+)$")


def _win_base_product(prod: str) -> str:
    m = _WIN_R2_SP.match(prod or "")
    return m.group(1) if m else prod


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


def _evidence_cves(value) -> list:
    """Validate the optional request-level `evidence_cves` → normalised, de-duplicated CVE ids."""
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > _MAX_EVIDENCE_CVES:
        raise ValueError(f"evidence_cves must be a list of at most {_MAX_EVIDENCE_CVES} CVE ids")
    out = []
    for item in value:
        cid = normalize_cve(item) if isinstance(item, str) else None
        if not cid:
            raise ValueError(f"invalid CVE id in evidence_cves: {item!r}")
        if cid not in out:
            out.append(cid)
    return out


def _attach_evidence(entry: dict, cves: list, evidence=None, reason=None) -> dict:
    """Add `canonical_component` + per-CVE `evidence` to a cache entry when evidence was requested.
    Without a supported evidence path each CVE is `unsupported`."""
    if cves:
        entry["canonical_component"] = canonical_purl(entry["_matched_component"])
        entry["evidence"] = evidence if evidence is not None else [
            {"id": cid, "verdict": "unsupported", "reason": reason, "records": []} for cid in cves]
    return entry


def _bulk_match(components: list, host=None, evidence_cves=None) -> list:
    """Match a batch; identical (ident, version, release) tuples are computed once."""
    evidence_cves = evidence_cves or []
    conn = get_conn()
    try:
        curations = load_curations(conn)          # load once, apply to every component
        cache, repo_cache, results = {}, {}, []
        # An explicit request-level `host` is the fallback context (a caller may still pass one); each
        # component's own CPE fields override it below. There is NO shared batch-level host DERIVED from
        # other components' CPEs — a fleet-scale request is a deduplicated distinct-CPE list across many
        # machines, so deriving a shared host from them would contaminate results (an Azure record
        # making a Standard-Server record Hotpatch-applicable). glance stamps each component's own host
        # context into its CPE, so each is self-contained; the request-host only fills genuine gaps.
        request_host = dict(host) if isinstance(host, dict) else {}
        for c in components:
            purl, cpe = c.get("purl") or "", c.get("cpe") or ""
            if not isinstance(cpe, str):
                invalid = _attach_evidence({"_matched_component": purl}, evidence_cves, reason="invalid_cpe")
                invalid.pop("_matched_component")
                results.append({"component": purl, "version": c.get("version"), "status": "unknown", "cves": [],
                                "error": "cpe must be one observed CPE string", **invalid})
                continue
            # a generic purl (pkg:generic/…) carries no ecosystem and never matches; prefer
            # the CPE then. A real ecosystem purl (rpm/deb/pypi/…) wins over the CPE.
            ident = purl if (purl and not purl.startswith("pkg:generic/")) else (cpe or purl)
            ver = c.get("version") or ""
            rel = c.get("release") or None
            alias = temporary_cpe_alias(c, ver)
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
                cpe_prod = (cpe.lower().split(":") + [""] * 5)[4]
                q = cpe_qualifiers(cpe)
                if cpe_prod.startswith("windows_"):
                    # An OS component: its own product + edition / installation type / Azure / arch.
                    host["windows_product"] = _win_base_product(cpe_prod)   # INTERMEDIATE (GH #66)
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
                        host["windows_product"] = _win_base_product(q["target_sw"])   # INTERMEDIATE (GH #66)
                    if q.get("sw_edition"):
                        host["windows_installation_type"] = q["sw_edition"]
                    if q.get("target_hw"):
                        host["architecture"] = q["target_hw"]
                    if cpe_prod in _DOTNET_CPE_PRODUCTS and q.get("other"):
                        metadata["dotnet_framework_product"] = q["other"]
            installation_context = c.get("installation_context") if evidence_cves else None
            context_key = json.dumps([host, metadata, installation_context], sort_keys=True)
            k = (ident, cpe, purl if evidence_cves else None, alias[0] if alias else None,
                 ver, rel, preferred_track, context_key)
            if k not in cache and is_third_party_build(ident):
                # Not assessable against distro advisories (see is_third_party_build) — report it as
                # such instead of "compliant". glance sends the build's upstream identity (e.g.
                # cpe:…:php:php:8.4.24, from the binary inside it) as a separate component.
                cache[k] = _attach_evidence(
                    {"status": "unknown", "cves": [], "reason": "third_party_build",
                     "identity_source": "primary", "_matched_component": ident},
                    evidence_cves, reason="third_party_build")
            if k not in cache:
                try:
                    evidence, evidence_reason = None, "generic_identity"
                    if evidence_cves and ident.startswith("cpe:"):
                        f, evidence = match_with_evidence(
                            conn, ident, evidence_cves, ver, rel, curations, observed_purl=purl,
                            servicing_track=preferred_track, host=host, component_metadata=metadata,
                            installation_context=installation_context)
                    elif evidence_cves and ident.startswith("pkg:"):
                        f, evidence = match_with_evidence(conn, ident, evidence_cves, ver, rel, curations)
                    else:
                        f = match(conn, ident, ver, rel, curations, servicing_track=preferred_track,
                                  host=host, component_metadata=metadata)
                    matched_ident = ident
                    identity_source = "primary"
                    # Compatibility path for components already present in legacy inventory
                    # under a reviewed generic PURL/name. It does not scan the host or create
                    # records, and avoids treating a known-compliant PURL as an unsupported one.
                    if not f and alias and alias[0] != ident:
                        try:
                            alias_findings = match(
                                conn, alias[0], ver, rel, curations,
                                servicing_track=preferred_track, host=host,
                                component_metadata=metadata,
                            )
                        except Exception:
                            alias_findings = {}
                        if alias_findings:
                            f, matched_ident, identity_source = alias_findings, alias[0], alias[1]
                            evidence, evidence_reason = None, "alias_identity"
                    cache[k] = _attach_evidence(
                        {"status": "vulnerable" if f else "compliant",
                         "remediation": remediation(
                             f, component=matched_ident, version=ver, preferred_track=preferred_track),
                         "cves": _fmt(f), "identity_source": identity_source,
                         "_matched_component": matched_ident},
                        evidence_cves, evidence, evidence_reason)
                except Exception as e:
                    cache[k] = _attach_evidence(
                        {"status": "unknown", "cves": [], "error": str(e),
                         "identity_source": "primary", "_matched_component": ident},
                        evidence_cves, reason="error")
            entry = cache[k]
            matched_ident = entry["_matched_component"]

            def public_entry(value: dict) -> dict:
                return {field: item for field, item in value.items() if not field.startswith("_")}

            # repository_version: "would the version available in OUR repo close these CVEs?"
            # Re-match with that version as the installed one — a CVE that drops out is one the repo
            # version fixes (same comparator, vendor scoping, epoch, curations as the real match).
            repo_ver = c.get("repository_version")
            extra = {}
            if evidence_cves and (cpe or purl.startswith("pkg:generic/")):
                extra.update(observed_cpe=cpe or None, observed_purl=purl or None)
                if installation_context is not None:
                    extra["installation_context"] = installation_context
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
                        results.append({"component": matched_ident, "version": ver, **public_entry(entry), **extra})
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
                        fixedset = {cv["id"] for cv in entry["cves"] if cv["id"] not in still_open}
                        entry = {**entry, "cves": [{**cv, "repo_fixable": cv["id"] in fixedset}
                                                   for cv in entry["cves"]]}
                        extra["repo_fixed_cves"] = sorted(fixedset)
            results.append({"component": matched_ident, "version": ver, **public_entry(entry), **extra})
        return results
    finally:
        conn.close()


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


class Handler(BaseHTTPRequestHandler):
    def _json(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
        elif self.path == "/curation":
            payload = _verify(self.headers.get("Authorization", "").removeprefix("Bearer ").strip())
            if _SECRET and not payload:
                return self._json(401, {"error": "unauthorized"})
            self._json(200, {"curations": _list_curations()})
        else:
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

        if self.path == "/match":
            try:
                evidence_cves = _evidence_cves(body.get("evidence_cves"))
            except ValueError as e:
                return self._json(400, {"error": str(e)})
            res = _bulk_match(body.get("components") or [], body.get("host"), evidence_cves)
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
                self._json(201, {"created": True, **_create_lve(body)})
            except Exception as e:
                self._json(400, {"created": False, "error": str(e)})
        elif self.path == "/curation":
            if _SECRET and "curation_writer" not in _roles(payload):
                return self._json(403, {"error": "curation_writer role required"})
            try:
                self._json(201, {"created": True, **_create_curation(body)})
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
          f"(POST /match · POST /lve · POST/GET /curation · GET /healthz)", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
    return 0


if __name__ == "__main__":
    main()
