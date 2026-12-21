"""CVE overlay — per-CVE JSON files that add `affected` rows the CVE record and the other sources lack.

Why: a CNA often names only vendor and product (no CPE) or writes versions as free text, so the CVE
gets no `affected` row and no host can match it. An overlay carries the missing rows.

The files live in one directory ($OVERLAY_DIR, default /data/overlays) that is a bind mount on the host, so
they survive any container and can be copied to another server (the model runs once, on the test server; the
approved file is then copied to production):

    drafts/CVE-YYYY-N.<revision>.json   what the model (or a person) proposed. Never read by the extractor.
    approved/CVE-YYYY-N.json            the active revision. The only directory the extractor reads.
    history/CVE-YYYY-N.<time>.json      approved revisions that were replaced or withdrawn.

A new draft never touches `approved/`: the approved revision stays active until a replacement is approved. An
approval names the revision AND its fingerprint (sha256 of cve_id + evidence + affected), so only exactly the
content that was reviewed becomes active.

File layout (draft and approved alike):
    {
      "cve_id": "CVE-2026-143945", "status": "draft" | "approved" | "rejected", "revision": 2,
      "fingerprint": "<sha256>", "created_by": "ai" | "human", "model": "...", "created_at": "...",
      "reason": "...",
      "evidence": [{"url": "https://…" | "cve-record", "quote": "…"}],
      "affected": [{"cpe": "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*", "introduced": "26.0.0",
                    "fixed": "26.15.1", "last_affected": null, "status": "affected", "evidence": [0, 1]}]
    }

A model may draft a file, but nothing it returns is trusted: every CPE must exist in the NVD dictionary and be one of
the candidates offered for the CVE's named products, every version range must be ordered, every row names the quotes
that support it (indices into `evidence`), each quote must stand verbatim in the page it cites (or in the CVE text),
and the upper bound of a row must appear literally in the quotes of that row.
"""
import hashlib
import html
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import tempfile
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

from ingest.affected import row
from ingest.affected import status as st

ORIGIN = SOURCE = "overlay"
CVE_RECORD = "cve-record"                       # evidence `url` for a quote from the CVE record's own description
_DRAFT_STATES = ("draft", "rejected", "approved")
_ROW_STATUS = (st.AFFECTED, st.FIXED, st.NOT_AFFECTED, st.WONT_FIX, st.UNDER_INVESTIGATION, st.UNKNOWN)
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_MAX_PAGE = 120_000          # bytes read from one referenced page
_MAX_PAGES = 3


# ---- storage ------------------------------------------------------------------------------------------

def overlay_dir() -> Path:
    return Path(os.environ.get("OVERLAY_DIR", "/data/overlays"))


def _check(cve_id: str) -> str:
    if not _CVE.match(cve_id or ""):
        raise ValueError(f"not a CVE id: {cve_id!r}")
    return cve_id


def approved_path(cve_id: str) -> Path:
    return overlay_dir() / "approved" / f"{_check(cve_id)}.json"


def draft_path(cve_id: str, revision: int) -> Path:
    return overlay_dir() / "drafts" / f"{_check(cve_id)}.{int(revision)}.json"


def _atomic_write(p: Path, doc: dict) -> Path:
    """Temp file + rename, mode 644: written by the api (root), read by the daily run (user ingest)."""
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, p)
    return p


def _load(p: Path):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def drafts(cve_id: str) -> list:
    d = overlay_dir() / "drafts"
    docs = [_load(p) for p in sorted(d.glob(f"{_check(cve_id)}.*.json"))] if d.is_dir() else []
    return sorted((x for x in docs if isinstance(x, dict)), key=lambda x: x.get("revision") or 0)


def read_approved(cve_id: str):
    p = approved_path(cve_id)
    return _load(p) if p.exists() else None


def list_all() -> list:
    out, base = {}, overlay_dir()
    for p in sorted((base / "approved").glob("CVE-*.json")) if (base / "approved").is_dir() else []:
        d = _load(p)
        if isinstance(d, dict):
            out.setdefault(p.stem, {})["approved_revision"] = d.get("revision")
    for p in sorted((base / "drafts").glob("CVE-*.json")) if (base / "drafts").is_dir() else []:
        d = _load(p)
        if isinstance(d, dict) and _CVE.match(str(d.get("cve_id") or "")):
            e = out.setdefault(d["cve_id"], {})
            if (d.get("revision") or 0) >= (e.get("latest_draft") or {}).get("revision", 0):
                e["latest_draft"] = {"revision": d.get("revision"), "status": d.get("status")}
    return [{"cve_id": k, "approved_revision": v.get("approved_revision"), "latest_draft": v.get("latest_draft")}
            for k, v in sorted(out.items())]


def fingerprint(doc: dict) -> str:
    """sha256 over what a reviewer approves: the CVE, the evidence and the rows."""
    body = {"cve_id": doc.get("cve_id"), "evidence": doc.get("evidence"), "affected": doc.get("affected")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


# ---- validation ---------------------------------------------------------------------------------------

def _version_key(v: str):
    from univers.versions import MavenVersion        # the comparator of the cpe lane (see ingest/match)
    return MavenVersion(v)


def _norm(t) -> str:
    return re.sub(r"\s+", " ", t if isinstance(t, str) else "").strip()


_EDGE = r"(?<![0-9A-Za-z.\-])"


def _has_version(text: str, v: str) -> bool:
    """`v` stands in `text` as a whole version (a sentence-ending dot after it is fine, `.1` is not)."""
    return bool(re.search(_EDGE + re.escape(v) + r"(?![0-9A-Za-z\-]|\.[0-9A-Za-z])", text))


def _has_major(text: str, v: str) -> bool:
    """The leading number of `v` stands in `text` as a version line ("Node.js 26", "26.x")."""
    m = re.match(r"\d+", v)
    return bool(m) and bool(re.search(_EDGE + m.group(0) + r"(?![0-9A-Za-z\-]|\.\d)", text))


def _supported(r: dict, evidence: list) -> list:
    """Why a row is not backed by the quotes it cites (empty = backed): the upper bound has to stand in them
    literally, the lower bound literally or as its version line."""
    refs = r.get("evidence")
    if not isinstance(refs, list) or not refs or not all(isinstance(i, int) and 0 <= i < len(evidence) for i in refs):
        return ["evidence must list indices of quotes"]
    errs, text = [], " ".join(_norm(evidence[i].get("quote")) for i in refs)
    top = r.get("fixed") or r.get("last_affected")
    if top and not _has_version(text, top):
        errs.append(f"upper bound {top!r} does not stand in the quotes cited for this row")
    low = r.get("introduced")
    if low and not (_has_version(text, low) or _has_major(text, low)):
        errs.append(f"lower bound {low!r} does not stand in the quotes cited for this row")
    return errs


def validate(doc, canonical_cpe, allowed_products=None, statuses=_DRAFT_STATES) -> list:
    """Return a list of problems (empty = valid). `canonical_cpe(cpe)` returns the NVD-dictionary form of a CPE or
    None when it is not a real NVD CPE. `allowed_products` ("vendor:product" candidates) limits the products."""
    if not isinstance(doc, dict):
        return ["document is not an object"]
    errs = []
    if not _CVE.match(str(doc.get("cve_id") or "")):
        errs.append("cve_id is not a CVE id")
    if doc.get("status") not in statuses:
        errs.append(f"status must be one of {', '.join(statuses)}")
    evidence = doc.get("evidence")
    if not isinstance(evidence, list) or not evidence or not all(isinstance(e, dict) and _norm(e.get("quote")) for e in evidence):
        return errs + ["evidence must be a non-empty list of {url, quote}"]
    rows = doc.get("affected")
    if not isinstance(rows, list) or not rows:
        return errs + ["affected must be a non-empty list"]
    for i, r in enumerate(rows):
        at = f"affected[{i}]"
        if not isinstance(r, dict):
            errs.append(f"{at}: not an object")
            continue
        cpe = r.get("cpe")
        if not isinstance(cpe, str) or not cpe.startswith("cpe:2.3:") or len(cpe.split(":")) != 13:
            errs.append(f"{at}: cpe is not a CPE 2.3 string")
        elif not canonical_cpe(cpe):
            errs.append(f"{at}: cpe is not in the NVD dictionary")
        elif allowed_products is not None and ":".join(cpe.split(":")[3:5]) not in allowed_products:
            errs.append(f"{at}: product {':'.join(cpe.split(':')[3:5])} is not a candidate of this CVE")
        if r.get("status") not in _ROW_STATUS:
            errs.append(f"{at}: status must be one of {', '.join(_ROW_STATUS)}")
        bounds = {k: r.get(k) for k in ("introduced", "fixed", "last_affected")}
        if any(v is not None and (not isinstance(v, str) or not v.strip()) for v in bounds.values()):
            errs.append(f"{at}: bounds must be non-empty strings or null")
            continue
        if not any(bounds.values()):
            errs.append(f"{at}: needs at least one of introduced / fixed / last_affected")
        if bounds["fixed"] and bounds["last_affected"]:
            errs.append(f"{at}: fixed and last_affected are exclusive")
        top = bounds["fixed"] or bounds["last_affected"]
        if bounds["introduced"] and top:
            try:
                if _version_key(bounds["introduced"]) > _version_key(top):
                    errs.append(f"{at}: introduced is above {'fixed' if bounds['fixed'] else 'last_affected'}")
            except Exception as e:
                errs.append(f"{at}: versions cannot be compared ({e})")
        errs += [f"{at}: {e}" for e in _supported(r, evidence)]
    return errs


def rows_for(doc: dict, canonical_cpe) -> list:
    """The `affected` tuples of one overlay document."""
    out = []
    for r in doc.get("affected") or []:
        cpe = canonical_cpe(r["cpe"]) or r["cpe"]
        out.append(row(cve_id=doc["cve_id"], coord="cpe", cpe23=cpe, package=cpe.split(":")[4],
                       introduced=r.get("introduced"), fixed=r.get("fixed"), last_affected=r.get("last_affected"),
                       version_scheme="generic", status=r["status"], justification=doc.get("reason"),
                       source=SOURCE, status_source="own", origin=ORIGIN))
    return out


def approved_documents(canonical_cpe):
    """(cve_id, doc) of every usable approved file; a file that is not a valid, approved document for its own file
    name is skipped with a message and never stops the others."""
    d = overlay_dir() / "approved"
    for p in sorted(d.glob("CVE-*.json")) if d.is_dir() else []:
        doc = _load(p)
        if not isinstance(doc, dict):
            print(f"overlay: {p.name} is not a JSON object, skipped", flush=True)
            continue
        errs = validate(doc, canonical_cpe, statuses=("approved",))
        if doc.get("cve_id") != p.stem:
            errs.append("cve_id does not match the file name")
        if doc.get("fingerprint") != fingerprint(doc):
            errs.append("fingerprint does not match the content")
        if errs:
            print(f"overlay: {p.name} skipped: {'; '.join(errs)}", flush=True)
            continue
        yield p.stem, doc


# ---- review steps ---------------------------------------------------------------------------------------

def _cpe_canon(conn):
    from ingest.affected import cpe_norm
    cpe_norm.load(conn)
    return lambda c: cpe_norm.canonical(c)[0]


def apply(conn, cve_id: str) -> dict:
    """Swap this CVE's overlay rows in `affected` for the ones of its approved file (none: the rows go). Used after an
    approval, a withdrawal, or a file that was copied into approved/ by hand; the daily run does the same for all."""
    from ingest.affected import flush
    canon = _cpe_canon(conn)
    rows = []
    for cid, doc in approved_documents(canon):
        if cid == cve_id:
            rows = rows_for(doc, canon)
    with conn.cursor() as cur:
        cur.execute("DELETE FROM affected WHERE origin = %s AND cve_id = %s", (ORIGIN, cve_id))
        flush(cur, rows)
    conn.commit()
    from ingest import match_cache
    match_cache.bump()
    return {"cve_id": cve_id, "rows": len(rows)}


def _archive(cve_id: str, doc: dict, why: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return _atomic_write(overlay_dir() / "history" / f"{cve_id}.{stamp}.json", {**doc, "archived_because": why})


def _draft(cve_id: str, revision: int) -> dict:
    d = next((d for d in drafts(cve_id) if d.get("revision") == revision), None)
    if not d:
        raise LookupError(f"no draft {revision} for {cve_id}")
    if d.get("status") != "draft":
        raise ValueError(f"draft {revision} is {d.get('status')}, not a draft")
    return d


def approve(conn, cve_id: str, revision: int, sha256: str, reviewer: str) -> dict:
    """Make draft `revision` the active overlay of the CVE, if its fingerprint is the one that was reviewed."""
    draft_doc = _draft(cve_id, revision)
    if fingerprint(draft_doc) != draft_doc.get("fingerprint") or draft_doc["fingerprint"] != sha256:
        raise ValueError("the fingerprint is not the one of this draft: review it again")
    errs = validate(draft_doc, _cpe_canon(conn))
    if errs:
        raise ValueError("; ".join(errs))
    previous = read_approved(cve_id)
    if isinstance(previous, dict):
        _archive(cve_id, previous, f"replaced by revision {revision}")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    done = {**draft_doc, "status": "approved", "reviewed_by": reviewer, "approved_at": now}
    _atomic_write(approved_path(cve_id), done)
    _atomic_write(draft_path(cve_id, revision), done)
    return apply(conn, cve_id)


def reject(cve_id: str, revision: int, reviewer: str) -> dict:
    """Mark a draft rejected. The approved revision, if any, stays active."""
    draft_doc = _draft(cve_id, revision)
    _atomic_write(draft_path(cve_id, revision), {**draft_doc, "status": "rejected", "reviewed_by": reviewer})
    return {"cve_id": cve_id, "revision": revision, "status": "rejected"}


def withdraw(conn, cve_id: str, reviewer: str) -> dict:
    """Take the approved overlay out of use (the file goes to history/, its rows leave `affected`)."""
    previous = read_approved(cve_id)
    if not isinstance(previous, dict):
        raise LookupError(f"{cve_id} has no approved overlay")
    _archive(cve_id, {**previous, "withdrawn_by": reviewer}, "withdrawn")
    approved_path(cve_id).unlink()
    return apply(conn, cve_id)


# ---- facts for the AI ---------------------------------------------------------------------------------

def _resolve_public(host: str, port: int):
    """The addresses `host` resolves to when every one of them is public, else None."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except OSError:
        return None
    ips = sorted({i[4][0] for i in infos})
    return ips if ips and all(ipaddress.ip_address(ip).is_global for ip in ips) else None


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to a validated address, TLS verified against the original host name: the name is not resolved a
    second time, so an answer that changes between check and connect cannot redirect the request."""

    def __init__(self, host: str, ip: str, timeout: int):
        super().__init__(host, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port or 443), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def fetch_text(url: str, timeout: int = 15):
    """Plain text of a referenced page, or None. https only, public addresses only (validated and then used for the
    connection), no redirects, size-capped. The URL comes from a third-party CVE record."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.hostname or u.port not in (None, 443) or u.username or u.password:
        return None
    ips = _resolve_public(u.hostname, 443)
    if not ips:
        return None
    for ip in ips:
        conn = _PinnedHTTPS(u.hostname, ip, timeout)
        try:
            conn.request("GET", (u.path or "/") + (f"?{u.query}" if u.query else ""),
                         headers={"User-Agent": "limoza-vdb overlay", "Accept": "text/html,text/plain"})
            r = conn.getresponse()
            ctype = r.getheader("Content-Type") or ""
            if r.status != 200 or ("html" not in ctype and "text" not in ctype):
                return None
            raw = r.read(_MAX_PAGE)
        except (OSError, http.client.HTTPException, ValueError):
            continue
        finally:
            conn.close()
        text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", raw.decode("utf-8", "replace"))
        return _norm(html.unescape(re.sub(r"(?s)<[^>]+>", " ", text)))
    return None


def _tok(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", (s or "").lower()).strip("_")


def cpe_candidates(conn, vendor: str, product: str, limit: int = 15) -> list:
    v, p = _tok(vendor), _tok(product)
    if not p:
        return []
    with conn.cursor() as cur:
        cur.execute("SELECT DISTINCT vendor, product FROM cpe WHERE NOT deprecated AND product ILIKE %s "
                    "AND (vendor = %s OR %s LIKE '%%' || vendor || '%%' OR vendor LIKE %s) LIMIT %s",
                    (f"%{p}%", v, v, f"%{v}%", limit))
        return [f"{a}:{b}" for a, b in cur.fetchall()]


def db_summary(conn, cve_id: str) -> list:
    with conn.cursor() as cur:
        cur.execute("SELECT source, coord, status, count(*), min(coalesce(cpe23, purl)) FROM affected "
                    "WHERE cve_id = %s GROUP BY 1, 2, 3 ORDER BY 1, 2, 3", (cve_id,))
        return [{"source": s, "coord": c, "status": t, "rows": n, "example": e} for s, c, t, n, e in cur.fetchall()]


def build_facts(conn, cve_id: str, fetch_record, fetch=fetch_text) -> dict:
    record = json.loads(fetch_record(cve_id))
    cna = (record.get("containers") or {}).get("cna") or {}
    named = []
    for a in cna.get("affected") or []:
        named.append({"vendor": a.get("vendor"), "product": a.get("product"), "packageName": a.get("packageName"),
                      "defaultStatus": a.get("defaultStatus"), "cpes": a.get("cpes"),
                      "versions": a.get("versions"), "cpe_candidates": cpe_candidates(conn, a.get("vendor"), a.get("product"))})
    refs = [r.get("url") for r in cna.get("references") or [] if r.get("url")]
    pages = []
    for url in refs:
        if len(pages) >= _MAX_PAGES:
            break
        text = fetch(url)
        if text:
            pages.append({"url": url, "text": text[:_MAX_PAGE]})
    rows = db_summary(conn, cve_id)
    return {"cve_id": cve_id, "state": (record.get("cveMetadata") or {}).get("state"),
            "descriptions": [d.get("value") for d in cna.get("descriptions") or []],
            "cna_affected": named, "references": refs, "pages": pages, "db_rows": rows,
            "cpe_lane_rows": sum(r["rows"] for r in rows if r["coord"] == "cpe")}


def _unsupported_quotes(doc: dict, facts: dict) -> list:
    """Every quote must stand verbatim in the page it cites (url) or, for url `cve-record`, in the CVE's own text."""
    sources = {p["url"]: _norm(p["text"]) for p in facts.get("pages") or []}
    sources[CVE_RECORD] = _norm(" ".join(facts.get("descriptions") or []))
    out = []
    for e in doc.get("evidence") or []:
        text = sources.get(e.get("url"))
        if text is None:
            out.append(f"quote cites {e.get('url')!r}, which is neither a fetched page nor {CVE_RECORD!r}")
        elif _norm(e.get("quote")) not in text:
            out.append(f"quote not found in {e.get('url')!r}: {_norm(e.get('quote'))[:120]!r}")
    return out


# ---- AI step ------------------------------------------------------------------------------------------

SYSTEM = (
    "You complete vulnerability data. Given a CVE record, what a vulnerability database already holds for it, "
    "NVD CPE candidates and the text of pages the record links, decide which CPE and version ranges are missing "
    "so that a scanner reporting a CPE with a version can be matched. Answer with ONE JSON object and nothing else:\n"
    '{"complete": bool, "reason": str, "evidence": [{"url": str, "quote": str}], "affected": [{"cpe": str, '
    '"introduced": str|null, "fixed": str|null, "last_affected": str|null, "status": "affected", "evidence": [int]}]}\n'
    "'cpe_lane_rows' is the number of database rows a scanner reporting a CPE with a version can match; when it is 0 "
    "the CVE cannot be matched for such products yet, so answer complete=true only if the CVE concerns no product that "
    "has a CPE at all. Distribution package rows (rpm, deb) and npm package rows do not count as the CPE lane. "
    "Rules: use only CPEs from cpe_candidates, written as cpe:2.3:<part>:<vendor>:<product>:*:*:*:*:*:*:*:*. "
    "'introduced' is the first affected version (inclusive), 'fixed' the first fixed version (exclusive) and "
    "'last_affected' the last affected version (inclusive); never set fixed and last_affected together. "
    "Every row lists in 'evidence' the indices of the quotes that support it. A quote is one exact sentence copied from "
    "the provided texts; its 'url' is the page it comes from, or \"cve-record\" for the CVE description. The 'fixed' or "
    "'last_affected' version of a row has to appear literally in the quotes of that row, and 'introduced' either "
    "literally or as the version line the quote names (\"Node.js 26\" supports 26.0.0). If the texts do not state a "
    "version, do not invent one. If a pre-release (alpha, beta, rc) of a line is affected according to the texts, put "
    "the pre-release (for example 26.0.0-alpha) as 'introduced'. If nothing is missing, answer "
    '{"complete": true, "reason": "...", "evidence": [], "affected": []}.'
)


class NoProvider(RuntimeError):
    pass


class VertexAI:
    """Gemini on Vertex AI (google-genai). Needs VERTEX_PROJECT and GOOGLE_APPLICATION_CREDENTIALS (service account file)."""

    def __init__(self):
        self.project = os.environ.get("VERTEX_PROJECT")
        self.location = os.environ.get("VERTEX_LOCATION", "global")
        self.model = os.environ.get("OVERLAY_AI_MODEL") or os.environ.get("VERTEX_MODEL")
        if not self.project or not self.model or not os.environ.get("GOOGLE_APPLICATION_CREDENTIALS"):
            raise NoProvider("VERTEX_PROJECT, a model (OVERLAY_AI_MODEL) and GOOGLE_APPLICATION_CREDENTIALS are required")

    def complete(self, system: str, user: str) -> str:
        from google import genai
        from google.genai import types
        client = genai.Client(vertexai=True, project=self.project, location=self.location)
        cfg = types.GenerateContentConfig(system_instruction=system, temperature=0, response_mime_type="application/json")
        return client.models.generate_content(model=self.model, contents=user, config=cfg).text or ""


class AnthropicAI:
    """Messages API of Anthropic (host api.anthropic.com). Needs ANTHROPIC_API_KEY and OVERLAY_AI_MODEL."""
    HOST, PATH = "api.anthropic.com", "/v1/messages"

    def __init__(self):
        self.key, self.model = os.environ.get("ANTHROPIC_API_KEY"), os.environ.get("OVERLAY_AI_MODEL")
        if not self.key or not self.model:
            raise NoProvider("ANTHROPIC_API_KEY and OVERLAY_AI_MODEL are required")

    def complete(self, system: str, user: str) -> str:
        body = json.dumps({"model": self.model, "max_tokens": 4000, "system": system,
                           "messages": [{"role": "user", "content": user}]})
        conn = http.client.HTTPSConnection(self.HOST, timeout=120)
        try:
            conn.request("POST", self.PATH, body, {"content-type": "application/json", "x-api-key": self.key,
                                                    "anthropic-version": "2023-06-01"})
            data = json.loads(conn.getresponse().read())
        finally:
            conn.close()
        return "".join(b.get("text", "") for b in data.get("content") or [])


def get_ai():
    provider = os.environ.get("OVERLAY_AI", "")
    if provider == "vertex":
        return VertexAI()
    if provider == "anthropic":
        return AnthropicAI()
    raise NoProvider("OVERLAY_AI is not set (supported: vertex, anthropic)")


def _json_object(text: str):
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        raise ValueError("the model answered without a JSON object")
    return json.loads(m.group(0))


def next_revision(cve_id: str) -> int:
    return max([d.get("revision") or 0 for d in drafts(cve_id)] + [0]) + 1


def draft(conn, cve_id: str, make_ai, fetch_record, force: bool = False, fetch=fetch_text, canonical_cpe=None) -> dict:
    """Check what the DB has for the CVE; when the cpe lane is missing (or `force`) ask the model and write a new
    DRAFT revision. `make_ai` builds the provider and is called only when a model is needed. The approved revision is
    never touched. Returns a report; nothing is written when the answer does not validate."""
    if canonical_cpe is None:
        canonical_cpe = _cpe_canon(conn)
    facts = build_facts(conn, cve_id, fetch_record, fetch)
    if facts["state"] != "PUBLISHED":
        return {"cve_id": cve_id, "result": "skipped", "reason": f"record state is {facts['state']}"}
    if facts["cpe_lane_rows"] and not force:
        return {"cve_id": cve_id, "result": "complete", "reason": "the DB already has cpe-lane rows for this CVE",
                "db_rows": facts["db_rows"]}
    ai = make_ai()
    answer = _json_object(ai.complete(SYSTEM, json.dumps(facts, ensure_ascii=False)))
    if answer.get("complete") or not answer.get("affected"):
        return {"cve_id": cve_id, "result": "nothing_to_add", "reason": answer.get("reason"), "db_rows": facts["db_rows"]}
    doc = {"cve_id": cve_id, "status": "draft", "revision": next_revision(cve_id), "created_by": "ai",
           "model": getattr(ai, "model", type(ai).__name__),
           "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "reason": answer.get("reason"),
           "evidence": answer.get("evidence") or [], "affected": answer["affected"]}
    products = {p for a in facts["cna_affected"] for p in a["cpe_candidates"]}
    errs = validate(doc, canonical_cpe, allowed_products=products) + _unsupported_quotes(doc, facts)
    if errs:
        return {"cve_id": cve_id, "result": "invalid", "errors": errs, "answer": answer}
    doc["fingerprint"] = fingerprint(doc)
    _atomic_write(draft_path(cve_id, doc["revision"]), doc)
    return {"cve_id": cve_id, "result": "draft", "revision": doc["revision"], "fingerprint": doc["fingerprint"],
            "file": str(draft_path(cve_id, doc["revision"])), "overlay": doc, "db_rows": facts["db_rows"]}
