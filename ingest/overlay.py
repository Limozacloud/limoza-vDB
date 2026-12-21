"""CVE overlay — per-CVE JSON files that add `affected` rows the CVE record and the other sources lack.

Why: a CNA often names only vendor and product (no CPE) or writes versions as free text, so the CVE
gets no `affected` row and no host can match it. An overlay file `<OVERLAY_DIR>/CVE-YYYY-N.json` carries
the missing rows. The `overlay` extractor (ingest/affected/sources/overlay.py) turns every APPROVED file into
`affected` rows on each daily run, so they survive every rebuild; `apply()` does the same at once for one CVE.

File layout:
    {
      "cve_id": "CVE-2026-143945",
      "status": "proposed" | "approved" | "rejected",
      "created_by": "ai" | "human", "model": "...", "created_at": "...", "reason": "...",
      "evidence": [{"url": "...", "quote": "..."}],
      "affected": [{"cpe": "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*",
                    "introduced": "26.0.0-alpha", "fixed": "26.15.1", "last_affected": null,
                    "status": "affected"}]
    }

An AI may draft a file (`draft`), but it is written as `proposed` and only a person approves it. The AI is
given the CVE record, what the DB already holds for the CVE, the NVD CPE candidates for the named products and
the text of the pages the record itself links. Nothing it returns is trusted: every CPE must exist in the NVD
dictionary and every version range must be ordered, otherwise nothing is written.
"""
import html
import ipaddress
import json
import os
import re
import socket
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from ingest.affected import row
from ingest.affected import status as st

ORIGIN = SOURCE = "overlay"
STATES = ("proposed", "approved", "rejected")
_ROW_STATUS = (st.AFFECTED, st.FIXED, st.NOT_AFFECTED, st.WONT_FIX, st.UNDER_INVESTIGATION, st.UNKNOWN)
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_MAX_PAGE = 120_000          # bytes read from one referenced page
_MAX_PAGES = 3


def overlay_dir() -> Path:
    return Path(os.environ.get("OVERLAY_DIR", "/data/overlays"))


def path_for(cve_id: str) -> Path:
    if not _CVE.match(cve_id or ""):
        raise ValueError(f"not a CVE id: {cve_id!r}")
    return overlay_dir() / f"{cve_id}.json"


def read(cve_id: str):
    p = path_for(cve_id)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def list_all() -> list:
    out = []
    for p in sorted(overlay_dir().glob("CVE-*.json")) if overlay_dir().is_dir() else []:
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            continue
        out.append({"cve_id": d.get("cve_id"), "status": d.get("status"), "created_by": d.get("created_by"),
                    "created_at": d.get("created_at"), "rows": len(d.get("affected") or [])})
    return out


def write(doc: dict) -> Path:
    """Atomic write (temp file + rename) so the daily run never reads half a file."""
    p = path_for(doc["cve_id"])
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.chmod(tmp, 0o644)                      # written by the api (root), read by the daily run (user ingest)
    os.replace(tmp, p)
    return p


# ---- validation ---------------------------------------------------------------------------------------

def _version_key(v: str):
    from univers.versions import MavenVersion        # the comparator of the cpe lane (see ingest/match)
    return MavenVersion(v)


def validate(doc: dict, canonical_cpe) -> list:
    """Return a list of problems (empty = valid). `canonical_cpe(cpe)` returns the NVD-dictionary form of a
    CPE or None when it is not a real NVD CPE."""
    errs = []
    if not isinstance(doc, dict):
        return ["document is not an object"]
    if not _CVE.match(str(doc.get("cve_id") or "")):
        errs.append("cve_id is not a CVE id")
    if doc.get("status") not in STATES:
        errs.append(f"status must be one of {', '.join(STATES)}")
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


def apply(conn, cve_id: str) -> dict:
    """Swap this CVE's overlay rows into `affected` now (approved files only). Rejected / proposed → rows removed."""
    from ingest.affected import cpe_norm, flush
    cpe_norm.load(conn)
    doc = read(cve_id)
    canon = lambda c: cpe_norm.canonical(c)[0]
    rows = rows_for(doc, canon) if doc and doc.get("status") == "approved" and not validate(doc, canon) else []
    with conn.cursor() as cur:
        cur.execute("DELETE FROM affected WHERE origin = %s AND cve_id = %s", (ORIGIN, cve_id))
        flush(cur, rows)
    conn.commit()
    from ingest import match_cache
    match_cache.bump()
    return {"cve_id": cve_id, "rows": len(rows)}


# ---- facts for the AI ---------------------------------------------------------------------------------

def _public_url(url: str) -> bool:
    """https only, and the host must resolve to public addresses (the URL comes from a third-party CVE record)."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        return False
    try:
        infos = socket.getaddrinfo(u.hostname, u.port or 443, proto=socket.IPPROTO_TCP)
    except OSError:
        return False
    return bool(infos) and all(ipaddress.ip_address(i[4][0]).is_global for i in infos)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def fetch_text(url: str, timeout: int = 15):
    """Plain text of a referenced page, or None. No redirects, size-capped, public hosts only."""
    if not _public_url(url):
        return None
    req = urllib.request.Request(url, headers={"User-Agent": "limoza-vdb overlay"})
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as r:
            if "html" not in (r.headers.get("Content-Type") or "") and "text" not in (r.headers.get("Content-Type") or ""):
                return None
            raw = r.read(_MAX_PAGE)
    except (urllib.error.URLError, OSError, ValueError):
        return None
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", raw.decode("utf-8", "replace"))
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"(?s)<[^>]+>", " ", text))).strip()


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
    return {"cve_id": cve_id, "state": (record.get("cveMetadata") or {}).get("state"),
            "descriptions": [d.get("value") for d in cna.get("descriptions") or []],
            "cna_affected": named, "references": refs, "pages": pages, "db_rows": (rows := db_summary(conn, cve_id)),
            "cpe_lane_rows": sum(r["rows"] for r in rows if r["coord"] == "cpe")}


def _cpe_lane_missing(facts: dict) -> bool:
    """True when the DB has no cpe-lane row at all for the CVE — then host products found as a CPE cannot match."""
    return not any(r["coord"] == "cpe" for r in facts["db_rows"])


# ---- AI step ------------------------------------------------------------------------------------------

SYSTEM = (
    "You complete vulnerability data. Given a CVE record, what a vulnerability database already holds for it, "
    "NVD CPE candidates and the text of pages the record links, decide which CPE and version ranges are missing "
    "so that a scanner reporting a CPE with a version can be matched. Answer with ONE JSON object and nothing else:\n"
    '{"complete": bool, "reason": str, "evidence": [{"url": str, "quote": str}], "affected": [{"cpe": str, '
    '"introduced": str|null, "fixed": str|null, "last_affected": str|null, "status": "affected"}]}\n'
    "'cpe_lane_rows' is the number of database rows a scanner reporting a CPE with a version can match; when it is 0 "
    "the CVE cannot be matched for such products yet, so answer complete=true only if the CVE concerns no product that "
    "has a CPE at all. Distribution package rows (rpm, deb) and npm package rows do not count as the CPE lane. "
    "Rules: use only CPEs from cpe_candidates, written as cpe:2.3:<part>:<vendor>:<product>:*:*:*:*:*:*:*:*. "
    "'introduced' is the first affected version (inclusive), 'fixed' the first fixed version (exclusive) and "
    "'last_affected' the last affected version (inclusive); never set fixed and last_affected together. "
    "Quote the exact sentence from the provided texts that supports every range in 'evidence'; if the texts do not "
    "state a version, do not invent one. If a pre-release (alpha, beta, rc) of a line is affected according to the "
    "texts, put the pre-release (for example 26.0.0-alpha) as 'introduced'. If nothing is missing, answer "
    '{"complete": true, "reason": "...", "evidence": [], "affected": []}.'
)


class NoProvider(RuntimeError):
    pass


class AnthropicAI:
    """Messages API of Anthropic (host api.anthropic.com). Needs ANTHROPIC_API_KEY and OVERLAY_AI_MODEL."""
    URL = "https://api.anthropic.com/v1/messages"

    def __init__(self):
        self.key, self.model = os.environ.get("ANTHROPIC_API_KEY"), os.environ.get("OVERLAY_AI_MODEL")
        if not self.key or not self.model:
            raise NoProvider("ANTHROPIC_API_KEY and OVERLAY_AI_MODEL are required")

    def complete(self, system: str, user: str) -> str:
        body = json.dumps({"model": self.model, "max_tokens": 4000, "system": system,
                           "messages": [{"role": "user", "content": user}]}).encode()
        req = urllib.request.Request(self.URL, body, {"content-type": "application/json", "x-api-key": self.key,
                                                      "anthropic-version": "2023-06-01"})
        with urllib.request.urlopen(req, timeout=120) as r:
            data = json.loads(r.read())
        return "".join(b.get("text", "") for b in data.get("content") or [])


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


def get_ai():
    provider = os.environ.get("OVERLAY_AI", "")
    if provider == "anthropic":
        return AnthropicAI()
    if provider == "vertex":
        return VertexAI()
    raise NoProvider("OVERLAY_AI is not set (supported: vertex, anthropic)")


def _json_object(text: str):
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        raise ValueError("the model answered without a JSON object")
    return json.loads(m.group(0))


def _unsupported_quotes(doc: dict, facts: dict) -> list:
    """Every range must be backed by at least one quote, and every quote must stand verbatim in the CVE text or in
    a page we fetched ourselves; a quote the model made up is a rejected answer."""
    norm = lambda t: re.sub(r"\s+", " ", t or "").strip()
    corpus = norm(" ".join((facts.get("descriptions") or []) + [p["text"] for p in facts.get("pages") or []]))
    quotes = [e for e in doc.get("evidence") or [] if isinstance(e, dict)]
    if not quotes:
        return ["no evidence quote given"]
    return [f"quote not found in the CVE text or fetched pages: {e.get('quote')!r}"[:200]
            for e in quotes if not norm(e.get("quote")) or norm(e.get("quote")) not in corpus]


def draft(conn, cve_id: str, ai, fetch_record, force: bool = False, fetch=fetch_text, canonical_cpe=None) -> dict:
    """Check what the DB has for the CVE; when the cpe lane is missing (or `force`) ask the AI and write a
    `proposed` overlay file. Returns a report; nothing is written when the AI answer does not validate."""
    from ingest.affected import cpe_norm
    if canonical_cpe is None:
        cpe_norm.load(conn)
        canonical_cpe = lambda c: cpe_norm.canonical(c)[0]
    facts = build_facts(conn, cve_id, fetch_record, fetch)
    if facts["state"] != "PUBLISHED":
        return {"cve_id": cve_id, "result": "skipped", "reason": f"record state is {facts['state']}"}
    missing = _cpe_lane_missing(facts)
    if not missing and not force:
        return {"cve_id": cve_id, "result": "complete", "reason": "the DB already has cpe-lane rows for this CVE",
                "db_rows": facts["db_rows"]}
    raw = ai.complete(SYSTEM, json.dumps(facts, ensure_ascii=False))
    answer = _json_object(raw)
    if answer.get("complete") or not answer.get("affected"):
        return {"cve_id": cve_id, "result": "nothing_to_add", "reason": answer.get("reason"), "db_rows": facts["db_rows"]}
    doc = {"cve_id": cve_id, "status": "proposed", "created_by": "ai", "model": getattr(ai, "model", type(ai).__name__),
           "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "reason": answer.get("reason"),
           "evidence": answer.get("evidence") or [], "affected": answer["affected"]}
    errs = validate(doc, canonical_cpe) + _unsupported_quotes(doc, facts)
    if errs:
        return {"cve_id": cve_id, "result": "invalid", "errors": errs, "answer": answer}
    write(doc)
    return {"cve_id": cve_id, "result": "proposed", "file": str(path_for(cve_id)), "overlay": doc, "db_rows": facts["db_rows"]}
