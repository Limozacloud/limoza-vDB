"""CVE watcher: which new CVEs are worth a look.

Reads the hourly delta releases of CVE.org (CVEProject/cvelistV5 on GitHub, public data) on its own, independent of the daily ingest, keeps the
CVEs that pass the filter in the table watch_cve; `GET /watch` of the REST API delivers them. Deciding about them is up to the caller.

Filter: highest CVSS base score of the record >= WATCH_CRITICAL_CVSS (9.0), or on the CISA KEV list; software that does not run on a server
operating system is left out; a CVE without a score stays "pending" and gets it from the record or the VDB tables for WATCH_PENDING_DAYS.

Run: `vdb watch` (once) or `vdb watch --loop` (every WATCH_INTERVAL_MINUTES, the compose service).
"""
import datetime
import io
import json
import os
import re
import time
import urllib.request
import zipfile

from ingest.core.db import get_conn

RELEASES_API = os.environ.get("CVE_RELEASES_API", "https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=100")
KEV_URL = os.environ.get("KEV_URL", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
CVE_RX = re.compile(r"CVE-\d{4}-\d{4,}")
OUT_OF_SCOPE = [
    re.compile(r"\b(router|firmware|iot device|ip camera|nvr|dvr|access point|wi-?fi extender|smart (?:plug|home|lock|tv)|modem|"
               r"tenda|totolink|d-link|tp-link|netgear|linksys|asus (?:rt|router)|tplink|hikvision|dahua|zyxel|edimax|trendnet|comfast)\b", re.I),
    re.compile(r"\b(android app|ios app|iphone app|mobile app|browser extension|chrome extension|firefox add-?on)\b", re.I),
]
TABLES = """
CREATE TABLE IF NOT EXISTS watch_cve (
    cve_id       TEXT PRIMARY KEY,
    title        TEXT,
    description  TEXT,
    score        REAL,
    kev          BOOLEAN NOT NULL DEFAULT false,
    rule         TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('candidate','pending','skipped')),
    published    TIMESTAMPTZ,
    first_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_watch_cve_updated ON watch_cve (updated_at);
CREATE TABLE IF NOT EXISTS watch_release (
    tag      TEXT PRIMARY KEY,
    cves     INTEGER NOT NULL,
    read_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS watch_state (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    last_run     TIMESTAMPTZ NOT NULL,
    releases     INTEGER NOT NULL
);
"""


def settings() -> dict:
    e = os.environ
    return {"critical_cvss": float(e.get("WATCH_CRITICAL_CVSS", "9.0")), "max_age_days": int(e.get("WATCH_MAX_AGE_DAYS", "7")),
            "lookback_hours": int(e.get("WATCH_LOOKBACK_HOURS", "96")), "pending_days": int(e.get("WATCH_PENDING_DAYS", "14")),
            "interval_minutes": int(e.get("WATCH_INTERVAL_MINUTES", "60"))}


def ensure_tables() -> None:
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(734310)")      # api replicas and the watcher start at the same time
            cur.execute(TABLES)
        conn.commit()
    finally:
        conn.close()


def http(url: str, timeout: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "limoza-vdb-watch", "Accept": "application/vnd.github+json"})
    return urllib.request.urlopen(req, timeout=timeout).read()


def out_of_scope(title: str, description: str = "") -> bool:
    text = "%s\n%s" % (title or "", (description or "")[:400])
    return any(rx.search(text) for rx in OUT_OF_SCOPE)


def record_score(rec: dict):
    """Highest CVSS base score (v2 excluded) in the CNA or an ADP container of the record, or None."""
    best = None
    containers = rec.get("containers") or {}
    for c in [containers.get("cna") or {}] + list(containers.get("adp") or []):
        for metric in c.get("metrics") or []:
            for k, v in metric.items():
                if k.startswith("cvssV") and not k.startswith("cvssV2") and isinstance(v, dict) and v.get("baseScore") is not None:
                    try:
                        best = max(best or 0.0, float(v["baseScore"]))
                    except (TypeError, ValueError):
                        pass
    return best


def delta_cves(zip_bytes: bytes, newer_than: float):
    """Hourly delta zip -> (cve_id, title, description, score, published) of the CVEs published after newer_than (timestamp)."""
    z = zipfile.ZipFile(io.BytesIO(zip_bytes))
    for name in z.namelist():
        if not name.endswith(".json"):
            continue
        rec = json.loads(z.read(name))
        meta = rec.get("cveMetadata") or {}
        if meta.get("state") != "PUBLISHED" or not CVE_RX.fullmatch(meta.get("cveId") or ""):
            continue
        try:
            pub = datetime.datetime.fromisoformat((meta.get("datePublished") or "").replace("Z", "+00:00"))
        except ValueError:
            continue
        if pub.tzinfo is None:
            pub = pub.replace(tzinfo=datetime.timezone.utc)
        if pub.timestamp() < newer_than:
            continue
        cna = (rec.get("containers") or {}).get("cna") or {}
        desc = next((d.get("value") for d in cna.get("descriptions") or [] if d.get("lang", "").startswith("en")), "") or ""
        yield meta["cveId"], (cna.get("title") or "")[:300], desc[:2000], record_score(rec), pub


def decide(score, kev: bool, cfg: dict, age_days: float):
    """('candidate' | 'pending' | 'skipped', rule)"""
    if kev:
        return "candidate", "KEV"
    if score is not None and score >= cfg["critical_cvss"]:
        return "candidate", "CVSS >= %g" % cfg["critical_cvss"]
    if score is None:
        return ("skipped", "no CVSS score after %g days" % cfg["pending_days"]) if age_days > cfg["pending_days"] else ("pending", "no CVSS score yet")
    return "skipped", "below threshold"


def _kev(cur, log) -> set:
    """CISA KEV read directly (fresher than the daily ingest), plus what the VDB already holds."""
    cur.execute("SELECT cve_id FROM kev")
    ids = {r[0] for r in cur.fetchall()}
    try:
        ids |= {v["cveID"] for v in json.loads(http(KEV_URL, 60))["vulnerabilities"]}
    except (OSError, ValueError, KeyError) as e:
        log("KEV list not readable, using the VDB table: %s" % str(e)[:150])
    return ids


def _store(cur, cve_id, title, desc, score, kev, rule, status, published) -> bool:
    """A skipped CVE is only kept when it was listed as pending or candidate before (callers then drop it). Returns True when something changed."""
    if status == "skipped":
        cur.execute("UPDATE watch_cve SET status='skipped', rule=%s, score=%s, updated_at=now() WHERE cve_id=%s AND status='pending'", (rule, score, cve_id))
        return cur.rowcount > 0
    cur.execute("""INSERT INTO watch_cve (cve_id, title, description, score, kev, rule, status, published) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (cve_id) DO UPDATE SET title=excluded.title, description=excluded.description, score=excluded.score, kev=excluded.kev,
                       rule=excluded.rule, status=excluded.status, updated_at=now()
                   WHERE (watch_cve.title, watch_cve.score, watch_cve.kev, watch_cve.status)
                         IS DISTINCT FROM (excluded.title, excluded.score, excluded.kev, excluded.status)""",
                (cve_id, title, desc, score, kev, rule, status, published))
    return cur.rowcount > 0


def scan(log=print) -> dict:
    cfg = settings()
    ensure_tables()
    now = time.time()
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            kev = _kev(cur, log)
            cur.execute("SELECT tag FROM watch_release")
            handled = {r[0] for r in cur.fetchall()}
        todo = []
        for rel in json.loads(http(RELEASES_API, 60)):
            asset = next((a for a in rel.get("assets", []) if "delta_CVEs" in a["name"]), None)
            published = rel.get("published_at") or ""
            ts = datetime.datetime.fromisoformat(published.replace("Z", "+00:00")).timestamp() if published else 0
            if asset and rel["tag_name"] not in handled and ts >= now - cfg["lookback_hours"] * 3600:
                todo.append((ts, rel["tag_name"], asset["browser_download_url"]))
        changed = 0
        for _, tag, url in sorted(todo):                                    # oldest first, one transaction per release
            records = list(delta_cves(http(url), now - cfg["max_age_days"] * 86400))
            kept = 0
            with conn.cursor() as cur:
                for cve_id, title, desc, score, pub in records:
                    if out_of_scope(title, desc):
                        continue
                    status, rule = decide(score, cve_id in kev, cfg, 0)
                    stored = _store(cur, cve_id, title, desc, score, cve_id in kev, rule, status, pub)
                    changed += stored
                    kept += status != "skipped"
                cur.execute("INSERT INTO watch_release (tag, cves) VALUES (%s,%s) ON CONFLICT DO NOTHING", (tag, kept))
            conn.commit()
        with conn.cursor() as cur:                                          # pending ones: score or KEV entry may have arrived in the VDB
            cur.execute("""SELECT w.cve_id, w.title, w.description, w.published, w.first_seen, max(s.base_score)
                           FROM watch_cve w LEFT JOIN cve_cvss s ON s.cve_id = w.cve_id WHERE w.status = 'pending' GROUP BY w.cve_id""")
            for cve_id, title, desc, pub, first_seen, score in cur.fetchall():
                score = None if score is None else float(score)
                age = (datetime.datetime.now(datetime.timezone.utc) - first_seen).days
                status, rule = decide(score, cve_id in kev, cfg, age)
                if status != "pending":
                    changed += _store(cur, cve_id, title, desc, score, cve_id in kev, rule, status, pub)
            if kev:                                                         # a listed CVE that got onto the KEV list
                cur.execute("UPDATE watch_cve SET kev=true, rule='KEV', status='candidate', updated_at=now() WHERE NOT kev AND cve_id = ANY(%s)", (sorted(kev),))
                changed += cur.rowcount
            cur.execute("INSERT INTO watch_state (id, last_run, releases) VALUES (1, now(), %s) ON CONFLICT (id) DO UPDATE SET last_run=now(), releases=excluded.releases",
                        (len(todo),))
        conn.commit()
        out = {"releases": len(todo), "changed": changed}
        log("watch: %d releases read, %d CVEs new or changed" % (out["releases"], out["changed"]))
        return out
    finally:
        conn.close()


def feed(since=None) -> dict:
    """What GET /watch delivers: candidates and pending CVEs (and ones that were dropped), changed at or after `since` (ISO time), newest first."""
    after = None
    if since:
        after = datetime.datetime.fromisoformat(since.replace("Z", "+00:00"))        # ValueError -> 400 in the API
        if after.tzinfo is None:
            after = after.replace(tzinfo=datetime.timezone.utc)
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT now(), (SELECT last_run FROM watch_state WHERE id = 1)")
            now, last_run = cur.fetchone()
            cur.execute("""SELECT w.cve_id, w.title, w.description, w.score, w.kev, w.rule, w.status, w.published, w.first_seen, w.updated_at,
                                  EXISTS (SELECT 1 FROM cve c WHERE c.cve_id = w.cve_id) AS in_vdb
                           FROM watch_cve w WHERE (%s::timestamptz IS NULL AND w.status <> 'skipped') OR w.updated_at >= %s::timestamptz
                           ORDER BY w.published DESC NULLS LAST LIMIT 5000""", (after, after))
            names = [d[0] for d in cur.description]
            rows = [{k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in zip(names, r)} for r in cur.fetchall()]
    finally:
        conn.close()
    return {"as_of": now.isoformat(), "last_run": last_run.isoformat() if last_run else None, "cves": rows}


def main(argv: list) -> int:
    if "--loop" not in argv:
        scan()
        return 0
    while True:
        minutes = settings()["interval_minutes"]
        try:
            scan()
        except Exception as e:                                              # the service keeps running and tries again soon
            minutes = min(minutes, 5)
            print("watch failed, next try in %d min: %s" % (minutes, str(e)[:300]), flush=True)
        time.sleep(minutes * 60)
