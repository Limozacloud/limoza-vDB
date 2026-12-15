-- ════════════════════════════════════════════════════════════════════════════
-- limoza-vDB v2 schema
--
-- Design: CVE is the central id — no synthetic LVDB ids. Every source writes
-- its own table independently (no shared spine row, no lock contention, no
-- ordering dependency). Two data shapes:
--
--   1. CVE-keyed enrichment  (PK = cve_id):  epss, kev, ssvc
--   2. standalone dictionaries (own key):    cna, cpe, cwe
-- ════════════════════════════════════════════════════════════════════════════

-- ── ADP dictionary ────────────────────────────────────────────────────────────
-- Authorized Data Publishers (CISA-ADP, the CVE Program container, …). Unlike
-- CNAs these aren't in the partner list, but every adp container carries a
-- providerMetadata {orgId, shortName, dateUpdated}. Collected as a byproduct of
-- the cvelistv5 scan (distinct by orgId UUID). cve_* source fields reference this
-- by UUID for ADP-authored rows (logical ref, no FK).
CREATE TABLE IF NOT EXISTS adp (
    uuid         TEXT PRIMARY KEY,     -- providerMetadata.orgId
    short_name   TEXT,
    last_updated TIMESTAMPTZ,          -- newest providerMetadata.dateUpdated seen
    first_seen   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_adp_short_name ON adp (short_name);

-- ── Advisories ────────────────────────────────────────────────────────────────
-- Vendor/distro security bulletins (RHSA, USN, GHSA, …). source = the ISSUER
-- name (NOT a cna_id — issuers aren't always CNAs, e.g. Debian). One shared
-- schema across all advisory sources (subfolders under ingest/advisories/).
-- The issuer's per-CVE enrichment (cvss/cwe/ref/workaround/impact) lands in the
-- cve_* tables with origin=<source>; only the advisory object + CVE links + the
-- per-CVE vendor blob live here. Affected/version status = phase 3.
CREATE TABLE IF NOT EXISTS advisory (
    source       TEXT NOT NULL,    -- 'redhat'
    advisory_id  TEXT NOT NULL,    -- 'RHSA-2024:2011'
    url          TEXT,
    title        TEXT,             -- not in RedHat VEX → may be NULL
    severity     TEXT,             -- per-advisory severity (GHSA etc.) → may be NULL
    published    TIMESTAMPTZ,
    modified     TIMESTAMPTZ,
    vendor_data  JSONB,            -- per-advisory source-specific extras
    PRIMARY KEY (source, advisory_id)
);

CREATE TABLE IF NOT EXISTS advisory_cve (
    source       TEXT NOT NULL,
    advisory_id  TEXT NOT NULL,
    cve_id       TEXT NOT NULL,
    PRIMARY KEY (source, advisory_id, cve_id)
);
CREATE INDEX IF NOT EXISTS idx_advisory_cve_cve ON advisory_cve (cve_id);

-- Per-CVE vendor assessment (RedHat severity, Ubuntu priority, …). One row per
-- (cve, source); everything source-specific (incl. severity) goes in data JSONB,
-- to be promoted to columns later if needed.
CREATE TABLE IF NOT EXISTS cve_vendor (
    cve_id  TEXT NOT NULL,
    source  TEXT NOT NULL,         -- 'redhat'
    data    JSONB,                 -- {"severity":"Important", ...}
    PRIMARY KEY (cve_id, source)
);
CREATE INDEX IF NOT EXISTS idx_cve_vendor_cve ON cve_vendor (cve_id);

-- ── CVE spine ─────────────────────────────────────────────────────────────────
-- Thin, shared registry of every known CVE id. Created by ANY source that
-- mentions a CVE (`ON CONFLICT DO NOTHING`) — nobody owns it. No foreign keys:
-- cve_id is the only join key, so the CHECK enforces the canonical form
-- (importers also pass ids through core.cveid.normalize at the boundary).
-- A cve row with no cve_record = "known to someone, not yet in the CVE List".
CREATE TABLE IF NOT EXISTS cve (
    cve_id     TEXT PRIMARY KEY CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]+$'),
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ── CVE record (cvelistV5, 1 row / CVE) ───────────────────────────────────────
CREATE TABLE IF NOT EXISTS cve_record (
    cve_id         TEXT PRIMARY KEY,
    state          TEXT,                 -- PUBLISHED | REJECTED | RESERVED
    assigner       TEXT,                 -- CNA short name (→ cna.short_name)
    date_reserved  TIMESTAMPTZ,
    date_published TIMESTAMPTZ,
    date_updated   TIMESTAMPTZ,
    title          TEXT,
    exploit_note   TEXT,                 -- CNA prose ("Exploitable with…" / "not aware of…")
    synced_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_cve_record_assigner ON cve_record (assigner);
CREATE INDEX IF NOT EXISTS idx_cve_record_published ON cve_record (date_published DESC NULLS LAST);

-- ── CVE info (N / CVE, multi-source) ──────────────────────────────────────────
-- origin = the importer that wrote the row (delete-scope on re-import);
-- source = who authored the data (cna | <adp shortname> | nvd | …) for display.
CREATE TABLE IF NOT EXISTS cve_cvss (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id     TEXT NOT NULL,
    origin     TEXT NOT NULL,
    source     TEXT,
    version    TEXT,                     -- 2.0 | 3.0 | 3.1 | 4.0
    base_score DOUBLE PRECISION,
    severity   TEXT,
    vector     TEXT,
    UNIQUE (cve_id, origin, source, vector)
);
CREATE INDEX IF NOT EXISTS idx_cve_cvss_cve ON cve_cvss (cve_id);

CREATE TABLE IF NOT EXISTS cve_cwe (
    id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id  TEXT NOT NULL,
    origin  TEXT NOT NULL,
    source  TEXT,
    cwe_id  TEXT NOT NULL,               -- CWE-79
    UNIQUE (cve_id, origin, source, cwe_id)
);
CREATE INDEX IF NOT EXISTS idx_cve_cwe_cve ON cve_cwe (cve_id);

CREATE TABLE IF NOT EXISTS cve_desc (
    id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id  TEXT NOT NULL,
    origin  TEXT NOT NULL,
    source  TEXT,
    lang    TEXT,
    value   TEXT NOT NULL,
    UNIQUE (cve_id, origin, source, lang)
);
CREATE INDEX IF NOT EXISTS idx_cve_desc_cve ON cve_desc (cve_id);

CREATE TABLE IF NOT EXISTS cve_ref (
    id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id  TEXT NOT NULL,
    origin  TEXT NOT NULL,
    source  TEXT,
    url     TEXT NOT NULL,
    type    TEXT,
    UNIQUE (cve_id, origin, source, url)
);
CREATE INDEX IF NOT EXISTS idx_cve_ref_cve ON cve_ref (cve_id);

-- remediation / mitigation prose (same shape as cve_desc; separate tables per
-- concept so other sources — vendors, distros — slot in via their `source`).
CREATE TABLE IF NOT EXISTS cve_solution (
    id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id  TEXT NOT NULL,
    origin  TEXT NOT NULL,
    source  TEXT,
    lang    TEXT,
    value   TEXT NOT NULL,
    UNIQUE (cve_id, origin, source, lang)
);
CREATE INDEX IF NOT EXISTS idx_cve_solution_cve ON cve_solution (cve_id);

CREATE TABLE IF NOT EXISTS cve_workaround (
    id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id  TEXT NOT NULL,
    origin  TEXT NOT NULL,
    source  TEXT,
    lang    TEXT,
    value   TEXT NOT NULL,
    UNIQUE (cve_id, origin, source, lang)
);
CREATE INDEX IF NOT EXISTS idx_cve_workaround_cve ON cve_workaround (cve_id);

CREATE TABLE IF NOT EXISTS cve_impact (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id      TEXT NOT NULL,
    origin      TEXT NOT NULL,
    source      TEXT,
    capec_id    TEXT,                    -- CAPEC-592
    description TEXT,
    UNIQUE (cve_id, origin, source, capec_id)
);
CREATE INDEX IF NOT EXISTS idx_cve_impact_cve ON cve_impact (cve_id);

CREATE TABLE IF NOT EXISTS cve_alias (
    id      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id  TEXT NOT NULL,
    origin  TEXT NOT NULL,
    source  TEXT,
    alias   TEXT NOT NULL,              -- GHSA-xxx, JVNDB-…, etc.
    UNIQUE (cve_id, alias)
);
CREATE INDEX IF NOT EXISTS idx_cve_alias_cve   ON cve_alias (cve_id);
CREATE INDEX IF NOT EXISTS idx_cve_alias_alias ON cve_alias (alias);

-- ── Sync log ──────────────────────────────────────────────────────────────────
-- One row per sync/ingest run per source. Powers the dashboard's freshness
-- ("last successful X") and error views. Written by ingest/run.py around every
-- phase, success or failure.
--   status      success      = did work / wrote data
--               no_new_data  = checked, source unchanged (gate) — nothing to do
--               failed       = raised an error
--   items       sync phase: entries fetched/indexed (NULL for ingest)
--   count_before/after  ingest phase: DB rows before/after (NULL for sync);
--                       delta = count_after - count_before
--   message     always populated: the reasoning/summary (or the error text)
CREATE TABLE IF NOT EXISTS sync_log (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source       TEXT NOT NULL,                        -- epss, kev, cpe, ...
    phase        TEXT NOT NULL CHECK (phase  IN ('sync','ingest')),
    status       TEXT NOT NULL CHECK (status IN ('success','no_new_data','failed')),
    items        INTEGER,                              -- sync: entries fetched/indexed
    count_before INTEGER,                              -- ingest: DB rows before
    count_after  INTEGER,                              -- ingest: DB rows after
    message      TEXT,                                 -- reasoning / summary / error
    started_at   TIMESTAMPTZ NOT NULL,
    finished_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    duration_ms  INTEGER
);

CREATE INDEX IF NOT EXISTS idx_sync_log_source ON sync_log (source, phase, finished_at DESC);
CREATE INDEX IF NOT EXISTS idx_sync_log_error  ON sync_log (finished_at DESC) WHERE status = 'failed';
-- "Latest run per (source, phase)" for the dashboard is a query
-- (DISTINCT ON (source, phase) ... ORDER BY finished_at DESC), not a DB view.

-- ── EPSS ──────────────────────────────────────────────────────────────────────
-- FIRST EPSS exploit-prediction scores. One row per CVE, full daily snapshot.
-- Pattern: pure UPSERT — entries are never deleted upstream, only re-scored.
CREATE TABLE IF NOT EXISTS epss (
    cve_id     TEXT PRIMARY KEY,
    score      DOUBLE PRECISION NOT NULL,
    percentile DOUBLE PRECISION,
    date       DATE,
    synced_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_epss_score ON epss (score DESC);

-- ── CISA KEV ──────────────────────────────────────────────────────────────────
-- CISA Known Exploited Vulnerabilities. ~1.6k rows, full snapshot.
-- Pattern: DELETE + INSERT — CISA can withdraw entries, so the table is rebuilt
-- to match the source each sync. DELETE (not TRUNCATE) keeps the dashboard
-- readable during the swap (ROW EXCLUSIVE lock, MVCC old-rows until commit).
CREATE TABLE IF NOT EXISTS kev (
    cve_id             TEXT PRIMARY KEY,
    date_added         DATE,
    due_date           DATE,
    known_ransomware   BOOLEAN,
    required_action    TEXT,
    vendor_project     TEXT,
    product            TEXT,
    vulnerability_name TEXT,
    short_description  TEXT,
    notes              TEXT,
    synced_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_kev_date_added ON kev (date_added DESC);

-- ── CISA SSVC ─────────────────────────────────────────────────────────────────
-- CISA SSVC decision points (from cisagov/vulnrichment). Subset of CVEs.
-- Pattern: DELETE + INSERT (ROW EXCLUSIVE, dashboard stays readable during swap).
CREATE TABLE IF NOT EXISTS ssvc (
    cve_id           TEXT PRIMARY KEY,
    exploitation     TEXT CHECK (exploitation     IN ('none','poc','active')),
    automatable      TEXT CHECK (automatable      IN ('yes','no')),
    technical_impact TEXT CHECK (technical_impact IN ('partial','total')),
    synced_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ── CNA dictionary ────────────────────────────────────────────────────────────
-- CVE Numbering Authorities (CVEProject/cve-website CNAsList.json). ~520 rows.
-- Pattern: UPSERT + SOFT sweep — advisories reference cna.short_name, so a CNA
-- dropped from the list is marked active=false, never hard-deleted.
CREATE TABLE IF NOT EXISTS cna (
    short_name        TEXT PRIMARY KEY,
    cna_id            TEXT,
    organization_name TEXT,
    scope             TEXT,
    advisory_url      TEXT,
    aliases           TEXT[],            -- record-shortName variants → this CNA (from cna_mapping.json)
    uuids             TEXT[],            -- all providerMetadata.orgIds seen (from corpus) → cve_* source join
    advisory_patterns JSONB,             -- [{pattern,template}] → L2 upstream-advisory match/construct (derived + override)
    active            BOOLEAN NOT NULL DEFAULT TRUE,
    synced_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_cna_cna_id  ON cna (cna_id);
CREATE INDEX IF NOT EXISTS idx_cna_uuids   ON cna USING GIN (uuids);
CREATE INDEX IF NOT EXISTS idx_cna_aliases ON cna USING GIN (aliases);

-- ── CPE dictionary ────────────────────────────────────────────────────────────
-- NVD CPE 2.3 dictionary (~1.7M entries). Pattern: UPSERT — entries are
-- deprecated (deprecated=true), never deleted.
CREATE TABLE IF NOT EXISTS cpe (
    cpe_name_id  TEXT        PRIMARY KEY,
    cpe_uri      TEXT        NOT NULL,
    type         TEXT,                    -- 'a' application, 'o' OS, 'h' hardware
    vendor       TEXT,
    product      TEXT,
    version      TEXT,
    title_en     TEXT,
    deprecated   BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ,
    modified_at  TIMESTAMPTZ,
    ingested_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_cpe_vendor_product ON cpe (vendor, product);
CREATE INDEX IF NOT EXISTS idx_cpe_type           ON cpe (type);

-- ── CWE dictionary ────────────────────────────────────────────────────────────
-- CWE weakness definitions (CWE-CAPEC json_repo/W). ~940 rows. Pattern: UPSERT —
-- weaknesses are deprecated/obsoleted, never deleted.
CREATE TABLE IF NOT EXISTS cwe (
    cwe_id                  TEXT PRIMARY KEY,        -- "CWE-79"
    name                    TEXT,
    abstraction             TEXT,                    -- Base / Variant / Class / Pillar
    description             TEXT,
    extended_description    TEXT,
    likelihood_of_exploit   TEXT,
    common_consequences     JSONB,
    potential_mitigations   JSONB,
    modes_of_introduction   JSONB,
    detection_methods       JSONB,
    related_attack_patterns JSONB,
    related_weaknesses      JSONB,
    synced_at               TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ── Exploits ──────────────────────────────────────────────────────────────────
-- Exploit intelligence from 4 homogeneous sources (exploitdb, metasploit, nuclei,
-- poc_github), keyed by CVE. Identical shape across sources → one table with a
-- `source` column. Per-source extras (verified, rank, severity, stars …) live in
-- metadata. Pattern: per source DELETE WHERE source=X + INSERT (dashboard-safe).
-- "has this CVE an exploit?" = EXISTS (SELECT 1 FROM exploits WHERE cve_id = ...).
CREATE TABLE IF NOT EXISTS exploits (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id     TEXT NOT NULL,
    source     TEXT NOT NULL,        -- exploitdb | metasploit | nuclei | poc_github
    source_id  TEXT,                 -- EDB id / msf module / repo full_name / template id
    name       TEXT,
    url        TEXT NOT NULL,
    metadata   JSONB,                -- per-source extras
    synced_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (cve_id, source, url)     -- one PoC can map to several CVEs → cve_id in key
);

CREATE INDEX IF NOT EXISTS idx_exploits_cve    ON exploits (cve_id);
CREATE INDEX IF NOT EXISTS idx_exploits_source ON exploits (source);

-- ── Per-source URL templates (SQL-accessible mirror of source_urls.json) ──────
-- Seeded by `vdb ingest source_urls` from ingest/advisories/source_urls.json (the
-- editable single source of truth). cve_levels() JOINs this so the function needs
-- no hardcoded URLs. {cve} placeholder.
CREATE TABLE IF NOT EXISTS source_url (
    source         TEXT PRIMARY KEY,
    cve_url        TEXT,
    advisory_url   TEXT,
    when_id_prefix TEXT
);

-- ── L4: affected version status (OSV-shaped, two coordinates + VEX status) ─────
-- Derived by `vdb affected` (a central post-pass over the synced/ingested sources).
-- One row per (cve, package, release): the affected range (introduced / fixed /
-- last_affected) plus a canonical `status` that drives the matcher; `status_raw`
-- keeps the source's original wording. coord='purl' for managed/ecosystem software,
-- coord='cpe' for unmanaged/binaries. origin = the extractor (delete-scope unit).
CREATE TABLE IF NOT EXISTS affected (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id         TEXT NOT NULL,
    coord          TEXT NOT NULL CHECK (coord IN ('purl','cpe')),
    ecosystem      TEXT,
    package        TEXT,
    purl           TEXT,
    cpe23          TEXT,
    release        TEXT,
    introduced     TEXT,
    fixed          TEXT,
    last_affected  TEXT,
    fix_kb         TEXT,      -- remediation reference for the fix (Microsoft MSRC KB, e.g. 'KB5043050'); NULL for distro/ecosystem sources
    version_scheme TEXT,
    module_stream  TEXT,      -- RHEL AppStream module identity `name:stream` (e.g. 'nodejs:18') from the rpmmod purl qualifier; NULL for non-modular rows. Scopes a module host to its own stream so nodejs:10 isn't matched against a nodejs:12 fix.
    status         TEXT NOT NULL CHECK (status IN
                     ('not_affected','under_investigation','affected','fixed','wont_fix','unknown')),
    status_raw     TEXT,
    justification  TEXT,
    source         TEXT NOT NULL,
    status_source  TEXT NOT NULL DEFAULT 'own',
    origin         TEXT NOT NULL,
    source_data    JSONB,     -- source-specific affected metadata; MSRC product/applicability evidence for Microsoft rows
    synced_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_affected_cve  ON affected (cve_id);
CREATE INDEX IF NOT EXISTS idx_affected_purl ON affected (purl);
CREATE INDEX IF NOT EXISTS idx_affected_cpe  ON affected (cpe23);
CREATE INDEX IF NOT EXISTS idx_affected_pkg  ON affected (ecosystem, package);
-- the matcher looks up case-insensitively (rpm/deb names are mixed-case: NetworkManager, …);
-- a plain (ecosystem, package) index can't serve lower(package), so add the functional form.
CREATE INDEX IF NOT EXISTS idx_affected_pkg_lower ON affected (ecosystem, lower(package));
-- the matcher asks for one package on given releases; SUSE and the RHEL family share package names,
-- so without the release in the index every lookup reads all rows of the package
CREATE INDEX IF NOT EXISTS idx_affected_pkg_rel ON affected (ecosystem, lower(package), release, source);

-- ── LVE: local (user-defined) vulnerability entries ───────────────────────────
-- Custom vuln records — the SOURCE OF TRUTH for things not in any public feed
-- (e.g. "Notepad++ < 8.7.4"). The affected pass has an `lve` extractor that
-- materialises each row into `affected` (origin='lve', cve_id=lve.id) so the matcher
-- checks them like any CVE. Because this table is never touched by sync/ingest, the
-- LVE rows survive every affected truncate/rebuild — they are re-seeded from here.
-- Shape mirrors `affected` so materialisation is a near-copy.
CREATE TABLE IF NOT EXISTS lve (
    id             TEXT PRIMARY KEY CHECK (id ~ '^LVE-[0-9]{4}-[0-9]+$'),
    title          TEXT NOT NULL,
    description    TEXT,
    severity       TEXT,
    coord          TEXT NOT NULL CHECK (coord IN ('purl','cpe')),
    -- no generic LVEs: a generic purl never matches a scanned component — identify the product
    -- with a CPE 2.3 string or an ecosystem/distro purl (rpm/deb/apk/pypi/npm/gem/golang/maven/cargo).
    ecosystem      TEXT CHECK (ecosystem IS DISTINCT FROM 'generic'),
    package        TEXT,
    purl           TEXT,
    cpe23          TEXT,
    release        TEXT,
    introduced     TEXT,
    fixed          TEXT,
    last_affected  TEXT,
    version_scheme TEXT NOT NULL DEFAULT 'generic',
    status         TEXT NOT NULL DEFAULT 'affected' CHECK (status IN
                     ('not_affected','under_investigation','affected','fixed','wont_fix','unknown')),
    created_by     TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ── curation: curated corrections/suppressions applied at MATCH time ───────────
-- Human overrides on top of the synced data — when we KNOW a source is wrong for our
-- purposes. Never touched by sync (survives every rebuild, like lve), and applied by the
-- matcher AFTER it fetches the affected rows, so the raw upstream data stays intact for
-- audit ("NVD says X, we override to Y because <reason>"). Each rule targets a CVE and,
-- via its non-NULL selector fields, a subset of that CVE's affected rows:
--   suppress    → the matched rows are dropped (a false positive / not-applicable finding)
--   set_status  → force a status (e.g. wont_fix / not_affected → the matcher skips it, but it
--                 stays VISIBLE in GraphQL with the reason — nothing disappears silently)
--   set_fixed   → correct the fixed / introduced / last_affected bound
CREATE TABLE IF NOT EXISTS curation (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id         TEXT NOT NULL,
    action         TEXT NOT NULL CHECK (action IN ('suppress','set_status','set_fixed')),
    -- selector — a NULL field is a wildcard; a non-NULL field must equal the affected row's
    coord          TEXT,
    ecosystem      TEXT,
    package        TEXT,
    cpe23          TEXT,
    release        TEXT,
    source         TEXT,
    -- new values (set_status uses `status`; set_fixed uses fixed/introduced/last_affected)
    status         TEXT CHECK (status IS NULL OR status IN
                     ('not_affected','under_investigation','affected','fixed','wont_fix','unknown')),
    fixed          TEXT,
    introduced     TEXT,
    last_affected  TEXT,
    reason         TEXT NOT NULL,
    created_by     TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at     TIMESTAMPTZ,
    CHECK (action <> 'set_status' OR status IS NOT NULL),
    CHECK (action <> 'set_fixed'  OR fixed IS NOT NULL OR introduced IS NOT NULL OR last_affected IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_curation_cve ON curation (cve_id);

-- Keep affected in sync with lve immediately (so a freshly created LVE matches at once);
-- the `lve` affected-extractor re-seeds the same rows on a full rebuild (truncate-safe).
-- Runs with the function owner's rights, so a role that may only INSERT into lve still
-- gets its affected row written.
CREATE OR REPLACE FUNCTION lve_sync() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM affected WHERE origin = 'lve' AND cve_id = COALESCE(OLD.id, NEW.id);
    IF TG_OP <> 'DELETE' THEN
        INSERT INTO affected (cve_id, coord, ecosystem, package, purl, cpe23, release,
                              introduced, fixed, last_affected, version_scheme, status,
                              source, status_source, origin)
        VALUES (NEW.id, NEW.coord, NEW.ecosystem, NEW.package, NEW.purl, NEW.cpe23,
                NEW.release, NEW.introduced, NEW.fixed, NEW.last_affected,
                COALESCE(NEW.version_scheme, 'generic'), NEW.status, 'lve', 'lve', 'lve');
    END IF;
    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS lve_sync_trg ON lve;
CREATE TRIGGER lve_sync_trg AFTER INSERT OR UPDATE OR DELETE ON lve
    FOR EACH ROW EXECUTE FUNCTION lve_sync();

-- ── L1–L3 advisory tiering (dashboard) ────────────────────────────────────────
-- cve_levels(cve) returns the tiered advisory view for one CVE:
--   L1 CNA        = assigner (cve_record → cna)
--   L2 Upstream   = dedicated-CNA product advisory (cna.advisory_patterns vs cve_ref)
--                   · ecosystem GHSA (imported)  · GHSA-ref fallback (unreviewed)
--   L3 Downstream = formal advisories (distros + ecosystem-natives)  · distro tracking (cve_vendor.cve_url)
-- cve_level is just the SETOF return shape (tracked in Hasura → GraphQL: cve_levels(args:{p_cve})).
--   tracked_only = true → distro only assessed it (cve_vendor), no formal bulletin.
CREATE TABLE IF NOT EXISTS cve_level (
    cve_id text, lvl text, source text, url text, tracked_only boolean
);

CREATE OR REPLACE FUNCTION cve_levels(p_cve text)
RETURNS SETOF cve_level
LANGUAGE sql STABLE AS $fn$
  SELECT rec.cve_id, 'L1 CNA', c.short_name, c.advisory_url, false
  FROM cve_record rec JOIN cna c ON c.cna_id = rec.assigner
  WHERE rec.cve_id = p_cve
  UNION
  SELECT rec.cve_id, 'L2 Upstream', c.short_name, r.url, false
  FROM cve_record rec JOIN cna c ON c.cna_id = rec.assigner
  JOIN LATERAL jsonb_array_elements(COALESCE(c.advisory_patterns,'[]'::jsonb)) p ON true
  JOIN cve_ref r ON r.cve_id = rec.cve_id AND r.origin='cvelistv5'
                AND r.url LIKE '%'||(p->>'pattern')||'%'
  WHERE rec.cve_id = p_cve
  UNION
  SELECT p_cve, 'L2 Upstream',
     COALESCE((SELECT split_part(p2->>'purl','/',2) FROM cve_vendor v2,
               jsonb_array_elements(v2.data->'packages') p2
               WHERE v2.cve_id=p_cve AND v2.source='ghsa' LIMIT 1), 'ghsa'),
     a.url, false
  FROM advisory_cve ac JOIN advisory a USING (source, advisory_id)
  WHERE ac.cve_id = p_cve AND a.source='ghsa'
  UNION
  SELECT p_cve, 'L2 Upstream', split_part(r.url,'/',4)||'/'||split_part(r.url,'/',5), r.url, false
  FROM cve_ref r
  WHERE r.cve_id = p_cve AND r.origin='cvelistv5'
    AND r.url LIKE '%github.com/%/security/advisories/GHSA-%'
    AND NOT EXISTS (SELECT 1 FROM advisory_cve ac WHERE ac.cve_id=p_cve AND ac.source='ghsa')
  UNION
  -- L3 formal advisories; if a source has human pages only for some ids (when_id_prefix)
  -- and this id isn't one (e.g. openSUSE-SU), fall back to its per-CVE page (cve_url).
  SELECT p_cve, 'L3 Downstream', a.source,
         CASE WHEN su.when_id_prefix IS NOT NULL AND a.advisory_id NOT LIKE su.when_id_prefix || '%'
              THEN replace(su.cve_url, '{cve}', p_cve)
              ELSE a.url END,
         false
  FROM advisory_cve ac JOIN advisory a USING (source, advisory_id)
  LEFT JOIN source_url su ON su.source = a.source
  WHERE ac.cve_id = p_cve AND a.source <> 'ghsa'
  UNION
  -- a per-CVE template (source_url.cve_url) when the source has one; otherwise the ref the
  -- source stored on its assessment (cve_vendor.data.ref) — e.g. Node.js links the specific
  -- security-release blog post per CVE, which has no {cve} template form.
  SELECT p_cve, 'L3 Downstream', v.source,
         COALESCE(replace(s.cve_url, '{cve}', p_cve), v.data->>'ref'), true
  FROM cve_vendor v LEFT JOIN source_url s ON s.source = v.source
  WHERE v.cve_id = p_cve
    AND (s.cve_url IS NOT NULL OR v.data ? 'ref')
    AND NOT EXISTS (SELECT 1 FROM advisory_cve ac WHERE ac.cve_id=p_cve AND ac.source=v.source)
$fn$;


-- ── cve.composite / cve.history — Hasura computed fields (pg_add_computed_field in hasura-init) ──
-- Declared HERE (not only in hasura-init) so the declarative schema apply (pgschema) keeps them —
-- otherwise every `vdb schema` drops any object not in this file. The source priority for the
-- resolved description/cvss/cwes comes from the `vdb.source_priority` GUC (set from the
-- SOURCE_PRIORITY env at hasura-init) with a hardcoded fallback, so the function is static and
-- always works even before the GUC is set.
CREATE OR REPLACE FUNCTION vdb_source_priority() RETURNS text[]
LANGUAGE sql STABLE AS $fn$
  SELECT string_to_array(
    coalesce(nullif(current_setting('vdb.source_priority', true), ''),
             'nvd,cvelistv5,redhat,suse,ubuntu,debian,ghsa,microsoft'), ',');
$fn$;

-- cve_composite(cve): one JSONB with the priority-resolved description/cvss/cwes + single-source
-- epss/kev/ssvc. cwes: highest-priority origin with REAL catalog CWEs (NVD placeholders drop via
-- the inner join). cvss: newest version first, then source priority.
CREATE OR REPLACE FUNCTION cve_composite(c cve) RETURNS jsonb
LANGUAGE sql STABLE AS $fn$
SELECT jsonb_build_object(
  'description', (
    SELECT jsonb_build_object('value', d.value, 'origin', d.origin, 'source', d.source)
    FROM cve_desc d
    WHERE d.cve_id = c.cve_id AND d.lang = 'en' AND coalesce(d.value,'') <> ''
    ORDER BY array_position(vdb_source_priority(), d.origin) NULLS LAST
    LIMIT 1),
  'cvss', (
    SELECT jsonb_build_object('version', v.version, 'base_score', v.base_score,
                              'severity', v.severity, 'vector', v.vector,
                              'origin', v.origin, 'source', v.source)
    FROM cve_cvss v
    WHERE v.cve_id = c.cve_id
    ORDER BY array_position(ARRAY['4.0','3.1','3.0','2.0']::text[], v.version) NULLS LAST,
             array_position(vdb_source_priority(), v.origin) NULLS LAST
    LIMIT 1),
  'cwes', (
    SELECT jsonb_agg(DISTINCT jsonb_build_object(
             'cwe_id', cw.cwe_id, 'origin', cw.origin, 'source', cw.source,
             'name', cat.name, 'abstraction', cat.abstraction,
             'description', cat.description, 'extended_description', cat.extended_description,
             'likelihood_of_exploit', cat.likelihood_of_exploit,
             'common_consequences', cat.common_consequences,
             'potential_mitigations', cat.potential_mitigations,
             'modes_of_introduction', cat.modes_of_introduction,
             'detection_methods', cat.detection_methods,
             'related_attack_patterns', cat.related_attack_patterns,
             'related_weaknesses', cat.related_weaknesses))
    FROM cve_cwe cw
    JOIN cwe cat ON cat.cwe_id = cw.cwe_id
    WHERE cw.cve_id = c.cve_id
      AND cw.origin = (
          SELECT cw2.origin FROM cve_cwe cw2
          JOIN cwe cat2 ON cat2.cwe_id = cw2.cwe_id
          WHERE cw2.cve_id = c.cve_id
          ORDER BY array_position(vdb_source_priority(), cw2.origin) NULLS LAST
          LIMIT 1)),
  'epss', (SELECT jsonb_build_object('score', e.score, 'percentile', e.percentile, 'date', e.date)
           FROM epss e WHERE e.cve_id = c.cve_id),
  'kev',  (SELECT jsonb_build_object('date_added', k.date_added, 'due_date', k.due_date,
                                     'known_ransomware', k.known_ransomware, 'required_action', k.required_action,
                                     'vendor_project', k.vendor_project, 'product', k.product,
                                     'vulnerability_name', k.vulnerability_name, 'short_description', k.short_description)
           FROM kev k WHERE k.cve_id = c.cve_id),
  'ssvc', (SELECT jsonb_build_object('exploitation', s.exploitation, 'automatable', s.automatable,
                                     'technical_impact', s.technical_impact)
           FROM ssvc s WHERE s.cve_id = c.cve_id)
);
$fn$;

-- cve_history(cve): a virtual timeline from the timestamps we already store (no stored change-log).
-- Shows WHEN things happened, not WHAT a value changed to. epss.date excluded (daily → noise).
CREATE OR REPLACE FUNCTION cve_history(c cve) RETURNS jsonb
LANGUAGE sql STABLE AS $fn$
  WITH ev AS (
    SELECT c.first_seen AS ts, 'first_seen' AS event, 'vdb' AS source, NULL::text AS ref
    UNION ALL SELECT r.date_reserved,  'cve_reserved',  'cve', NULL FROM cve_record r WHERE r.cve_id = c.cve_id
    UNION ALL SELECT r.date_published, 'cve_published', 'cve', NULL FROM cve_record r WHERE r.cve_id = c.cve_id
    UNION ALL SELECT r.date_updated,   'cve_updated',   'cve', NULL FROM cve_record r WHERE r.cve_id = c.cve_id
    UNION ALL SELECT r.synced_at,      'record_synced', 'vdb', NULL FROM cve_record r WHERE r.cve_id = c.cve_id
    UNION ALL SELECT k.date_added::timestamptz, 'kev_added', 'cisa', NULL FROM kev k WHERE k.cve_id = c.cve_id
    UNION ALL SELECT k.due_date::timestamptz,   'kev_due',   'cisa', NULL FROM kev k WHERE k.cve_id = c.cve_id
    UNION ALL SELECT a.published, 'advisory_published', a.source, a.advisory_id
        FROM advisory_cve ac JOIN advisory a ON a.source = ac.source AND a.advisory_id = ac.advisory_id
        WHERE ac.cve_id = c.cve_id
    UNION ALL SELECT a.modified, 'advisory_updated', a.source, a.advisory_id
        FROM advisory_cve ac JOIN advisory a ON a.source = ac.source AND a.advisory_id = ac.advisory_id
        WHERE ac.cve_id = c.cve_id
  )
  SELECT jsonb_agg(jsonb_build_object('date', ts, 'event', event, 'source', source, 'ref', ref) ORDER BY ts)
  FROM ev WHERE ts IS NOT NULL;
$fn$;

-- cve_history_short(cve): the same timeline WITHOUT the advisory_* events — for heavily-advisoried
-- CVEs (Log4Shell has dozens) this keeps just the core milestones. Filters cve_history, so the
-- event list stays defined in one place.
CREATE OR REPLACE FUNCTION cve_history_short(c cve) RETURNS jsonb
LANGUAGE sql STABLE AS $fn$
  SELECT jsonb_agg(e ORDER BY e->>'date')
  FROM jsonb_array_elements(coalesce(cve_history(c), '[]'::jsonb)) e
  WHERE e->>'event' NOT IN ('advisory_published', 'advisory_updated');
$fn$;

-- ── asynchronous bulk match jobs (ingest/match_jobs.py) ──────────────────────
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

-- ── stored /match answers (ingest/match_cache.py) ───────────────────────────
-- One row per component the callers ask for. Served while data_version is the current one, computed
-- again by `vdb match-warm` after the daily import. result is TEXT, not JSONB: the answer goes out
-- exactly as it was computed, key order included.
-- status = 'unknown' is the list of what the VDB cannot assess yet; reason says why, vendor who built
-- the package when it is not the distribution's own (a source to connect, or a name to map).
CREATE TABLE IF NOT EXISTS match_result (
    key          TEXT PRIMARY KEY,                     -- sha1(identifier NUL version)
    component    TEXT NOT NULL,                        -- the component as sent (JSON), to compute it again
    data_version TEXT NOT NULL,
    result       TEXT NOT NULL,                        -- the result row of /match (JSON)
    computed_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_asked   DATE NOT NULL DEFAULT current_date,
    status       TEXT,                                 -- vulnerable | compliant | unknown
    reason       TEXT,                                 -- why unknown, e.g. third_party_build
    package      TEXT,                                 -- name as the host reports it (cpe: vendor:product)
    vendor       TEXT                                  -- builder of a package that is not the distribution's own
);
CREATE INDEX IF NOT EXISTS idx_match_result_unknown ON match_result (vendor, package) WHERE status = 'unknown';
-- counts the changes made through the API (/add-cve, /lve, /curation); part of the data version
CREATE TABLE IF NOT EXISTS match_epoch (
    id  INTEGER PRIMARY KEY CHECK (id = 1),
    n   BIGINT NOT NULL
);

-- ── CVE watcher (ingest/watch.py, GET /watch) ───────────────────────────────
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
