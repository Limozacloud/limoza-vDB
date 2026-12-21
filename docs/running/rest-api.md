# REST API

A plain HTTP API for **batch** callers — a scanner or pipeline (e.g. Windmill) that posts
many components at once and gets matches back, with **no LLM and no per-call token cost**. It runs the same matcher core as
[`vdb match`](cli.md#match), served by the `api` container (`vdb api`).

Auth: a Bearer HS256 JWT — the same token [`vdb create-token`](cli.md#create-token) mints —
verified locally (no external call). `/match` accepts any valid token; `/lve` requires the
`lve_writer` role, `/curation` the `curation_writer` role, `/overlay` the `overlay_writer` role and `/add-cve` the `cve_writer` role.

## Endpoints

### `POST /add-cve` — role `cve_writer`
Loads brand-new CVEs now instead of waiting for `vdb daily` (the same as [`vdb add-cve`](cli.md)): the CVE
record from the CVE Services API and the CNA-supplied CPE ranges as `cvelistv5` affected rows. NVD
configurations and vendor advisories still arrive with the daily run. Mint the token with
`vdb create-token --role cve_writer`.

```json
{ "cve_ids": ["CVE-2026-123958"] }
```
→
```json
{ "results": [ { "cve_id": "CVE-2026-123958", "state": "PUBLISHED", "records": 1, "affected": 1 } ], "failed": 0 }
```
A CVE that fails (e.g. not published yet) comes back as `{ "cve_id": …, "error": … }`; the others are still loaded.

### `GET /healthz`
Liveness check → `ok`.

### `POST /match` — any valid token
Bulk version-check. Identical components are de-duplicated, so a scan with tens of
thousands of components is a single request. Matches include custom
[LVEs](../affected-versions.md#lve-custom-entries).

```json
{ "host": {
    "windows_product": "windows_server_2022",
    "windows_edition_id": "ServerStandard",
    "windows_installation_type": "Server",
    "architecture": "x64"
  },
  "components": [
  { "cpe": "cpe:2.3:o:microsoft:windows_server_2012:6.3.9600.20000:r2:*:*:*:*:*:*" },
  { "purl": "pkg:rpm/redhat/openssl@1.0.1e-30.el6_6.1", "release": "el6" },
  { "purl": "pkg:pypi/django@2.0" }
] }
```
→
```json
{ "total": 3, "vulnerable": 2, "compliant": 1, "unknown": 0,
  "results": [
    { "component": "…", "version": "…", "status": "vulnerable",
      "remediation": { "fixed": "3.0.21", "fix_kb": null, "cve": "CVE-2026-7383", "closes": 24, "unfixed": 0 },
      "cves": [ { "id": "CVE-…", "fixed": "…", "fix_kb": "KB5043050", "status": "fixed", "sources": ["microsoft"] } ] }
  ] }
```
Each component carries a `purl` and/or `cpe` with the version in it, and (for OS packages) a `release`.
A separate `version` field is not used for matching; the result echoes it back unchanged.
Windows scans may supply one top-level `host` object and component `metadata` from Glance 0.9.1.
The matcher treats a real ecosystem purl as authoritative and does not retry it through an
arbitrary supplied CPE when it has no affected-version result: an empty result can mean the
component is known and compliant. A generic or absent purl uses the supplied CPE directly.
Reviewed compatibility aliases may map specific legacy identities to their canonical CPE after
the primary match finds nothing. `component` is the identity the matcher **resolved** (a purl or
a cpe — a generic purl loses to a real ecosystem purl or a cpe). `status` is `vulnerable` |
`compliant` | `unknown` (the
component couldn't be parsed/compared). An rpm purl with a `vendor` qualifier is a third-party
build (Remi, EPEL, MySQL community, PGDG, …; glance adds the qualifier only to those). Distro
advisories never describe such a build, so it is not matched against them and comes back
`unknown` with `"reason": "third_party_build"`. Its upstream identity (e.g.
`cpe:2.3:a:php:php:8.4.24`) arrives as a separate component and is matched normally. For an applicable Microsoft CPE finding, `fix_kb`
carries the source MSRC article. This is not necessarily the package Windows Update
offers: cumulative and umbrella updates can use another KB. When product/platform/channel context
is incomplete, `selection` is `ambiguous`, `fix_kb` is null, and `candidates` retains
the source evidence.

### Temporary legacy identity aliases

Until the next Glance release refreshes host inventory, `/match` also has a narrow compatibility
fallback for components that are **already present in the request** but have an older generic
PURL/name and no primary match. It never discovers a file or creates a host component.

| Existing identity | Temporary canonical identity |
| --- | --- |
| `pkg:maven/log4j/log4j@<version>` or matching `log4j-<version>.jar` name | Apache Log4j |
| `pkg:generic/curl@<version>` or `curl.exe` | haxx curl |
| `pkg:generic/odbc-driver-sql-server@<version>` or `msodbcsql17.dll`/`msodbcsql18.dll` | Microsoft ODBC Driver for SQL Server |
| `pkg:generic/oledb-driver-sql-server@<version>` or `msoledbsql.dll` | Microsoft OLE DB Driver for SQL Server |
| `pkg:npm/@next/env@<version>` | `pkg:npm/next@<version>` (the env loader versions in lockstep with Next.js, which carries the advisories) |

The response identifies a successful fallback in `identity_source`; values beginning with
`legacy_` are temporary compatibility mappings. They are retired after the matching Glance
release has produced canonical inventory identities across refreshed hosts.

For non-SQL components, `remediation` (present on vulnerable components) is the **single highest
fix** that closes the component's fixable CVEs — "upgrade to X → done":

| Field | Meaning |
|-------|---------|
| `fixed` | the version to upgrade to (the max fix across all the component's CVEs) |
| `fix_kb` | source MSRC KB that establishes the fixed state, or `null` when ambiguous |
| `selection` | `applicable` or `ambiguous` for context-sensitive Microsoft products |
| `cve` | the CVE that demands this highest version |
| `closes` | how many of the component's CVEs this upgrade closes |
| `unfixed` | CVEs with **no** fix available — an upgrade can't close these (so "closes" never over-promises) |

Example: a Windows host can return `{ "fixed": "10.0.20348.5256", "fix_kb": "KB5094128", "selection": "applicable", "closes": 2148, "unfixed": 0 }`.
Use Windows Update to select the currently applicable install package. `null` on compliant
components.

#### SQL Server GDR/CU tracks

SQL Server 2019 has verified parallel GDR (`15.0.2xxx` / `2019.150.2xxx`) and CU
(`15.0.4xxx` / `2019.150.4xxx`) servicing tracks. The requested or inferred track participates
in the vulnerability verdict itself: a CU host is not cleared merely because it exceeds a lower
GDR build. A caller may pass `"servicing_track": "gdr"` or `"cu"` on a SQL Server 2019
component. For a known non-RTM 2019 build, its inferred track takes precedence over a conflicting
request; a request selects the policy only when the 2019 build itself is ambiguous (RTM).
The remediation then exposes the selected track at the top level and both alternatives under
`by_track`:

```json
{
  "cpe": "cpe:2.3:a:microsoft:sql_server:15.0.2000.5:*:*:*:*:*:*:*",
  "servicing_track": "gdr"
}
```

```json
{
  "remediation": {
    "fixed": "2019.150.2180.2",
    "fix_kb": "KB5102336",
    "track": "gdr",
    "selection": "requested",
    "closes": 153,
    "unfixed": 1,
    "by_track": {
      "gdr": { "fixed": "2019.150.2180.2", "track": "gdr", "closes": 153, "unfixed": 1 },
      "cu": { "fixed": "15.0.4316.3", "track": "cu", "closes": 1, "unfixed": 153 }
    }
  }
}
```

RTM `15.0.2000.5` has not yet selected a servicing track. If no `servicing_track` is supplied,
the top-level remediation is intentionally `null`/`ambiguous` while `by_track` presents the two
separate paths. A CVE lacking a verified fix on a requested track is counted in that track's
`unfixed` value; the API does not assert cross-track equivalence without data for it. Other SQL
Server editions preserve parallel candidates in a vulnerable result but return an ambiguous
top-level remediation until vDB has a verified build-to-track classifier. Their vulnerability
verdict retains the historical parallel-fix behavior rather than applying unverified GDR/CU
classification rules.

#### SQL Server GDR/CU tracks

SQL Server 2019 has verified parallel GDR (`15.0.2xxx` / `2019.150.2xxx`) and CU
(`15.0.4xxx` / `2019.150.4xxx`) servicing tracks. The requested or inferred track participates
in the vulnerability verdict itself: a CU host is not cleared merely because it exceeds a lower
GDR build. A caller may pass `"servicing_track": "gdr"` or `"cu"` on a SQL Server 2019
component. For a known non-RTM 2019 build, its inferred track takes precedence over a conflicting
request; a request selects the policy only when the 2019 build itself is ambiguous (RTM).
The remediation then exposes the selected track at the top level and both alternatives under
`by_track`:

```json
{
  "cpe": "cpe:2.3:a:microsoft:sql_server:15.0.2000.5:*:*:*:*:*:*:*",
  "servicing_track": "gdr"
}
```

```json
{
  "remediation": {
    "fixed": "2019.150.2180.2",
    "fix_kb": "KB5102336",
    "track": "gdr",
    "selection": "requested",
    "closes": 153,
    "unfixed": 1,
    "by_track": {
      "gdr": { "fixed": "2019.150.2180.2", "track": "gdr", "closes": 153, "unfixed": 1 },
      "cu": { "fixed": "15.0.4316.3", "track": "cu", "closes": 1, "unfixed": 153 }
    }
  }
}
```

RTM `15.0.2000.5` has not yet selected a servicing track. If no `servicing_track` is supplied,
the top-level remediation is intentionally `null`/`ambiguous` while `by_track` presents the two
separate paths. A CVE lacking a verified fix on a requested track is counted in that track's
`unfixed` value; the API does not assert cross-track equivalence without data for it. Other SQL
Server editions preserve parallel candidates in a vulnerable result but return an ambiguous
top-level remediation until vDB has a verified build-to-track classifier. Their vulnerability
verdict retains the historical parallel-fix behavior rather than applying unverified GDR/CU
classification rules.

#### RHEL minor scoping — `MATCH_RHEL_ASSUME_LATEST_MINOR`

A RHEL-family host (redhat/oracle/alma/rocky/centos) is by default scoped to the minor line(s)
it reports — its own package dist tag plus the OS minor from `distro=` (for example a host on
`iwl100-firmware-…-69.el7` with `distro=redhat-7.6` is matched against `el7` + `el7_6`). This is
correct for an **EUS-pinned** host, which cannot move off its minor, but it caps the remediation
at that minor's line and so omits a later z-stream fix on a higher minor (e.g. `-84.el7_9`).

Set the environment variable `MATCH_RHEL_ASSUME_LATEST_MINOR=true` (on the service that runs the
matcher — `api` for `/match`) to instead match every minor line of the host's major
(`elN` + all `elN_M`). This treats the host as a normal, non-EUS system that `yum update` floats
to the latest minor, so it is offered the **latest** z-stream fix — matching how vendor scanners
(e.g. Tenable) report. It is a **fleet-wide** switch: with it on, a genuinely EUS-pinned host is
offered a higher-minor build it cannot install, so enable it only when the fleet is not EUS-pinned.
The switch is RHEL-family only — SUSE service-pack codestreams and Debian/Ubuntu releases (which do
not float to a newer line) are never affected. Default off preserves the strict per-minor scoping.

A single request can override the default for all its components with a boolean in the top-level
`host` object: `{ "host": { "rhel_assume_latest_minor": false }, "components": [ … ] }` keeps the
hosts of that request on their own minor line even when the service runs with the switch on, and
`true` does the opposite. Any other value is ignored and the service default applies. Requests that
carry a `host` object are computed and not served from or written to the shared result cache.

### `POST /lve` — role `lve_writer`
Create a custom vulnerability entry ([LVE](../affected-versions.md#lve-custom-entries)).
A read-only token gets `403`.
```json
{ "product": "cpe:2.3:a:notepad-plus-plus:notepad++:*:*:*:*:*:*:*:*", "title": "Notepad++ < 8.7.4 RCE", "fixed": "8.7.4" }
```
→ `201 { "created": true, "id": "LVE-2026-0001", … }`. The new entry is matched immediately
(by this API and `vdb match`). Identify the product with a CPE 2.3 string or an
ecosystem/distro purl (rpm/deb/apk/pypi/npm/gem/golang/maven/cargo) — generic purls
(`pkg:generic/…`) are rejected, since they never match a scanned component.

### `POST /curation` — role `curation_writer`
Create a curation rule — a human correction/suppression applied at match time on top of the
synced data (the raw [affected](../affected-versions.md) rows stay intact). A rule targets a
`cve_id` and, via its optional selector (`coord`/`ecosystem`/`package`/`cpe23`/`release`/`source`),
a subset of that CVE's rows; `reason` is required, `created_by`/`expires_at` optional.
```json
{ "cve_id": "CVE-2026-48930", "action": "suppress",
  "source": "nvd", "cpe23": "cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*",
  "reason": "NVD enumeration incomplete; the nodejs range is authoritative", "created_by": "henrik" }
```
→ `201 { "created": true, "id": 7, … }`. `action` is `suppress` (drop the matched rows),
`set_status` (force a status → matcher skips it, but it stays visible with the reason), or
`set_fixed` (correct `fixed`/`introduced`/`last_affected`). A read-only token gets `403`.

### `GET /curation` — any valid token
List all curation rules.

### CVE overlay — `POST /overlay[/approve|/reject|/withdraw|/apply]` (role `overlay_writer`), `GET /overlay[/CVE-…]` (any valid token)
Some CVE records name a product only by vendor and product, or write the versions as free text, so the CVE ends up
with no `affected` row in the CPE lane and no scanner finding can match it. An *overlay* is a JSON file per CVE that adds
the missing rows. The files live in `$OVERLAY_DIR` (default `/data/overlays`, a host directory mounted into `api` and
`ingest` by the compose files, `./overlays`), so they survive the containers and can be copied to another server:

| Directory | Content |
|---|---|
| `drafts/CVE-….<revision>.json` | what a model (or a person) proposed. Never read by the daily run. |
| `approved/CVE-….json` | the active revision. The `overlay` extractor turns every file here into `affected` rows (source `overlay`) on each `vdb affected` run. |
| `history/CVE-….<time>.json` | approved revisions that were replaced or withdrawn. |

Typical flow: the model runs once, on the test server; the approved file is copied to `approved/` of the production server
(no model access needed there) and picked up by the next daily run, or at once with `POST /overlay/apply`.

- `POST /overlay {"cve_id", "force"}` — first checks what the database holds for the CVE. When it already has CPE-lane
  rows the answer is `complete` and no model is built or asked. Otherwise a model (`OVERLAY_AI=vertex` with `VERTEX_PROJECT`,
  `GOOGLE_APPLICATION_CREDENTIALS`, `OVERLAY_AI_MODEL`; or `OVERLAY_AI=anthropic`) gets the CVE record, the existing rows, the
  NVD CPE candidates and the text of the pages the record links (https, public addresses only, bound to the checked address,
  no redirects). Its answer becomes a new **draft** revision only if every CPE exists in the NVD dictionary and is a
  candidate of the CVE's named products, the ranges are ordered, every row cites quotes (indices into `evidence`) that
  stand verbatim in the page they name, and the upper bound of each row appears literally in its quotes. A draft never
  changes the approved revision.
- `POST /overlay/approve {"cve_id", "revision", "sha256"}` — makes that draft the active overlay, only when `sha256` is the
  fingerprint of the draft that was reviewed. The previous approved revision goes to `history/`.
- `POST /overlay/reject {"cve_id", "revision"}` — marks a draft rejected; the approved revision stays.
- `POST /overlay/withdraw {"cve_id"}` — takes the approved overlay out of use (file to `history/`, rows removed).
- `POST /overlay/apply {"cve_id"}` — re-reads `approved/` for the CVE, e.g. after a file was copied there by hand.
- `GET /overlay` lists CVEs with their approved revision and latest draft; `GET /overlay/CVE-…` returns both in full.

A file in `approved/` that is not a valid approved document for its own CVE id, or whose fingerprint does not match its
content, is skipped with a message and never stops the daily run.

### `POST /lve` and `POST /curation` can also run over [GraphQL](graphql.md)
via `insert_lve_one` / `insert_curation_one` with the same role — the REST endpoints and the
GraphQL mutations are two front doors to the same gated inserts.

### `GET /watch` — any valid token
New CVEs worth a look, collected by the `watcher` service (`vdb watch --loop`, hourly). It reads the hourly delta releases of CVE.org on its own,
so it does not depend on the daily ingest, and keeps CVEs with a CVSS base score of at least 9.0 or on the CISA KEV list; software that does not
run on a server operating system is left out. A CVE without a score is `pending` until one arrives (14 days at most).

`GET /watch` returns everything open; `GET /watch?since=<ISO time>` only what changed since then, including `skipped` ones (drop them).
Pass the `as_of` of the answer as the next `since`.
```json
{ "as_of": "2026-12-10T14:00:00+00:00", "last_run": "2026-12-10T13:41:07+00:00",
  "cves": [ { "cve_id": "CVE-2026-1000", "title": "…", "description": "…", "score": 9.8, "kev": false, "rule": "CVSS >= 9",
              "status": "candidate", "published": "…", "first_seen": "…", "updated_at": "…", "in_vdb": false } ] }
```
Settings of the watcher (environment): `WATCH_CRITICAL_CVSS`, `WATCH_MAX_AGE_DAYS` (7), `WATCH_LOOKBACK_HOURS` (96), `WATCH_PENDING_DAYS` (14),
`WATCH_INTERVAL_MINUTES` (60).

## Run it
The `api` service ships in both compose files (`vdb api`; port 8770, behind Traefik in
production at `vdb-api.limoza.cloud`):
```bash
docker compose up -d api
```
