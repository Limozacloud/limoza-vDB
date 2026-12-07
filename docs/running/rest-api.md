# REST API

A plain HTTP API for **batch** callers — a scanner or pipeline (e.g. Windmill) that posts
many components at once and gets matches back, with **no LLM and no per-call token cost**
(unlike the [MCP tools](mcp.md), which a model drives). It runs the same matcher core as
[`vdb match`](cli.md#match), served by the `api` container (`vdb api`).

Auth: a Bearer HS256 JWT — the same token [`vdb create-token`](cli.md#create-token) mints —
verified locally (no external call). `/match` accepts any valid token; `/lve` requires the
`lve_writer` role and `/curation` the `curation_writer` role.

## Endpoints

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
  { "cpe": "cpe:2.3:o:microsoft:windows_server_2012:6.3.9600.20000:r2:*:*:*:*:*:*", "version": "6.3.9600.20000" },
  { "purl": "pkg:rpm/redhat/openssl", "version": "1.0.1e-30.el6_6.1", "release": "el6" },
  { "purl": "pkg:pypi/django", "version": "2.0" }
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
Each component carries a `purl` and/or `cpe`, a `version`, and (for OS packages) a `release`.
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

### Vendor evidence (`evidence_cves`)

`compliant` alone cannot distinguish "the host meets the vendor's fix" from "vDB holds no
vendor record for this package/release". A caller that needs the difference (e.g. a report that
must not clear a row without proof) adds an optional top-level `evidence_cves` list (at most 25
CVE ids; an invalid id or a longer list → `400`):

```json
{ "evidence_cves": ["CVE-2026-111497"],
  "components": [ { "purl": "pkg:rpm/ol/brotli@1.0.6-5.el8_10?arch=x86_64&distro=ol-8.10" } ] }
```
→
```json
{ "component": "pkg:rpm/ol/brotli@1.0.6-5.el8_10?arch=x86_64&distro=ol-8.10",
  "version": "", "status": "compliant", "remediation": null, "cves": [], "identity_source": "primary",
  "canonical_component": "pkg:rpm/oracle/brotli@1.0.6-5.el8_10?arch=x86_64&distro=ol-8.10",
  "evidence": [ { "id": "CVE-2026-111497", "verdict": "fixed",
    "records": [ { "affected_id": 4729594829, "source": "oracle", "package": "brotli",
                   "package_match": "binary", "release": "el8_10", "status": "fixed",
                   "fixed": "1.0.6-5.el8_10", "outcome": "meets_fix" } ] } ] }
```

Without `evidence_cves` the response is unchanged. With it, every result carries one `evidence`
entry per requested CVE, in request order. The records come from exactly the `affected` rows the
verdict used: after vendor/release scoping, the fips/ksplice/module/kernel/SUSE guards,
[curations](../affected-versions.md#curation-match-time-overrides) and VEX overrides. They
are never looser than the match itself, but they can be stricter. Two matcher shortcuts hide an open
vendor "affected" row:

- a package-level `not_affected` statement overrides it;
- on SUSE, a met fix on another support lane supersedes it.

Evidence accepts either shortcut only when it rests on an in-scope row that no curation discarded:
a statement for the host's own module stream or SUSE service pack, or a fix the host meets.
Otherwise the hidden row is reported as `unproven_override` and the CVE as `inconclusive`, even
though `status` stays `compliant`. `affected_id` is the `affected.id` of the row (look it up via
[GraphQL](graphql.md) for the full record), and `package_match` says whether the row is keyed by
the `binary` package or the `source` package fallback (`upstream=`, typical for deb).

| `verdict` | Meaning |
|-----------|---------|
| `vulnerable` | the CVE is a finding (it is also in `cves`) |
| `fixed` | the installed version meets an in-scope vendor fix |
| `not_affected` | an in-scope vendor statement says not affected (or the version is outside the affected range) |
| `wont_fix` | the vendor acknowledges it but ships no fix (`wont_fix`, Red Hat "Fix deferred") |
| `suppressed` | a curation rule suppressed the vendor rows |
| `inconclusive` | one of: only under-investigation/unknown rows; a fix that could not be compared; a SUSE `not_affected` for another service pack; an `unproven_override` (see above) |
| `no_record` | no in-scope vendor record — a coverage gap, **not** proof of compliance |
| `unsupported` | the identity cannot supply evidence; `reason` distinguishes an unsupported product, an invalid or conflicting observation, an alias, a third-party build, or an error |

**Generic PURLs and observed CPEs.** Supply the actual CPE from the same installation, not one
constructed from the package name. The result echoes `observed_purl` and `observed_cpe` for this
route. Only these identities currently provide CPE range evidence:

| Observed identity | Required vendor evidence |
|---|---|
| `google:brotli` application CPE, alone or with `pkg:generic/brotli` at the same version | A simple NVD range for the Google implementation with an explicit inclusive lower bound. Conditional configurations and ranges from other streams cannot certify a fix. |
| `pkg:generic/dotnet` and a matching `microsoft:.net` application CPE | MSRC's original product ID, the installed release stream and platform, and a corroborated vendor range. For Brotli, [Microsoft's runtime advisory](https://github.com/dotnet/announcements/issues/494) supplies the bounds for 8.0, 9.0, 10.0 and the named .NET 11 runtime packages. |

If the observed CPE lacks context, send `installation_context` **on that component**, for example:

```json
{"evidence_cves":["CVE-2026-111497"],"components":[{
  "purl":"pkg:generic/dotnet@3.1.32", "version":"3.1.32",
  "cpe":"cpe:2.3:a:microsoft:.net:3.1.32:*:*:*:*:*:*:3.0.0",
  "installation_context":{"platform":"windows","architecture":"x64",
                          "windows_product":"windows_server_2019","windows_installation_type":"server"}
}]}
```

`platform` accepts `windows`, `linux` or `macos`; `windows_product` and
`windows_installation_type` are optional Windows constraints. Send only current installation
observations. The API echoes this context without rewriting the CPE, rejects contradictory fields,
and does not fill evidence gaps from the request-level `host`. Glance's `3.0.0` family token is
valid for `3.1.32`; only the installed version selects the `3.1` vendor stream.

For .NET 11, exact NuGet package identities distinguish the ordinary runtime and Mono
(`>= 11.0.0-preview.1`) from the listed NativeAOT packages and `Microsoft.DotNet.ILCompiler`
(`>= 11.0.0-preview.1.26104.118`). Both intervals end **before** `11.0.0-rc.3.26522.148`.
The shared-runtime CPE path additionally requires a listed platform and installation architecture.
MSRC's `11.0.100-rc.3.26522.148` build is retained as provenance, **not** used as the runtime threshold.
In Microsoft NuGet evidence, `introduced`, `fixed` and `last_affected` are the boundaries used
for the verdict after curation. `vendor_range` preserves the same three fields as originally
stored; `source_data` describes the vendor advisory, not the local override.

A `.net` CPE alone cannot distinguish the runtime from the desktop runtime. Framework, desktop,
SDK, targeting packs and embedded host products do not inherit runtime verdicts. For example, an
observed .NET 6.0 installation with only a .NET 8.0 record for the requested CVE has `no_record`,
not `fixed`. Missing vendor bounds, unverified applicability or a conflict with the finding leave
the evidence `inconclusive`; inspect each record's `outcome`. A `suppressed` or `wont_fix` verdict
is not a fix. An older API's missing `evidence` field is not a verdict either.

On deployment, rebuild the Microsoft and NVD affected records (`vdb affected microsoft nvd`) to
populate the source metadata. No schema migration is required. `affected_id` belongs to the
queried instance and rebuild; do not reuse evidence across instances or snapshots. The API does
not verify inventory freshness or installation paths; the caller must still check both.

`canonical_component` rewrites a reviewed inventory namespace to the one vDB stores the vendor's
rows under (version and qualifiers unchanged), so a consumer can join `affected.purl` without
its own alias table:

| Inventory namespace / `distro=` ID | vDB namespace |
|---|---|
| `ol`, `oraclelinux`, `oracle-linux`, `oracle_linux`, `oel` | `oracle` |
| `sles`, `sled`, `sles_sap`, `opensuse`, `opensuse-leap`, `opensuse-tumbleweed` | `suse` |

Other namespaces (`redhat`, `rocky`, `almalinux`, deb, ecosystems) and CPEs are returned unchanged.
The matcher uses the same alias map (`ingest/match/vendor_alias.py`) to scope an rpm host to its
vendor's rows. For example, an `ol-8.10` host matches Oracle + Red Hat rows on `el8`/`el8_10`.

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
  "version": "2019.150.2000.5",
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
  "version": "2019.150.2000.5",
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

### `POST /lve` — role `lve_writer`
Create a custom vulnerability entry ([LVE](../affected-versions.md#lve-custom-entries)).
A read-only token gets `403`.
```json
{ "product": "cpe:2.3:a:notepad-plus-plus:notepad++:*:*:*:*:*:*:*:*", "title": "Notepad++ < 8.7.4 RCE", "fixed": "8.7.4" }
```
→ `201 { "created": true, "id": "LVE-2026-0001", … }`. The new entry is matched immediately
(by this API, `vdb match`, and the MCP tools). Identify the product with a CPE 2.3 string or an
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

### `POST /lve` and `POST /curation` can also run over [GraphQL](graphql.md)
via `insert_lve_one` / `insert_curation_one` with the same role — the REST endpoints and the
GraphQL mutations are two front doors to the same gated inserts.

## Run it
The `api` service ships in both compose files (`vdb api`; port 8770, behind Traefik in
production at `vdb-api.limoza.cloud`):
```bash
docker compose up -d api
```

## REST vs MCP — same data, different caller

| | REST (`/match`, `/lve`, `/curation`) | MCP (`match_bulk`, …) |
|--|--|--|
| Caller | a scanner / pipeline (curl, Windmill) | an LLM agent (Claude, …) |
| Cost | none — direct DB lookup | model tokens per call |
| Best for | large batches (10k+ components) | interactive, conversational checks |
| Writes | yes — LVE + curation (role-gated) | no — read-only |

Both share the matcher core and see the same data (including LVEs and curations). All writes
(LVEs, curations) go through REST (or the equivalent GraphQL mutations); the MCP server is
read-only.
