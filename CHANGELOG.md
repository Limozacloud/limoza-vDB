# Changelog

## [1.1.0](https://github.com/Limozacloud/limoza-vDB/compare/v1.0.2...v1.1.0) (2026-12-18)


### Features

* **affected:** maintained fallback CPEs for CNA records that name a product without a CPE ([#101](https://github.com/Limozacloud/limoza-vDB/issues/101)) ([80c2452](https://github.com/Limozacloud/limoza-vDB/commit/80c2452ba6de1578b23fd4527a85d9c42bd2d183))
* **match:** per-request RHEL minor scoping, keep a CVE open when only a higher minor has a fix ([#99](https://github.com/Limozacloud/limoza-vDB/issues/99)) ([ea88b51](https://github.com/Limozacloud/limoza-vDB/commit/ea88b51a2881718b418bdf5ce60a1e617c03339a))
* **oracle:** ingest Oracle patch update advisories, centralize name mappings ([#95](https://github.com/Limozacloud/limoza-vDB/issues/95)) ([2e7afd5](https://github.com/Limozacloud/limoza-vDB/commit/2e7afd520f5ba1edec1ecf668758f43825d065ab))


### Bug Fixes

* **match:** decode purl qualifier values so the module-stream guard runs ([#100](https://github.com/Limozacloud/limoza-vDB/issues/100)) ([46d81c2](https://github.com/Limozacloud/limoza-vDB/commit/46d81c279631fc7f82d2f39f4619da6405ef7908))
* **match:** take the version from the purl / cpe, ignore the version field ([#98](https://github.com/Limozacloud/limoza-vDB/issues/98)) ([6d8cef1](https://github.com/Limozacloud/limoza-vDB/commit/6d8cef1682ad2423b90f93210da1df49b63380eb))
* **sync:** recover from interrupted updates and broken downloads ([#96](https://github.com/Limozacloud/limoza-vDB/issues/96)) ([368c8c8](https://github.com/Limozacloud/limoza-vDB/commit/368c8c842b67147a23f11cab0466363665163ec2))

## [1.0.2](https://github.com/Limozacloud/limoza-vDB/compare/v1.0.1...v1.0.2) (2026-12-15)


### Bug Fixes

* **match:** one stored answer per component ([#93](https://github.com/Limozacloud/limoza-vDB/issues/93)) ([9f9eb43](https://github.com/Limozacloud/limoza-vDB/commit/9f9eb437bcc3bdcb9098609c789390cc3813ab24))

## [1.0.1](https://github.com/Limozacloud/limoza-vDB/compare/v1.0.0...v1.0.1) (2026-12-15)


### Bug Fixes

* **match:** remediation failed for purl hits ([#91](https://github.com/Limozacloud/limoza-vDB/issues/91)) ([1e033da](https://github.com/Limozacloud/limoza-vDB/commit/1e033daedec21985809530fe0e2e1e699b197bc1))

## [1.0.0](https://github.com/Limozacloud/limoza-vDB/compare/v0.5.0...v1.0.0) (2026-12-15)


### ⚠ BREAKING CHANGES

* bring main up to the state of the test deployment ([#88](https://github.com/Limozacloud/limoza-vDB/issues/88))

### Features

* bring main up to the state of the test deployment ([#88](https://github.com/Limozacloud/limoza-vDB/issues/88)) ([5142aeb](https://github.com/Limozacloud/limoza-vDB/commit/5142aeb9fdb781247fdc7af13518f0eed73791dc))


### Bug Fixes

* do not match third-party rpm builds against distro advisories ([#73](https://github.com/Limozacloud/limoza-vDB/issues/73)) ([0bfe93c](https://github.com/Limozacloud/limoza-vDB/commit/0bfe93ca3a09eae59cae10693884233c900ac16f))
* Oracle Java CPU rows mean "this release and every earlier one" ([#76](https://github.com/Limozacloud/limoza-vDB/issues/76)) ([a97c38f](https://github.com/Limozacloud/limoza-vDB/commit/a97c38f5576a267ba0ecf994e7d1ad5367cc1a85))
* split MSRC FixedBuild lists on every separator MSRC uses ([#74](https://github.com/Limozacloud/limoza-vDB/issues/74)) ([6061791](https://github.com/Limozacloud/limoza-vDB/commit/6061791dfac6b525cb2de0218a8df76360048ac0))
* store MSRC .NET fixes as runtime versions, incl. per-OS products ([#78](https://github.com/Limozacloud/limoza-vDB/issues/78)) ([5c0e1f8](https://github.com/Limozacloud/limoza-vDB/commit/5c0e1f86cac501c845479d9192f60115c970a031))
* **suse:** sync VEX files from SUSE's year sub-directories ([#77](https://github.com/Limozacloud/limoza-vDB/issues/77)) ([b3bb261](https://github.com/Limozacloud/limoza-vDB/commit/b3bb2614f0ea43df6b0725e1ec8ba35f232cb407))

## [0.5.0](https://github.com/Limozacloud/limoza-vDB/compare/v0.4.0...v0.5.0) (2026-10-22)


### Features

* alias npm @next/env to next so Next.js advisories apply ([#64](https://github.com/Limozacloud/limoza-vDB/issues/64)) ([0dbfc22](https://github.com/Limozacloud/limoza-vDB/commit/0dbfc225f188eb61b161c2b19616fc66c67c4fa8))
* central MATCH_RHEL_ASSUME_LATEST_MINOR switch for latest-minor RHEL remediation ([#63](https://github.com/Limozacloud/limoza-vDB/issues/63)) ([1b356ce](https://github.com/Limozacloud/limoza-vDB/commit/1b356cef499b8d4a577b6bd593cd301d16320a74))
* github_repo source — per-repo GitHub security advisories for non-ecosystem software ([#28](https://github.com/Limozacloud/limoza-vDB/issues/28)) ([b2f1b7d](https://github.com/Limozacloud/limoza-vDB/commit/b2f1b7d2a9d580300b3ca0c8dde5bc5ea25216b2))
* ingest php-src repository advisories with per-branch fix ranges ([#69](https://github.com/Limozacloud/limoza-vDB/issues/69)) ([e5ad573](https://github.com/Limozacloud/limoza-vDB/commit/e5ad573fbca233ed3450f393912d67913f8ac47d))
* source Microsoft applicability context from CPE fields, not the metadata side-channel ([#59](https://github.com/Limozacloud/limoza-vDB/issues/59)) ([b62d2f7](https://github.com/Limozacloud/limoza-vDB/commit/b62d2f7feef43429390797f7e4802bf9bd2484ea))


### Bug Fixes

* align Microsoft and GHSA remediation matching with Tenable ([#56](https://github.com/Limozacloud/limoza-vDB/issues/56)) ([e3d28b3](https://github.com/Limozacloud/limoza-vDB/commit/e3d28b315fcf2bd2db7e077812f5c4c72dbefcb9))
* backfill empty Edge FixedBuild so all Edge (Chromium) CVEs match ([#29](https://github.com/Limozacloud/limoza-vDB/issues/29)) ([86986c9](https://github.com/Limozacloud/limoza-vDB/commit/86986c93cf4551ba18a6567bed1dd97730ccb450))
* intermediate tolerance for glance's Windows R2/SP product name + 10.0 kernel ([#67](https://github.com/Limozacloud/limoza-vDB/issues/67)) ([ab1216c](https://github.com/Limozacloud/limoza-vDB/commit/ab1216cfb77342ac634185ff53c9e46c7bf8fb8d))
* match Microsoft SQL Server CPE across its edition products ([#44](https://github.com/Limozacloud/limoza-vDB/issues/44)) ([#46](https://github.com/Limozacloud/limoza-vDB/issues/46)) ([9306c1a](https://github.com/Limozacloud/limoza-vDB/commit/9306c1ace1dd74625e1f9230607d8110dd5b4f40))
* matcher looks up the binary package first, source only as fallback ([#38](https://github.com/Limozacloud/limoza-vDB/issues/38)) ([9dcbc34](https://github.com/Limozacloud/limoza-vDB/commit/9dcbc34e4d54d07494f982eb8820c8c2430ed48a))
* Microsoft CPE family match uses exact keys (index scan, not a 14M-row seq scan) ([#48](https://github.com/Limozacloud/limoza-vDB/issues/48)) ([e9bc072](https://github.com/Limozacloud/limoza-vDB/commit/e9bc0722276f36bcfdb8fe82516d6867963cc0d5))
* only emit affected rows for base-RHEL platforms, skip layered products ([#40](https://github.com/Limozacloud/limoza-vDB/issues/40)) ([85d1171](https://github.com/Limozacloud/limoza-vDB/commit/85d1171c740d11726189eea2810c1368d66b70f1))
* rebuild each affected origin with an atomic swap so /match stays consistent ([#33](https://github.com/Limozacloud/limoza-vDB/issues/33)) ([6db3882](https://github.com/Limozacloud/limoza-vDB/commit/6db388262dfd282f98df3f7fc6669efb13b2969a))
* redhat _resolve returns a 5-tuple in the base-platform guard (daily crash) ([#47](https://github.com/Limozacloud/limoza-vDB/issues/47)) ([a28dd6f](https://github.com/Limozacloud/limoza-vDB/commit/a28dd6f8b628766a5333368ce7e94b884d566af1))
* rpm matcher — binary+source lookup and bare .elN stream expansion ([#31](https://github.com/Limozacloud/limoza-vDB/issues/31)) ([e0a370f](https://github.com/Limozacloud/limoza-vDB/commit/e0a370fe3e2a7d32071d785336d368fe96748e08))
* rpm matcher — scope to the host's own line (fips/ksplice variant + EUS minor) ([#32](https://github.com/Limozacloud/limoza-vDB/issues/32)) ([6d95743](https://github.com/Limozacloud/limoza-vDB/commit/6d957434cc5052acf7586dc287b0b6dda64509af))
* scope a kernel host to its own version line (kernel-alt cross-line FP) ([#53](https://github.com/Limozacloud/limoza-vDB/issues/53)) ([a2e567b](https://github.com/Limozacloud/limoza-vDB/commit/a2e567b334cad1b7043fdc3a4bf5b9b70ea00ba1))
* scope AppStream module fixes to the host's stream (module_stream) ([#43](https://github.com/Limozacloud/limoza-vDB/issues/43)) ([e6f8c06](https://github.com/Limozacloud/limoza-vDB/commit/e6f8c0612e96b7414cf4fbb99eee8d1795a8f5a8))
* scope Microsoft remediation by applicability ([#58](https://github.com/Limozacloud/limoza-vDB/issues/58)) ([1d1670b](https://github.com/Limozacloud/limoza-vDB/commit/1d1670bf794d96bdd89ac418c6cbc856cd27f825))
* scope Microsoft rows by platform, Office train and update spelling ([#70](https://github.com/Limozacloud/limoza-vDB/issues/70)) ([27676e2](https://github.com/Limozacloud/limoza-vDB/commit/27676e2f289c488c28f4b9197fb26dbea589bdce))
* scope SharePoint vulnerability matching by edition ([#51](https://github.com/Limozacloud/limoza-vDB/issues/51)) ([070965e](https://github.com/Limozacloud/limoza-vDB/commit/070965ee64347af9fd5cac2dc6c71204cb11a7db))
* scope SUSE/SLE hosts to their own codestream + product family ([#22](https://github.com/Limozacloud/limoza-vDB/issues/22), [#23](https://github.com/Limozacloud/limoza-vDB/issues/23)) ([#45](https://github.com/Limozacloud/limoza-vDB/issues/45)) ([44ba6b4](https://github.com/Limozacloud/limoza-vDB/commit/44ba6b451c1ae955e63cf1596374984ecc3d471b))
* suppress AppStream module co-rebuild false positives (parallel-line guard + VEX) ([#39](https://github.com/Limozacloud/limoza-vDB/issues/39)) ([c6cfa51](https://github.com/Limozacloud/limoza-vDB/commit/c6cfa513f6c882581436de9ca7ec55b9928727a0))
* track-aware SQL Server servicing-line matching across all releases ([#62](https://github.com/Limozacloud/limoza-vDB/issues/62)) ([1a0393e](https://github.com/Limozacloud/limoza-vDB/commit/1a0393e010acf7ebb06516c9134164b5571b00f9))
* treat azure_data_studio and azure_site_recovery as single-line rolling products ([#65](https://github.com/Limozacloud/limoza-vDB/issues/65)) ([e1b9985](https://github.com/Limozacloud/limoza-vDB/commit/e1b9985fe30b34a0664368de8ec4e92db2a4778f))

## [0.4.0](https://github.com/Limozacloud/limoza-vDB/compare/v0.3.0...v0.4.0) (2026-07-18)


### Features

* per-component remediation in /match (highest fix that closes all) ([#21](https://github.com/Limozacloud/limoza-vDB/issues/21)) ([247640a](https://github.com/Limozacloud/limoza-vDB/commit/247640ab7ae897deb6804163ee421ca2417c205e))

## [0.3.0](https://github.com/Limozacloud/limoza-vDB/compare/v0.2.0...v0.3.0) (2026-07-07)


### Features

* matcher accuracy, fix_kb, curation layer, Node.js source, read-only MCP ([#19](https://github.com/Limozacloud/limoza-vDB/issues/19)) ([a8d1cfc](https://github.com/Limozacloud/limoza-vDB/commit/a8d1cfc89e80992fa36f01e761efba9615aa3215))

## [0.2.0](https://github.com/Limozacloud/limoza-vDB/compare/v0.1.1...v0.2.0) (2026-06-26)


### Features

* add shared CWE dictionary table with rich weakness definitions ([#19](https://github.com/Limozacloud/limoza-vDB/issues/19)) ([20bb9a9](https://github.com/Limozacloud/limoza-vDB/commit/20bb9a925b62f38eec1b3b179f7c103449a894b1))
* LVE (custom entries) + bulk match — MCP tools + REST API ([#10](https://github.com/Limozacloud/limoza-vDB/issues/10)) ([e089a44](https://github.com/Limozacloud/limoza-vDB/commit/e089a44ff4c978e8e887cf8936d73cc71d1367e0))
* **mcp:** add optional self-hosted MCP server ([#18](https://github.com/Limozacloud/limoza-vDB/issues/18)) ([0567fff](https://github.com/Limozacloud/limoza-vDB/commit/0567fff2b7a022a0d6b95946f76f5162a42ed693))
* Microsoft MSRC affected layer + NVD-validated CPE matching ([#8](https://github.com/Limozacloud/limoza-vDB/issues/8)) ([d7115ea](https://github.com/Limozacloud/limoza-vDB/commit/d7115eaf4ef87ae85e844f335e6371f749ae8070))
* NVD CPE enrichment + matcher correctness & coverage fixes ([#14](https://github.com/Limozacloud/limoza-vDB/issues/14)) ([30b45ff](https://github.com/Limozacloud/limoza-vDB/commit/30b45fff0b225fd8a8d34270c7af40afb26b389e))
* NVD ingestor, distro status de-noising (Debian/Ubuntu), explain_status MCP tool, compact get_cve_detail ([#15](https://github.com/Limozacloud/limoza-vDB/issues/15)) ([d8222c3](https://github.com/Limozacloud/limoza-vDB/commit/d8222c339af47cba460ed13f7e6490767d0e3412))


### Bug Fixes

* **exploitdb:** store only link and metadata, not the exploit body ([#11](https://github.com/Limozacloud/limoza-vDB/issues/11)) ([337760e](https://github.com/Limozacloud/limoza-vDB/commit/337760eaead46485e8d33fdae76275695e4ab1ed))
* maven matcher — normalize group:artifact ([#7](https://github.com/Limozacloud/limoza-vDB/issues/7)) ([065e88e](https://github.com/Limozacloud/limoza-vDB/commit/065e88e93383ea5588e7063206a68a6231e7376f))
* ofelia daily job — run the pipeline via a single `vdb daily` command ([#9](https://github.com/Limozacloud/limoza-vDB/issues/9)) ([f04b085](https://github.com/Limozacloud/limoza-vDB/commit/f04b085f9105e3cdcd32d2ba374875f996984844))
* prefer CPE over a generic purl in bulk match ([#13](https://github.com/Limozacloud/limoza-vDB/issues/13)) ([8efff0b](https://github.com/Limozacloud/limoza-vDB/commit/8efff0bf2525bdfba080d8da2db3d2326305b81d))
* prevent lve_history collision on simultaneous advisories ([03de94c](https://github.com/Limozacloud/limoza-vDB/commit/03de94c458bd704227beb3e7978e385f7622d3a0))


### CI

* allow manual dispatch of release-please ([4a357fb](https://github.com/Limozacloud/limoza-vDB/commit/4a357fba236177b82fbdb371b102f6aeb796c93a))
* path-filtered CI with aggregating gate, dependabot groups, prod image ([#12](https://github.com/Limozacloud/limoza-vDB/issues/12)) ([fe2d556](https://github.com/Limozacloud/limoza-vDB/commit/fe2d55654513e888076226422c811f46aa830a5a))
* publish image from the release-please run, add manual tag dispatch ([#15](https://github.com/Limozacloud/limoza-vDB/issues/15)) ([0bd36c6](https://github.com/Limozacloud/limoza-vDB/commit/0bd36c62735edd40aefa76d945ae8385395a7608))


### Chores

* set next release to 0.2.0 ([#12](https://github.com/Limozacloud/limoza-vDB/issues/12)) ([7124756](https://github.com/Limozacloud/limoza-vDB/commit/712475667f7655385fef4a088480aa11e31e0db8))
* start release line at 0.1.0 ([978edee](https://github.com/Limozacloud/limoza-vDB/commit/978edee24936e1a9839d644daae8ca392f5f5145))
