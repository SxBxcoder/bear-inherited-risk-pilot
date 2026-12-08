# Multi-Ecosystem Inherited Supply Chain Risk Pilot (PyPI, npm, Maven)

Generated: 2026-12-08 13:36 UTC

Sample: 15 widely used open-source packages across **PyPI (5)**, **npm (5)**, and **Maven (5)**, queried live against `deps.dev` v3, OpenSSF Scorecard REST API, and OSV batch API.

## 1. Per-Ecosystem Summary

| Ecosystem | Roots | Roots >= 6.0 | Good Roots w/ Inherited Risk | Deps Analyzed | Scored / Missing Repo / Missing Scorecard | Weak Deps (<6.0) [Direct / Transitive] | OSV Vuln Deps [Direct / Transitive] |
|---|---:|---:|---:|---:|---|---:|---:|
| MAVEN | 5 | 2 | 1 | 65 | 38 / 20 / 7 | 14 (14 / 0) | 8 (8 / 0) |
| NPM | 5 | 3 | 3 | 152 | 126 / 1 / 25 | 87 (32 / 55) | 5 (4 / 1) |
| PYPI | 5 | 5 | 3 | 36 | 25 / 0 / 11 | 9 (5 / 4) | 0 (0 / 0) |

## 2. Root Package Breakdown

| Ecosystem | Package | Version | Root Scorecard | Root OSV | Deps (Direct / Transitive) | Scored Deps | Weak Deps (<6.0) | Vuln Deps |
|---|---|---|---:|---:|---:|---:|---:|---:|
| PYPI | `requests` | `2.34.2` | 7.7 | 0 | 4 (4 / 0) | 3 | 0 | 0 |
| PYPI | `flask` | `3.1.3` | 7.1 | 0 | 6 (6 / 0) | 2 | 1 | 0 |
| PYPI | `pytest` | `9.2.0` | 7.9 | 0 | 4 (4 / 0) | 3 | 1 | 0 |
| PYPI | `aiohttp` | `3.14.5` | 6.7 | 0 | 8 (7 / 1) | 6 | 0 | 0 |
| PYPI | `celery` | `5.7.0` | 7.1 | 0 | 14 (9 / 5) | 11 | 7 | 0 |
| NPM | `express` | `5.3.0` | 8.9 | 0 | 40 (28 / 12) | 35 | 15 | 0 |
| NPM | `mocha` | `12.0.3` | 6.2 | 0 | 24 (16 / 8) | 23 | 20 | 2 |
| NPM | `nodemon` | `3.1.14` | 4.0 | 0 | 28 (10 / 18) | 26 | 24 | 1 |
| NPM | `supertest` | `7.3.2` | no_scorecard | 0 | 40 (3 / 37) | 25 | 23 | 0 |
| NPM | `socket.io` | `4.8.4` | 6.5 | 0 | 20 (6 / 14) | 17 | 5 | 2 |
| MAVEN | `com.fasterxml.jackson.core:jackson-databind` | `2.23.0` | no_scorecard | 0 | 2 (2 / 0) | 0 | 0 | 0 |
| MAVEN | `io.netty:netty-handler` | `5.0.0.Alpha2` | 8.1 | 0 | 5 (3 / 2) | 5 | 0 | 0 |
| MAVEN | `org.apache.logging.log4j:log4j-core` | `3.0.0-beta3` | 8.3 | 3 | 14 (10 / 4) | 9 | 2 | 1 |
| MAVEN | `org.apache.kafka:kafka-clients` | `4.4.0` | no_repo | 0 | 4 (4 / 0) | 2 | 1 | 2 |
| MAVEN | `org.apache.spark:spark-core_2.13` | `4.3.0` | no_repo | 0 | 40 (40 / 0) | 22 | 11 | 5 |

## 3. Most Common Failing Scorecard Checks (Score < 5, excluding -1)

- **MAVEN:** `CII-Best-Practices` (40), `SAST` (23), `Fuzzing` (22), `Code-Review` (21), `Token-Permissions` (19), `Branch-Protection` (16)
- **NPM:** `CII-Best-Practices` (128), `Fuzzing` (128), `Branch-Protection` (95), `Code-Review` (95), `Maintained` (91), `SAST` (89)
- **PYPI:** `CII-Best-Practices` (26), `Pinned-Dependencies` (16), `Code-Review` (15), `Token-Permissions` (15), `SAST` (14), `Branch-Protection` (13)

## 4. Shared Weak or Vulnerable Dependencies Across Roots

| Ecosystem | Dependency | Dependent Roots | Weak Versions (<6.0) | OSV-Affected Versions |
|---|---|---:|---|---|
| NPM | `debug` | 5 | 4.4.3 | — |
| NPM | `ms` | 5 | 2.1.3 | — |
| MAVEN | `at.yawk.lz4:lz4-java` | 2 | — | 1.11.0 (GHSA-343h-94h5-c4wr,GHSA-4v53-57pg-c464,GHSA-6cx8-rjf8-pr8g,GHSA-gm45-99xc-r7wv,GHSA-mcr4-qmvw-px4g,GHSA-xx22-p4ch-683r), 1.11.2 (GHSA-343h-94h5-c4wr,GHSA-gm45-99xc-r7wv,GHSA-mcr4-qmvw-px4g) |
| NPM | `balanced-match` | 2 | 4.0.4 | — |
| NPM | `chokidar` | 2 | 3.6.0, 5.0.0 | — |
| NPM | `cookie-signature` | 2 | 1.2.2 | — |
| NPM | `has-flag` | 2 | 3.0.0, 4.0.0 | — |
| NPM | `minimatch` | 2 | — | 10.2.6 (GHSA-c859-jr93-m5j4,GHSA-g3hv-75wg-m249) |
| NPM | `once` | 2 | 1.4.0 | — |
| NPM | `qs` | 2 | 6.17.1 | — |
| NPM | `supports-color` | 2 | 5.5.0, 8.1.1 | — |

## 5. Pilot Takeaways for BEAR Open Design Questions

1. **Missing data cannot be ignored or mapped to zero:** Repositories without a `SOURCE_REPO` link or Scorecard entry (`no_repo` / `no_scorecard`) are reported as distinct coverage categories rather than penalized as 0.0 or dropped.
2. **Check-level vs. aggregate score:** Even high-scoring projects frequently fail specific checks (e.g., `Pinned-Dependencies`, `Fuzzing`, `Signed-Releases`), so check-level failure counts provide sharper remediation signals than overall scores alone.
3. **Cross-ecosystem generalization:** Extending beyond npm/PyPI to **Maven** confirms the pipeline pattern generalizes cleanly, while highlighting differences in tree depth and repository-URL resolution completeness across package managers.
4. **Version isolation for shared packages:** Package-level grouping identifies shared dependencies across roots while keeping OSV advisories strictly pinned to exact `name@version` nodes.
