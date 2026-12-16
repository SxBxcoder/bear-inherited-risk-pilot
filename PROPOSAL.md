# Research Proposal: Measuring Inherited Supply Chain Risk Across Open Source Ecosystems

**Applicant:** Sayandip Bhattacharya (`@SxBxcoder`)  
**Term:** OpenSSF Winter–Spring 2027 (Jan 18 – Apr 9, 2027)  
**Pilot Repository:** https://github.com/SxBxcoder/bear-inherited-risk-pilot

## 1. Problem & Research Questions
A repository with a strong OpenSSF Scorecard overall score can still inherit significant maintenance or vulnerability risk through its direct and transitive dependency tree. Extending prior npm/PyPI studies across ecosystems (`PyPI`, `npm`, `Maven`), this proposal measures:
1. **Common security gaps:** Which Scorecard checks fail most often per ecosystem while keeping `-1` (unavailable/inconclusive) distinct from `0` (failing).
2. **Hidden dependency risk:** How often well-scored roots (`Scorecard >= 6.0` / `>= 7.0`) pull in weak (`< 6.0`) or OSV-vulnerable dependencies across direct (`depth = 1`) and transitive (`depth >= 2`) layers.
3. **Shared weak points:** Whether high-fan-in packages concentrate inherited risk while preserving strict `name@version` pinning for OSV advisories.

## 2. Pipeline Architecture & Methodological Safeguards
- **Hybrid Ingestion (deps.dev v3 + Syft CycloneDX 1.6):** Supports live `deps.dev` graphs alongside CycloneDX 1.6 SBOM exports/ingestion (`bear_pilot/sbom.py`) to handle `deps.dev#427` graph discontinuation cleanly and avoid GUAC's CycloneDX 1.7 `DocumentUnknown` gap and single-pass dependency-order drops (`#56`).
- **Explicit Null / Missing-Data Tracking:** Separates `scored`, `no_repo`, and `no_scorecard` states (`no_repo` / `no_scorecard` are never coerced to `0.0`).
- **Check-Level & Sensitivity Reporting:** Separates `Pinning/Workflow` checks (`Pinned-Dependencies`, `Token-Permissions`) from maintainer-capacity checks (`CII-Best-Practices`, `Fuzzing`, `Code-Review`), avoiding unfair maintainer shaming.

## 3. 12-Week Execution Plan
- **Weeks 1–2:** Finalize stratified ecosystem sampling (`PyPI`, `npm`, `Maven`, plus Syft lockfile coverage for Cargo/Go) with Criticality Score / dependent-count deduplication (`#44`).
- **Weeks 3–4:** Run pinned Syft CycloneDX 1.6 SBOM generation + `deps.dev` enrichment + Scorecard API scans with canonical case-preserving repo resolution (`#101`).
- **Weeks 5–6:** Deliver full Scorecard + SBOM snapshot (`target: Feb 26`) with strict runtime vs. dev dependency tagging (`#108`).
- **Weeks 7–8:** Ingest CycloneDX 1.6 SBOMs, Scorecard `CertifyScorecard`, and OSV `CertifyVuln` into **GUAC** (`IsDependency`, `CertifyVEX` / `CertifyVuln`), validating GraphQL queries for Q1–Q3.
- **Weeks 9–11:** Cross-check check-level correlations, publish cleaned public Parquet/JSON dataset, and generate SVG visual summaries.
- **Week 12:** Deliver final BEAR report, reproducible user guide, and community presentation.
