# PhishTrace — Dataset Provenance & Historical Source Archive

> [!IMPORTANT]
> **SYNTHETIC-ONLY OPERATIONAL POLICY**:
> As of the M3 transition, PhishTrace uses **synthetic test fixtures exclusively** (`data/synthetic/`) for detector-development fixtures and pipeline verification.
> **No third-party datasets, external threat intelligence feeds, or external domain lists are currently included, imported, distributed, or relied upon by this project.**
> The dossiers below document **historical research and exploratory audits** conducted during early development milestones (M3-01 through M3-05A). All downloaded raw archives, uncompressed CSV dumps, candidate evaluation splits, and external suffix lists have been purged locally and are excluded from Git via `data/.gitignore`. They are retained in this registry solely for academic provenance, audit transparency, and documentation of evaluation methodologies.

## 1. Overview & Data Provenance Policy

PhishTrace enforces strict boundaries between active software test fixtures and historical research:
1. **Active Data (Synthetic Only)**:
   - All operational fixtures for engine and detector development reside in `data/synthetic/`.
   - All indicators use RFC 2606 / RFC 6761 reserved top-level domains (`.test`, `.invalid`, `.example`, `.localhost`) and fictional brand identities.
   - Fixtures are designed solely for algorithmic testing (exact-match hash lookups, restricted Damerau–Levenshtein distance, multi-pattern Trie token matching, and malformed input handling) and make no claim to real-world threat intelligence.
2. **Historical Research Records**:
   - The dossiers in Sections 2 through 7 record the academic characteristics, licenses, and findings from prior explorations of third-party datasets (UCI PhiUSIIL, Mendeley PhishVN, Mozilla PSL).
   - **No third-party records are included in the repository or active build pipeline.**
   - Source claims and published statistics from third-party papers represent historical snapshots only and are not asserted as ground truth.

---

## 2. Source Dossier: UCI PhiUSIIL Phishing URL Dataset

### Authoritative Source Details
- **Dataset Title**: PhiUSIIL Phishing URL (Website)
- **Repository**: University of California, Irvine (UCI) Machine Learning Repository
- **Dataset ID**: 967
- **Donation Date**: March 3, 2024
- **Official Landing Page**: [https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset](https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset)
- **Official Download URL**: [https://archive.ics.uci.edu/static/public/967/phiusiil%2Bphishing%2Burl%2Bdataset.zip](https://archive.ics.uci.edu/static/public/967/phiusiil%2Bphishing%2Burl%2Bdataset.zip)

### Creators & Authors
- **Arvind Prasad**: Babasaheb Bhimrao Ambedkar University (`arvindbitm@gmail.com`)
- **Dr. Shalini Chandra**: Babasaheb Bhimrao Ambedkar University

### Academic Citation & DOI
Primary Reference Paper:
> Prasad, A., & Chandra, S. (2024). *PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning*. **Computers & Security**, Volume 137, 103545.
> **DOI**: [https://doi.org/10.1016/j.cose.2023.103545](https://doi.org/10.1016/j.cose.2023.103545)

UCI Repository Citation:
> Prasad, A. & Chandra, S. (2024). *PhiUSIIL Phishing URL (Website)* [Dataset]. UCI Machine Learning Repository. [https://doi.org/10.1016/j.cose.2023.103545](https://doi.org/10.1016/j.cose.2023.103545).

### License & Reuse Status
- **License**: Creative Commons Attribution 4.0 International (**CC BY 4.0**)
- **Attribution Terms**: Users are free to share (copy and redistribute the material in any medium or format) and adapt (remix, transform, and build upon the material) for any purpose, including commercial, under the condition of appropriate credit, a link to the license, and indication if changes were made.
- **Redistribution Policy in PhishTrace**: Raw archives and raw tabular dumps are excluded from Git tracking via `data/.gitignore`. Derived, normalized, or benchmark subsets are documented under this attribution policy.

### Published Characteristics (UCI Registry Description)
- **Published Instances**: 235,795 records
- **Published Features**: 54 extracted features (56 variables listed in repository table)
- **Published Class Balance**:
  - `134,850` Legitimate URLs
  - `100,945` Phishing URLs
- **Published Label Encoding**:
  - `Label = 1`: Legitimate (Benign) URL
  - `Label = 0`: Phishing (Malicious) URL

---

## 3. Scope of Use: Candidate Evaluation Corpus ONLY

In PhishTrace, the PhiUSIIL dataset is designated strictly as a **candidate evaluation corpus**.

### Mandatory Restrictions on Use
1. **NO Detector Input Ingestion**:
   - The records from PhiUSIIL **must never** be ingested into the C++ detection engine's static hash tables (`known_phishing` or `known_benign`).
   - If evaluation records were loaded into the engine's exact-match lookup tables, the engine would exhibit 100% artificial accuracy on those entries, completely corrupting benchmark validity.
2. **NO Engine Feature Dependency**:
   - PhiUSIIL contains 50+ webpage-level and derived tabular features (such as `CharContinuationRate`, `URLSimilarityIndex`, `TLDLegitimateProb`, and page source-code features).
   - PhishTrace's detection engine operates purely on **lightweight, real-time lexical analysis** and deterministic data structures (Trie, hash tables, restricted Damerau–Levenshtein OSA). PhishTrace will NOT adopt webpage DOM/source-code features that require live web crawling or active network fetching.
3. **Candidate Status**:
   - The dataset serves solely as a raw pool from which an out-of-sample test and robustness benchmark corpus can be sampled, cleaned, and evaluated.

---

## 4. Known Limitations, Age & Threat Model Considerations

1. **Temporal Decay & Stale Labels**:
   - Although donated in 2024, the underlying URLs were gathered during earlier collection periods (2022–2023).
   - Phishing infrastructure is highly ephemeral; malicious sites typically survive between 4 and 72 hours before being abandoned, parked, or seized.
   - Domains that hosted phishing campaigns in 2022–2023 may have since lapsed, been acquired by legitimate new registrants, or become parked domains.
2. **No Real-Time Reverification Claim**:
   - PhishTrace does **not** claim that the published labels have been independently reverified against live DNS or web traffic today.
   - Ground-truth evaluation must acknowledge that historical labels represent conditions at the time of original capture by the dataset authors.
3. **Lexical and Regional Biases**:
   - The URLs reflect specific geographic, TLD, and campaign distributions selected by the original researchers. Detection performance on this dataset may not generalize uniformly to all contemporary phishing lures.
4. **Synthetic and Feature Derivation Artifacts**:
   - Some features in the published dataset are pre-computed model outputs or heuristic ratios. Only the raw `URL` string and original `label` are relevant for PhishTrace's lexical evaluation harness.

---

## 5. Evaluation Separation & Airgap Enforcement

To guarantee scientific rigor:
- An automated overlap audit script will verify that no URL or hostname from the evaluation split exists within PhishTrace's operational datasets (`phishing_indicators.csv`, `verified_benign_indicators.csv`, or `reference_brands.csv`).
- Benchmark scores (Precision, Recall, F1, False-Positive Rate) will be published alongside this provenance documentation so that all reported metrics are fully reproducible.

---

## 6. Reference Registry: Mozilla Public Suffix List (PSL) (Historical Reference)

- **Resource Title**: Public Suffix List (`public_suffix_list.dat`)
- **Maintained By**: Mozilla Foundation and community contributors
- **Authoritative Source URL**: [https://publicsuffix.org/list/public_suffix_list.dat](https://publicsuffix.org/list/public_suffix_list.dat)
- **Official Website**: [https://publicsuffix.org/](https://publicsuffix.org/)
- **Upstream Version**: `2026-10-17_18-52-06_UTC` (commit `52b71b3c4576ff77450cc7ebcfc7f34a916af3f9`)
- **Historical Retrieval Date**: 2026-10-18
- **License**: Mozilla Public License, Version 2.0 (**MPL-2.0**)
- **Scope of Rules**: Evaluated for ICANN and Private domain suffix parsing during Milestone M3-04.
- **Current Operational Status**: **Purged locally and not required.** The physical PSL file (`data/reference/public_suffix_list.dat`) has been deleted. In the synthetic-only testing environment, unit test fixtures provide lightweight in-memory rule sets, eliminating external suffix list dependencies.

---

## 7. Source Dossier: Mendeley Data PhishVN v3.1.0 (Historical Audit)

- **Dataset Title**: PhishVN: A Benchmark Dataset for Phishing URL Detection
- **Repository**: Mendeley Data
- **Dataset Version**: v3.1.0 (Version 4)
- **DOI / URL**: [https://data.mendeley.com/datasets/b97hxbxtpd/4](https://data.mendeley.com/datasets/b97hxbxtpd/4)
- **License**: Creative Commons Attribution 4.0 International (**CC BY 4.0**)
- **Historical Audit Milestone**: M3-05A
- **Audit Outcome**: **REJECTED for Detector Ingestion**. The dataset was audited and determined unsuitable for operational detector tables due to unverified heuristic labels, temporal staleness, and absence of verifiable ground-truth takedown confirmations.
- **Current Operational Status**: **Purged locally and not required.** All extracted CSV dumps have been deleted from disk and are excluded via `data/.gitignore`.

---

## 8. Summary of External Data Purge & Active Scope

| Upstream Asset | Historical Milestone | Current Disk Status | Repository / Git Status | Active Replacement |
| :--- | :--- | :--- | :--- | :--- |
| **UCI PhiUSIIL** (`raw/phiusiil/`) | M3-02, M3-03 | **Deleted** | Excluded via `data/.gitignore` | Synthetic cases in `data/synthetic/` |
| **PhiUSIIL Evaluation Corpus & Splits** (`processed/`) | M3-03, M3-04 | **Deleted** | Excluded via `data/.gitignore` | `data/synthetic/detector_cases.csv` |
| **Mendeley PhishVN** (`raw/phishvn/`) | M3-05A | **Deleted** | Excluded via `data/.gitignore` | None (rejected during audit) |
| **Mozilla PSL** (`data/reference/public_suffix_list.dat`) | M3-04 | **Deleted** | Excluded via `data/.gitignore` | In-memory synthetic test rules |
| **Historical Audit Reports** (`data/reports/`) | M3-02 to M3-05A | **Preserved locally** | Excluded via `data/.gitignore` | N/A (archival audit trails) |
| **Historical PSL Note** (`data/reference/PUBLIC_SUFFIX_LIST_NOTE.md`) | M3-04 | **Preserved locally** | Excluded via `data/.gitignore` | N/A (archival design notes) |
| **Synthetic Fixtures** (`data/synthetic/`) | M3 Transition | **Active on disk** | Eligible for tracking | Primary test & development fixtures |
