# Evaluation

This page documents the evaluations reported in the OpenTrace paper: Python package-name detection on SAP, focused checks of captured DeepBits and BF-CBOM inventories, and a Frigate case study with a cognitive walkthrough. The OpenTrace implementation used for the benchmark comparisons was pinned to [`c771d8d`](https://github.com/bikashshah15/OpenTrace-Workbench/tree/c771d8d8a72ee43f79da9546f21ee57042bd0ac0).

## SAP Python package-name detection

We used the [SAP benchmark](https://github.com/dw763j/SAP/tree/d1fe9e6fd05f5325de7d4ed89753c0b0793220cd), which provides pinned revisions for 100 Python repositories and 660 curated reference dependency entries.

1. Check out each repository at the revision specified by SAP.
2. Generate CycloneDX SBOMs with Syft 1.14.1, Trivy 0.43.0, cdxgen 10.10.4, ORT 36.0.0, and Microsoft `sbom-tool` 2.2.1.
3. On the same revisions, run OpenTrace's extraction of package names from supported requirements files. Take the names before source-to-BOM verification.
4. Score each method's package names against the same SAP reference using SAP's name-matching rules. For each repository, precision is the fraction of reported records that match a reference package name. Recall is the number of matched records divided by the number of reference entries. A scorable output with no matches receives zero for both metrics.
5. Average the repository scores over the repositories with a score for every method in each comparison. Keep failures, timeouts, and other unscored outputs separate from zero scores.

The paper reports these mean precision and recall values:

| Shared repositories | OpenTrace | Comparison tools |
|---|---|---|
| 96 | 37.43% / 29.30% | Syft 18.16% / 12.82%, Trivy 13.92% / 10.58%, cdxgen 29.88% / 41.14% |
| 76 | 29.7% / 23.4% | ORT 21.4% / 30.9% |
| 97 | 38.5% / 29.9% | Microsoft `sbom-tool` 19.6% / 24.3% |

These scores measure package-name detection within each comparison group. The experiment files for the new runs, including their scanner configurations and per-repository outputs, are not bundled in this checkout. The linked SAP repository provides the upstream benchmark and scoring implementation.

## Captured DeepBits and BF-CBOM inventories

For [DeepBits](https://github.com/DeepBitsTechnology/sbom-benchmark/tree/e6bcf23b2f4e384f9fc398793529583845612b63), we generated SBOMs with Syft 1.51.1 and Trivy 0.43.0 from the pinned Python requirements example under `python/req`. We checked seven declarations across `requirements.txt` and `otherreq.txt` for matches by normalized package name. In a separate check, we compared both SBOMs against all 52 resolved reference entries by exact package name and version.

For [BF-CBOM](https://doi.org/10.5281/zenodo.17140610), we used the Python example and generated CBOMs with cdxgen 12.9.0 and pqcheck. We checked the four annotated direct `hashlib` calls covered by this OpenTrace rule. A matching CBOM record had to report the same algorithm at the annotated source file and line.

| Benchmark and generator | Source observations found by OpenTrace | Matching BOM records | OpenTrace outcome |
|---|---:|---:|---|
| DeepBits, Syft | 6/7 | 0/7 | 6 unverifiable, 1 declaration outside the collector's file-selection policy |
| DeepBits, Trivy | 6/7 | 1/7 by name | No verdicts because the inventory parser rejected the `metadata.tools` array in this CycloneDX 1.5 capture |
| BF-CBOM, cdxgen | 4/4 | 0/4 | 4 unverifiable |
| BF-CBOM, pqcheck | 4/4 | 4/4 | 4 supported at the source level |

Neither DeepBits SBOM had an exact name-and-version match among the 52 resolved reference entries. The Trivy package-name match was computed directly from the SBOM and is separate from the OpenTrace assessment.

The repository bundles inputs for the earlier captured-inventory evaluation. The Trivy and pqcheck captures and the runner used for the newer comparison are not bundled here. The steps above describe the reported method.

## Frigate case study and design walkthrough

### Recorded scan at `3bca9b8`

Start OpenTrace using the [Quick start](../README.md#quick-start), then choose **Demo**. The replay uses the [bundled capture](../src/core/opentrace_core/app/demo/frigate-3bca9b8/) from [Frigate `3bca9b8`](https://github.com/blakeblackshear/frigate/tree/3bca9b8676846d175f6b9f53f5818cbb9d36ec3e). The capture includes the SBOM, CBOM, AI-BOM, source evidence, and scan metadata. See [Reproducing the OpenTrace evidence](REPRODUCIBILITY.md) for the replay checks.

| Finding in the paper | Evidence to inspect |
|---|---|
| `types-peewee` was missing from the Syft SBOM | Under **BOM connections → Focused gaps**, search `types-peewee`. Inspect the declaration and the matching SHA-256 digest for the requirements file. |
| An MD5 call was unverifiable against the cdxgen CBOM | Under **Cryptography**, inspect the MD5 source observation. The CBOM includes the `cryptography` library record but has no matching record for the call. |
| The AI-BOM left `facedet.onnx` unverifiable | Under **BOM connections → Focused gaps**, search `facedet.onnx`. Inspect the source reference and the AI-BOM search for a matching model name or acquisition URL. |

### Separate scan at `a0394c1`

The candidate record-to-record link reported in the paper came from a separate live scan of [Frigate `a0394c1`](https://github.com/bikashshah15/frigate/tree/a0394c1596c3e6f04329902a73cad760748b3c1c). We generated an SBOM with Syft 1.51.1 and a CBOM with cdxgen 12.9.0. During SBOM generation, we enabled Syft's version guessing by setting `SYFT_PYTHON_GUESS_UNPINNED_REQUIREMENTS=true` in the scanner process. We then inspected **BOM connections → Cross-BOM connections** for `cryptography`.

OpenTrace reported a candidate link between the SBOM and CBOM records based on their shared package identity. The original capture for this separate scan is not bundled here. The recorded `3bca9b8` demo also shows a candidate involving `cryptography`, with a source declaration and a CBOM record as its endpoints.

### Human-centered design inspection

We used an adapted cognitive walkthrough to examine four Frigate cases. For each case, we checked whether an analyst could understand the result, trace it to its evidence, recognize what remained uncertain, and identify what to investigate next. The cases illustrate the Workbench design. The walkthrough did not involve independent participants.

## Earlier evaluation materials

The [November evaluation archive](evaluation-results/run-20261126T205143Z-990904/README.md) contains the earlier results, inputs, and baseline definitions. Its [setup instructions](../EVALUATION_SETUP.md) describe how to rerun that historical evaluation.
