# OpenTrace evaluation setup

This guide explains how to inspect the Frigate findings reported in the OpenTrace paper and where to find the inputs and methods for the benchmark comparisons. For scanner versions, scoring rules, and reported results, see [Evaluation](docs/EVALUATION.md).

## Replay the recorded Frigate case study

Start OpenTrace from the repository root. The default profile requires Docker with Compose v2 and Python 3.10 or newer.

```sh
python3 tools/start.py
```

Open `http://127.0.0.1:8765/` and select **Demo**. The replay loads the bundled capture from Frigate commit `3bca9b8`. It needs no API key and does not run a new scan. See [Quick start](README.md#quick-start) for installation and startup instructions.

| Finding reported in the paper | Where to inspect it |
|---|---|
| Syft’s SBOM omitted `types-peewee` | Open **BOM connections → Focused gaps** and search for `types-peewee`. Inspect the declaration and the matching SHA-256 digest for the requirements file. |
| The cdxgen CBOM left an MD5 call unverifiable | Open **Cryptography** and inspect the MD5 source observation. The CBOM includes the `cryptography` library record and has no matching record for the call. |
| The AI-BOM left `facedet.onnx` unverifiable | Open **BOM connections → Focused gaps** and search for `facedet.onnx`. Inspect the source reference and the AI-BOM search for a matching model name or acquisition URL. |

The [bundled capture](src/core/opentrace_core/app/demo/frigate-3bca9b8/) includes the SBOM, CBOM, AI-BOM, and source evidence used in the replay.

## Inspect the cross-BOM link from the separate Frigate scan

The candidate record-to-record link reported in the paper came from a live scan of Frigate commit `a0394c1`, with Syft’s version guessing enabled in the scanner process. The original scan capture is unavailable in this checkout. See the [separate scan method](docs/EVALUATION.md#separate-scan-at-a0394c1) for the pinned revision, scanner versions, and configuration.

## Benchmark comparisons

| Evaluation | Public inputs and reproduction scope |
|---|---|
| SAP Python package-name detection | The upstream SAP benchmark provides the pinned repositories, reference package names, and scoring implementation. The exact scanner configurations and per-repository outputs from the paper’s comparisons are unavailable in this checkout. See [SAP method and results](docs/EVALUATION.md#sap-python-package-name-detection). |
| Captured DeepBits and BF-CBOM inventories | The benchmark inputs, scanner versions, and matching criteria are described in the evaluation guide. The Trivy and pqcheck captures and the runner used for the reported comparison are unavailable in this checkout. See [captured-inventory method and results](docs/EVALUATION.md#captured-deepbits-and-bf-cbom-inventories). |

## Cognitive walkthrough

Use the Workbench to inspect what a result means, which evidence supports it, what remains uncertain, and what to investigate next. The paper reports an adapted walkthrough of four Frigate cases without independent participants. See [human-centered design inspection](docs/EVALUATION.md#human-centered-design-inspection).
