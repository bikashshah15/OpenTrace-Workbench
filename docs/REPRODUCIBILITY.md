# Reproducing the OpenTrace evidence

Use the bundled Frigate replay to inspect the software, cryptographic, and AI bills of materials and the source evidence from commit `3bca9b8`. For the benchmark methods, results, and cognitive walkthrough reported in the paper, see [Evaluation](EVALUATION.md).

## 1. Open the recorded Frigate replay (no key, no network scan)

From the repository root, start the Workbench with Docker Compose v2 and Python 3.10 or newer.

```bash
python3 tools/start.py          # default no-llm profile; open http://127.0.0.1:8765/
```

Choose **Demo ↗** in the Workbench header. The replay banner identifies commit `3bca9b867684`. To inspect the missing `types-peewee` entry, the unverifiable MD5 call, and the unverifiable `facedet.onnx` reference, follow the [Frigate finding walkthrough](../EVALUATION_SETUP.md#replay-the-recorded-frigate-case-study).

## 2. Saved evidence

All files are in [`src/core/opentrace_core/app/demo/frigate-3bca9b8/`](../src/core/opentrace_core/app/demo/frigate-3bca9b8/) and are checked against [MANIFEST.json](../src/core/opentrace_core/app/demo/frigate-3bca9b8/MANIFEST.json).

| What | File |
|---|---|
| SBOM (Syft 1.51.1) | [syft-sbom.cdx.json](../src/core/opentrace_core/app/demo/frigate-3bca9b8/syft-sbom.cdx.json) |
| CBOM (cdxgen 12.9.0) | [cdxgen-cbom.cdx.json](../src/core/opentrace_core/app/demo/frigate-3bca9b8/cdxgen-cbom.cdx.json) |
| AI-BOM (Cisco AI-BOM 1.10.1, degraded run) | [cisco-aibom.cdx.json](../src/core/opentrace_core/app/demo/frigate-3bca9b8/cisco-aibom.cdx.json) |
| Scan record (commit, commands, durations, isolation, counts) | [scan-record.json](../src/core/opentrace_core/app/demo/frigate-3bca9b8/scan-record.json) |
| Source evidence: requirement-file copies, crypto call sites, model URLs, runtime imports | [source-declarations.json](../src/core/opentrace_core/app/demo/frigate-3bca9b8/source-declarations.json) |
| Source file listing (3,337 paths with digests) | [source-inputs.json](../src/core/opentrace_core/app/demo/frigate-3bca9b8/source-inputs.json) |
| Advisory lookup log and report (OSV) | [advisory-lookup.json](../src/core/opentrace_core/app/demo/frigate-3bca9b8/advisory-lookup.json), [advisory-report.json](../src/core/opentrace_core/app/demo/frigate-3bca9b8/advisory-report.json) |
| BOM connections result (comparison of declarations with the SBOM) | [bombridge-result.json](../src/core/opentrace_core/app/demo/frigate-3bca9b8/bombridge-result.json) |

## 3. Primary check: the 12 replay tests

From the repository root, run the following to check the bundled artifacts and selected replay results:

```bash
pip install -r requirements-dev.txt
PYTHONPATH=src/core:src/agents/investigator python3 -m unittest tests.core.app.test_demo_replay
```

Expect `Ran 12 tests ... OK`. Once the Python dependencies are installed, the replay tests run offline and require neither Docker nor an API key.

The replay verifies the bundled files against `MANIFEST.json`, checks the three BOMs against the hashes in the scan record, and rebuilds the Workbench views from the saved inputs. The tests also check expected BOM connection counts and selected outputs.

## 4. Reproduction limits

Rerunning the scanners and comparing their outputs with the bundled artifacts requires a fresh scan with the pinned tools. Direct comparison with the original live session requires the private raw capture.

The record-to-record candidate link reported in the paper came from a separate live scan of Frigate at `a0394c1`, with Syft’s version guessing enabled. The original capture for that scan is unavailable in this checkout. See the [separate scan method](EVALUATION.md#separate-scan-at-a0394c1).

For the SAP, DeepBits, and BF-CBOM comparisons, see [Evaluation setup](../EVALUATION_SETUP.md#benchmark-comparisons) for the available inputs and reproduction scope. The paper’s [cognitive walkthrough](EVALUATION.md#human-centered-design-inspection) describes how the Frigate cases were used to inspect the Workbench design.
