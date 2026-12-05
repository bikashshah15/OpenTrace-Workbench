# Controlled connection-layer fixtures (synthetic)

*OpenTrace copy.* `bundles/`, `expected.json` and `model-loader/` are byte-identical copies of the updated standalone BOMBridge
`fixtures/connections/` (generated there by `tools/build_connection_fixtures.py`). Here they are evaluated with
`python3 tools/evaluation/connections/evaluate_connections.py --engine opentrace --root .` and `tests/core/bombridge/test_connections.py`.
`replay/model-loader/` is a controlled replay fixture for the Workbench, built by `tools/demo_replay/build_controlled_fixture.py`
with OpenTrace's own source collector (see `docs/CROSS_BOM_CONNECTIONS.md`).

**Not a real project and not a scan.** `model-loader/source/` is a tiny invented Python repository (never executed; only parsed);
`tools/build_connection_fixtures.py` generates invented Syft-like SBOM, cdxgen-like CBOM and Cisco-like AI-BOM CycloneDX documents and
builds one bundle per case with the project's own adapters (requirement parsing, exact SBOM lookups, CBOM/AI-BOM document intake, the
hashlib call-site scanner, Python import observations). Every record is labelled `illustrative`.

* `bundles/<case>.bundle.json` — generated, deterministic (`python3 tools/build_connection_fixtures.py --check`).
* `expected.json` — the expected outcome of each case (scope status and overlap, required and forbidden associations by endpoint
  descriptor and basis, unresolved reasons, record comparisons). Written by hand from the case definitions; never generated from the
  system under test.
* `tools/evaluate_connections.py` runs every case through `pipeline.run_doc(..., connections=True)` (standalone or, with
  `--engine opentrace --root <OpenTrace checkout>`, OpenTrace's vendored copy) and writes results, a JSON/CSV summary and the actual
  connection sections.

Base scenario: `requirements.txt` declares onnxruntime, cryptography and requests; `app/model_loader.py` imports onnxruntime (line 5),
names the model URL (line 7) and calls `hashlib.md5` (line 18). The CBOM records an MD5 asset at `app/model_loader.py:18` and the
`cryptography` library (`pkg:pypi/cryptography@42.0.5`); the AI-BOM records `detector.onnx` at `app/model_loader.py:7` with the same URL;
the SBOM records the three packages at `/requirements.txt`. Cases S01–S06, A02–A11, G02, G05, G06 vary exactly one aspect (revision,
scope, availability, location, identifier, ambiguity, explicit shared evidence, digest binding, missing record, collision size,
unsupported document). G03/G04 (stale session, page boundaries) are API properties and are tested in the OpenTrace integration.
