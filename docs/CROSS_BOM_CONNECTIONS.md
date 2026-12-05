# Cross-BOM connections (multi-BOM Stage 1 and Stage 2)

OpenTrace's evidence graph holds three domain-specific source-to-BOM assessments (SBOM, CBOM, AI-BOM). The **connection layer** makes
the relationships *between* those inventories inspectable without changing any assessment:

| Relationship | Status | Meaning | Line in the Workbench |
|---|---|---|---|
| **Shared scope** (`shared_scan_scope`) | established / unresolved | Two acquired inventories of different families record the same revision and their recorded scan scopes overlap (`r_i = r_j` and a path-component-aware overlap of `P_i`, `P_j`). Inventory comparability only. | thick solid |
| **Candidate association** (`candidate_association`) | candidate | Two endpoints of different BOM families share an exact package URL or URL, a normalized package name (weak), or the same repository-relative file at the same revision. A hypothesis for investigation. | dashed |
| **Shared source evidence** (`shared_source_evidence`) | recorded | One bound evidence record observes both endpoints. Shared context with the evidence's origin; not a functional claim. | dotted |
| **Existing verified correspondence** | the rule's finding state | The unchanged source-to-BOM findings (Focused gaps, family views, evidence graph). | thin solid |

A candidate is never a fifth finding state, a shared scope is never a verification, and nothing here establishes model loading, data
flow, runtime use, hashing of a particular artifact, integrity protection or complete coverage. An unresolved attempt is listed with its
reason and next step and never draws an edge.

## Where it runs

```
live scan or recorded replay -> live_discovery / server._discover_gaps
   -> discover (unchanged) -> assemble -> assess(..., connections=True)      # isolated spawn worker
        pipeline.run_doc(bundle, connections=True)                            # rules unchanged; associations.derive afterwards
   -> validation.validate_result(..., connections=True)                       # references, evidence, inventories, edges, sizes
   -> sealed bound assessment (validation digest covers the connection layer)
   -> GET /api/workbench/v1/bom-connections (opentrace.workbench.bom_connections/1, validated, generation-bound)
   -> Workbench: BOM connections -> Cross-BOM connections
```

The core module `src/core/opentrace_core/bombridge/associations.py` is a byte-identical copy of the updated standalone BOMBridge core
(`PROVENANCE.json` → `connection_layer`). The capture-only assessment that is committed as `bombridge-result.json` is computed without
the layer, so the recorded replay artifact and its manifest hash are unchanged; the discovery assessment that backs every BOM view
carries it.

## API

`GET /api/workbench/v1/bom-connections?generation=N` with optional `kind` (`shared_scan_scope`, `candidate_association`,
`shared_source_evidence`, `unresolved`), `family_pair` (`software|cryptography`, `software|ai_model`, `cryptography|ai_model`), `query`
(≤ 80 characters; endpoints, paths, evidence ids), `candidate_id` (only the connections of that check's records: a targeted query),
`connection_id` (the selected connection's detail), `offset` (multiple of 25). Schema (with its request definition and limits):
`contracts/workbench/v1/schemas/connections/bom_connections.schema.json`; validator `app/connection_contracts.py`; projection
`bombridge_adapter/gaps.py` → `project_bom_connections`, called by `app/connection_views.py` and the server handler
`_bom_connections_v1`. The contract is additive and deliberately kept outside the frozen v1 set: the twelve v1 schemas, `limits.json`,
`view_contracts.py` and `views.py` (pinned protected surfaces) are byte-identical; the structural interpreter, binding and link checks
of `view_contracts.py` are reused unchanged. Semantic checks:
statuses stay within their kind, `connects_records` only for two inventory records, endpoints of different families, filters respected,
the selected connection drawn between its own endpoints, unresolved attempts without endpoints or edges, page arithmetic. Every row
carries a `canonical_ref` bound to the session, generation, analysis digest and bundle digest; a stale generation is a 409, an unknown
connection a 404, an invalid parameter a 400. The legacy routes and their schemas are unchanged.

Each row: `connection_id`, `kind`, `status`, `level` (`record`, `record_observation`, `observation`, `inventory`), `families`, `basis`,
`endpoint_a`/`endpoint_b` (class `inventory_record` / `source_observation` / `inventory_context`, family, label, inventory id, record id,
origin, first location), `reason_codes`, `rationale`, `evidence_ids`, `origins` (a curated input says so), `ambiguous`,
`connects_records`, `revision`, `shared_paths`, `next_step`. The selected detail adds `limitations`, bounded `evidence` records (kind,
method, origin, file and lines, digest, the inventory a document describes, excerpt), a small `graph` (both endpoints, their inventory
context, evidence; every edge endpoint exists) and `related_checks` (existing candidates that involve the endpoints, with their unchanged
states, for navigation).

## Workbench

**BOM connections → Cross-BOM connections**: counts (scope links, associations by level, unresolved attempts), the per-inventory-pair
record comparisons (why a pair has or has no record-level candidate), relationship-kind buttons, a family-pair selector, a search box,
25 rows per page, a legend that distinguishes the kinds by line style and label (not colour alone), and a detail panel with both
endpoints, the drawn connection, the facts, the bound evidence records, the related domain checks (open one in Focused gaps) and the
limitations. From any check's details, **Cross-BOM connections of this check** opens the targeted view. Nothing is matched in the
browser: the rows are the validated payload (`tests/ui/unit/bom_connections.test.mjs`).

## Results

**Frigate replay (3bca9b8, recorded):** three established shared scopes (all three inventories record the whole tree `.` at
3bca9b8); no record-to-record candidate; three record-to-observation candidates: the declared `cryptography` requirement
(`docker/main/requirements-wheels.txt:11`) and the CBOM's `cryptography` library record (`/components/1923`; weak, same normalized PyPI
name), and the two `hashlib.sha256` call sites in `frigate/util/runtime_deps.py` (lines 118 and 157) with the AI-BOM record
`env:GITHUB_ENDPOINT` located in the same file (line 140). The MD5 calls in `frigate/detectors/detector_config.py` get **no**
association: cdxgen reported no cryptographic asset (no CBOM record exists) and no AI-BOM record or model reference is located in that
file; their CBOM checks stay unverifiable. The record comparisons say so for each pair. The 469-node / 999-edge graph, the 97 candidates
and every finding are unchanged.

**Controlled synthetic fixture** (`evaluation_data/connections/replay/model-loader`, built by
`tools/demo_replay/build_controlled_fixture.py` from an invented repository with OpenTrace's own collector): three shared scopes and
record-to-record candidates SBOM `cryptography 42.0.5` ↔ CBOM `cryptography` (same package URL) and CBOM `MD5` ↔ AI-BOM `detector.onnx`
(same file `app/model_loader.py`), plus source-level candidates. Run it with
`OPENTRACE_DEMO_REPLAY=$PWD/evaluation_data/connections/replay/model-loader python3 -m opentrace_core.app` (PYTHONPATH `src/core`) and
press **Demo**; the header names the synthetic repository.

**Controlled cases** (`evaluation_data/connections`, byte-identical to the standalone BOMBridge fixtures): S01–S06, A02–A11, G02,
G05, G06 with hand-written expected outcomes; `python3 tools/evaluation/connections/evaluate_connections.py --engine opentrace --root .`
(also `tests/core/bombridge/test_connections.py`). G03 (stale session) and G04 (page boundaries, targeted navigation) are API tests in
`tests/core/app/test_bom_connections.py`.

## Limits

Records are indexed only where the bound bundle carries them (SBOM components only through exact-name lookups; CBOM assets and library
records and AI-BOM model records through their digest-bound document observations). OpenTrace's live collectors do not record Python
imports, so an SBOM↔AI-BOM association needs a shared package URL/name or a shared file in the captured records. Same-file and name
candidates can be numerous; a key with more than 24 endpoints of one family is reported as bounded and not expanded, and at most 500
associations are exported. The absence of a connection is not evidence that no relationship exists.
