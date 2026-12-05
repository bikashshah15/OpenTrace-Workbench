// Multi-BOM Stage 1/2: the cross-BOM connection view renders the validated bom_connections/1 payload only — no relationship is invented in the
// client; relationship kinds are distinguished by label and line style; unresolved attempts draw no edge; the request identity is generation-bound.
// Pure string renderers and the real request flow with a fake api: no browser or network. Run: node --test tests/ui/unit/
import test from 'node:test';
import assert from 'node:assert/strict';
import { createStore, initial, bomKey, freshBom8 } from '../../../src/ui/lib/store.js';
import { createBomFlow } from '../../../src/ui/lib/bom_flow.js';
import { renderBomWorkspace, connAssistantSelection, connGraphSvg, connLegend } from '../../../src/ui/components/gaps.js';

const LEGEND = [{ type: 'shared_scan_scope', label: 'Shared scope', line: 'solid_thick', meaning: 'inventory comparability only' },
  { type: 'shared_source_evidence', label: 'Shared source evidence', line: 'dotted', meaning: 'one evidence record observes both' },
  { type: 'candidate_association', label: 'Candidate association', line: 'dashed', meaning: 'a hypothesis for investigation' },
  { type: 'verified_correspondence', label: 'Existing verified correspondence', line: 'solid_thin', meaning: 'a rule finding; unchanged' }];
const ep = (node_ref, cls, family, label, extra = {}) => ({ node_ref, class: cls, family, label, describe: cls.replaceAll('_', ' '), inventory_id: null, record_id: null, origin: 'captured', location: null, locations_total: 0, ...extra });
const SCOPE = { connection_id: 'scope:aaaa', kind: 'shared_scan_scope', status: 'established', level: 'inventory', families: ['software', 'cryptography'], basis: 'shared_scan_scope',
  endpoint_a: ep('inventory:inv:sbom', 'inventory_context', 'software', 'SBOM · syft'), endpoint_b: ep('inventory:inv:cbom', 'inventory_context', 'cryptography', 'CBOM · cdxgen'),
  reason_codes: ['same_revision_overlapping_scope'], rationale: 'Both captures record revision abc.', evidence_ids: [], origins: ['captured'], ambiguous: false, connects_records: false,
  revision: 'a'.repeat(40), shared_paths: ['.'], next_step: null };
const ASSOC = { ...SCOPE, connection_id: 'assoc:bbbb', kind: 'candidate_association', status: 'candidate', level: 'record_observation', families: ['cryptography', 'ai_model'], basis: 'shared_source_location',
  endpoint_a: ep('entity:md5', 'source_observation', 'cryptography', 'hashlib.md5 at app/x.py:18', { location: { path: 'app/x.py', line_start: 18, line_end: 18 }, locations_total: 1 }),
  endpoint_b: ep('record:1234', 'inventory_record', 'ai_model', 'detector.onnx', { inventory_id: 'inv:aibom', record_id: 'model/detector.onnx' }),
  reason_codes: ['same_source_file'], rationale: 'Same file.', evidence_ids: ['ev-call', 'ev-aibom'], shared_paths: ['app/x.py'],
  next_step: 'Inspect both endpoints.' };
const UNRES = { ...SCOPE, connection_id: 'unres:cccc', kind: 'unresolved', status: 'unresolved', level: 'shared_scan_scope', families: [], basis: 'shared_scan_scope', endpoint_a: null, endpoint_b: null,
  reason_codes: ['revision_mismatch'], rationale: 'different revisions (2 attempt(s))', shared_paths: [], revision: null };
const SELECTED = { ...ASSOC, limitations: ['no functional relationship, data flow, model loading, runtime use or integrity protection is established'],
  evidence: [{ evidence_id: 'ev-call', kind: 'source_excerpt', method: 'python-ast-call-site', origin: 'captured', source: { path: 'app/x.py', lines: [18, 18], file_sha256: 'f'.repeat(64) }, document_inventory: null, excerpt: 'hashlib.md5(x)', limitations: [] }],
  graph: { nodes: [{ node_ref: 'entity:md5', kind: 'entity', label: 'hashlib.md5' }, { node_ref: 'record:1234', kind: 'inventory_record', label: 'detector.onnx' }, { node_ref: 'inventory:inv:aibom', kind: 'inventory_context', label: 'AI-BOM' }],
           edges: [{ edge_id: 'conn:1', from: 'entity:md5', to: 'record:1234', type: 'candidate_association', status: 'candidate', label: 'Candidate association' },
                   { edge_id: 'conn:2', from: 'record:1234', to: 'inventory:inv:aibom', type: 'recorded_in', status: 'context', label: 'Recorded in (context)' }] },
  related_checks: [{ item_id: 'cand:unknown_coverage:1', title: 'md5 call site compared with the CBOM', family: 'cryptography', state: 'unverifiable' }], examples: [] };
const PAYLOAD = { schema: 'opentrace.workbench.bom_connections/1', mode: 'connections_compared', status_detail: null, legend: LEGEND, note: 'Connection counts are separate from verification findings.',
  filters: { kind: null, family_pair: null, query: '', candidate_id: null }, counts: { scope_established: 1, scope_unresolved: 0, associations: 1, record_to_record: 0, record_observation: 1, observation: 0, unresolved_groups: 1, unresolved_attempts: 2, filtered_total: 3 },
  items: [SCOPE, ASSOC, UNRES], page: { offset: 0, size: 25, has_more: false }, comparisons: [{ pair_id: 'records:1', between: ['inv:cbom', 'inv:aibom'], families: ['cryptography', 'ai_model'], status: 'compared', reason_code: 'no_qualifying_shared_evidence', detail: 'no shared identifier', records_indexed: [1, 1], record_associations: 0 }], selected: null };
const state = (patch) => ({ ...initial(), epoch: 1, analysis: { generation: 4, identity: { owner: 'acme', name: 'w', commit: 'c'.repeat(40) } }, workbench: { ...initial().workbench, tab: 'bom' }, bom8: { ...freshBom8(), view: 'connections', ...patch } });

test('the connection view lists exactly the payload rows with their kind, status and basis', () => {
  const html = renderBomWorkspace(state({ conn: PAYLOAD }));
  assert.match(html, /data-bom-view="connections"/);
  const rows = [...html.matchAll(/data-action="bom-conn-select" data-id="([^"]+)"[^>]*data-kind="([^"]+)" data-status="([^"]+)"/g)].map((m) => m.slice(1));
  assert.deepEqual(rows, [['scope:aaaa', 'shared_scan_scope', 'established'], ['assoc:bbbb', 'candidate_association', 'candidate'], ['unres:cccc', 'unresolved', 'unresolved']]);
  assert.match(html, /1 shared scan scope\(s\) established/);
  assert.match(html, /0 record ↔ record, 1 record ↔ source observation/);
  assert.doesNotMatch(html, /data-status="(verified|supported|contradicted)"/);   // a connection never carries a finding state
});

test('the legend distinguishes the four kinds by label and line style, not colour alone', () => {
  const html = connLegend(LEGEND);
  for (const [type, dash] of [['shared_scan_scope', ''], ['shared_source_evidence', '2 4'], ['candidate_association', '8 5'], ['verified_correspondence', '']]) {
    const m = html.match(new RegExp(`data-type="${type}"[\\s\\S]*?stroke-width="([\\d.]+)" stroke-dasharray="([^"]*)"[\\s\\S]*?<strong>([^<]+)</strong>`));
    assert.ok(m, type); assert.equal(m[2], dash, type);
  }
  assert.notEqual(html.match(/data-type="shared_scan_scope"[\s\S]*?stroke-width="([\d.]+)"/)[1], html.match(/data-type="verified_correspondence"[\s\S]*?stroke-width="([\d.]+)"/)[1]);
  assert.doesNotMatch(html, /stroke="(?!currentColor)/);
});

test('a selected connection shows endpoints, evidence, related checks and limitations, and its graph only uses payload edges', () => {
  const html = renderBomWorkspace(state({ conn: { ...PAYLOAD, selected: SELECTED }, connSel: 'assoc:bbbb' }));
  assert.match(html, /data-connection="assoc:bbbb"/);
  assert.match(html, /record model\/detector\.onnx/);
  assert.match(html, /app\/x\.py:18/);
  assert.match(html, /data-evidence="ev-call"/);
  assert.deepEqual([...html.matchAll(/data-question="([^"]+)"/g)].map((m) => m[1]),
    ['what_is_this', 'why_here', 'comparison_established', 'what_unknown']);
  assert.match(html, /A verified relationship requires further evidence/);
  assert.match(html, /<h3>Next step<\/h3><p>Inspect both endpoints\.<\/p>/);
  assert.match(html, /data-action="ask">Explain this<\/button>/);
  const disclosure = html.match(/<details class="ot-insp-allev ot-conn-related"><summary>Related domain checks \(1\)<\/summary>([\s\S]*?)<\/details>/);
  assert.ok(disclosure);
  assert.match(disclosure[1], /data-action="bom-conn-check" data-id="cand:unknown_coverage:1"/);
  assert.match(html, /unverifiable \(existing check, unchanged\)/);
  assert.match(html, /no functional relationship/);
  const svg = connGraphSvg(SELECTED);
  assert.deepEqual([...svg.matchAll(/data-edge-type="([^"]+)"/g)].map((m) => m[1]), ['candidate_association', 'recorded_in']);
  assert.equal([...svg.matchAll(/data-node-kind=/g)].length, 3);
});

test('an unresolved attempt draws no edge and the empty and unavailable states are stated', () => {
  assert.match(connGraphSvg({ ...SELECTED, kind: 'unresolved', graph: { nodes: [], edges: [] } }), /No edge is drawn for an unresolved attempt/);
  const unresolved = { ...UNRES, graph: { nodes: [], edges: [] }, evidence: [], related_checks: [] };
  const html = renderBomWorkspace(state({ conn: { ...PAYLOAD, selected: unresolved }, connSel: UNRES.connection_id }));
  assert.match(html, /The comparison could not establish the requested connection/);
  assert.doesNotMatch(html, /Related domain checks/);
  assert.match(renderBomWorkspace(state({ conn: { ...PAYLOAD, items: [], counts: { ...PAYLOAD.counts, filtered_total: 0 } } })), /not evidence that no relationship exists/);
  assert.match(renderBomWorkspace(state({ conn: { ...PAYLOAD, mode: 'not_available', status_detail: { code: 'connections_not_computed', message: 'This assessment carries no cross-BOM connection layer.' }, items: [] } })), /carries no cross-BOM connection layer/);
  assert.match(renderBomWorkspace(state({ conn: PAYLOAD, connCand: 'cand:x' })), /data-conn-candidate="cand:x"[\s\S]*bom-conn-clear-cand/);
});

test('the graph inspector uses direct evidence links and keeps other evidence in the connection overview', () => {
  const selected = {
    ...SELECTED,
    evidence: [...SELECTED.evidence, {
      evidence_id: 'ev-aibom', kind: 'aibom_document', method: 'intake', origin: 'captured',
      document_inventory: 'inv:aibom', source: null, excerpt: 'AI-BOM document', limitations: [],
    }],
    graph: {
      nodes: [...SELECTED.graph.nodes,
        { node_ref: 'evidence:ev-call', kind: 'evidence', label: 'Call-site excerpt' }],
      edges: [...SELECTED.graph.edges,
        { edge_id: 'ev-edge', type: 'observes', from: 'evidence:ev-call', to: 'entity:md5', status: 'recorded', label: 'Observes' }],
    },
  };
  const render = (connFocus) => renderBomWorkspace(state({
    conn: { ...PAYLOAD, selected }, connSel: selected.connection_id, connFocus,
  }));
  const overall = render(null);
  const node = render({ kind: 'node', id: 'entity:md5' });
  assert.match(overall, /Evidence for this connection/);
  assert.match(overall, /Show all evidence \(2\)/);
  assert.match(node, /Evidence for this graph item/);
  assert.match(node, /It is an endpoint of the selected connection/);
  assert.match(node, /Next step<\/h3><p>Expand Show all evidence/);
  assert.match(node, /data-evidence="ev-call"/);
  assert.doesNotMatch(node, /data-evidence="ev-aibom"/);
  assert.match(node, /data-id="entity:md5" data-fk="conn-node-0"[^>]*aria-pressed="true"/);
  assert.match(node, /data-id="entity:md5" data-fk="conn-card-0"[^>]*aria-pressed="true"/);
  assert.match(render({ kind: 'node', id: 'inventory:inv:aibom' }), /data-evidence="ev-aibom"/);
  const edge = render({ kind: 'edge', id: 'conn:2' });
  assert.match(edge, /Recorded in \(context\)/);
  assert.match(edge, /The graph records which inventory contains the item/);
  assert.doesNotMatch(edge, /data-evidence=/);
  assert.match(edge, /Connection overview for the connection’s evidence/);
  assert.match(edge, /Next step<\/h3><p>Open Connection overview/);
});

test('Explain this adopts the connection, exact graph item, or primary relationship overview', () => {
  const bom = state({ conn: { ...PAYLOAD, selected: SELECTED }, connSel: ASSOC.connection_id }).bom8;
  const select = (kind, id) => connAssistantSelection({ ...bom, connFocus: { kind, id } });
  assert.deepEqual(connAssistantSelection(bom), { kind: 'cross_bom_connection', id: ASSOC.connection_id, label: 'Candidate association' });
  assert.deepEqual(select('node', 'entity:md5'), { kind: 'cross_bom_connection', id: 'assoc:bbbb|node|entity:md5', label: 'hashlib.md5' });
  assert.equal(select('edge', 'conn:2').id, 'assoc:bbbb|edge|conn:2');
  assert.equal(select('edge', 'conn:1').id, ASSOC.connection_id);
  assert.equal(connAssistantSelection({ ...bom, stale: true }), null);
});

test('graph selections are local to the loaded connection and never request data', () => {
  const store = createStore(state({
    conn: { ...PAYLOAD, selected: SELECTED }, connSel: SELECTED.connection_id,
  }));
  const flow = createBomFlow({ store, api: () => assert.fail('unexpected API request') });
  flow.inspectConnection('node', 'missing');
  assert.equal(store.get().bom8.connFocus, null);
  flow.inspectConnection('node', 'entity:md5');
  assert.deepEqual(store.get().bom8.connFocus, { kind: 'node', id: 'entity:md5' });
  assert.equal(store.get().bom8.drawer, true);
  flow.inspectConnection('edge', 'conn:1');
  assert.deepEqual(store.get().bom8.connFocus, { kind: 'edge', id: 'conn:1' });
  flow.inspectConnection();
  assert.equal(store.get().bom8.connFocus, null);
  flow.inspectConnection('node', 'entity:md5');
  store.dispatch({ type: 'BOM_PATCH', patch: { connSel: SCOPE.connection_id } });
  assert.equal(store.get().bom8.connFocus, null);
  assert.equal(store.get().bom8.drawer, false);
  assert.doesNotMatch(renderBomWorkspace(store.get()), /data-connection="assoc:bbbb"/);
  flow.inspectConnection('node', 'entity:md5');
  assert.equal(store.get().bom8.connFocus, null);
});

test('the request flow sends generation-bound connection requests and drops stale answers', async () => {
  const calls = [];
  const store = createStore({ ...state({}), bom8: { ...freshBom8(), view: 'gaps' } });
  let release; const gate = new Promise((r) => { release = r; });
  const api = async (url) => { calls.push(url); await gate; return PAYLOAD; };
  const qs = (o) => Object.entries(o).filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&');
  const flow = createBomFlow({ store, api, qs });
  const p1 = flow.switchBomView('connections');
  store.dispatch({ type: 'BOM_PATCH', patch: { connKind: 'candidate_association' } });   // the view moved on before the first answer
  const p2 = flow.loadBomConnections();
  release(); await Promise.all([p1, p2]);
  assert.match(calls[0], /^\/api\/workbench\/v1\/bom-connections\?generation=4&offset=0&size=25$/);
  assert.match(calls[1], /kind=candidate_association/);
  assert.equal(store.get().bom8.conn, PAYLOAD);   // only the answer for the current key is kept
  assert.notEqual(bomKey(store.get().bom8, 'conn'), bomKey({ ...store.get().bom8, connKind: null }, 'conn'));
  flow.openBomConnectionsFor('cand:missing_component:1');
  assert.match(calls.at(-1), /candidate_id=cand%3Amissing_component%3A1/);
});
