// UIP-08/UIP-10 BOM request flow, factored out of app.js so the real sequencing can be exercised with a fake `api` (no DOM, no network).
// Every request is bound to the current epoch, generation and exact UI key (bomKey); the reducer rejects stale responses.
// UIP-10-F1: the Full evidence graph is requested only after the ACCEPTED queue says a comparison is bound. The view switch clears the queue
// (bomContextPatch), so the decision cannot be made at click time; it is made when the queue answer for the exact current view is accepted.
import { bomKey, bomContextPatch, bomAccepted, bomRelatedPatch, bomClear, bomSelectedConnection } from './store.js';

export function createBomFlow({ store, api, qs }) {
  const bomPatch = (patch) => store.dispatch({ type: 'BOM_PATCH', patch });

  async function bomRequest(kind, params) {
    const s = store.get(), e = s.epoch, generation = s.analysis?.generation;
    if (!generation || s.bom8.stale) return;
    const seq = s.bom8.seq[kind] + 1, key = bomKey(s.bom8, kind);
    const stamp = { kind, epoch: e, generation, seq, key };
    store.dispatch({ type: 'BOM_REQUEST', ...stamp });
    const path = { queue: 'bom-candidates', graph: 'bom-graph', related: 'bom-related-checks', conn: 'bom-connections' }[kind];
    try {
      // UIP-12-IR-04: the evidence detail reuses the existing candidate-detail route (same payload the legacy inspector renders)
      const data = await api(kind === 'detail' ? `/api/view/gap?${qs({ id: params.id, generation })}` : `/api/workbench/v1/${path}?${qs({ generation, ...params })}`);
      store.dispatch({ type: 'BOM_LOADED', ...stamp, data });
      // UIP08-IR-03: follow-up work only for a response the reducer accepted; a discarded response triggers nothing.
      if (kind === 'related' && bomAccepted(store.get(), 'related', data) && data.resolution === 'multiple') bomPatch({ popup: 'chooser' });
      if (kind === 'queue' && bomAccepted(store.get(), 'queue', data)) {
        const b = store.get().bom8;
        if (b.view !== 'full') { if (!(b.graph?.scope.kind === 'focused_candidate' && b.graph.scope.candidate_id === b.selected)) loadBomGraph(); }
        else if (data.mode === 'discovery_compared' && !b.graph && !b.req.graph) loadBomGraph();   // F1: the Full graph follows an accepted compared queue
        if (data.mode === 'discovery_compared') loadBomDetail();                                   // the selected (possibly just auto-selected) candidate's evidence
      }
    } catch (err) {
      store.dispatch({ type: 'BOM_FAILED', ...stamp, status: err.status, error: err.status === 404 ? 'The versioned BOM endpoint is unavailable in this build.' : err.message });
    }
  }
  function loadBomQueue() {
    const b = store.get().bom8;
    const family = { software: 'software', crypto: 'cryptography', ai: 'ai_model' }[b.view];
    return bomRequest('queue', { family, filter_group: b.filter === 'all' ? null : b.filter, query: b.q, offset: b.offset, size: 25 });
  }
  function loadBomGraph() {
    const b = store.get().bom8;
    if (b.queue && b.queue.mode !== 'discovery_compared') return;   // no bound comparison, so there is no graph to request; the queue already states why
    if (b.view === 'full') return bomRequest('graph', { scope_kind: 'full_view', group: b.group, query: b.fullQ || '', offset: b.fullOffset });
    if (b.selected) return bomRequest('graph', { scope_kind: 'focused_candidate', candidate_id: b.selected });
  }
  // Requests the evidence detail of the CURRENT selection unless it is loaded or already in flight for exactly this selection (no duplicate, no other candidate's).
  function loadBomDetail() {
    const b = store.get().bom8;
    if (!b.selected || b.stale) return;
    if (b.detail?.candidate?.candidate_id === b.selected || b.req.detail?.key === bomKey(b, 'detail')) return;
    return bomRequest('detail', { id: b.selected });
  }
  // The actual candidate selection (queue row click): clear everything that belongs to the previous candidate, then request this one's graph and evidence.
  function selectBomCandidate(id) {
    bomPatch({ selected: id, selectedRecord: null, related: null, graph: null, detail: null, detailError: null, drawer: true });
    loadBomGraph();
    return loadBomDetail();
  }
  // Choosing a related check from the chooser: exactly that ID, its queue/graph/evidence are requested for the new selection.
  function chooseBomRelated(id) {
    bomPatch(bomRelatedPatch(store.get().bom8, id));
    loadBomQueue(); loadBomGraph();
    return loadBomDetail();
  }
  // Multi-BOM Stage 1/2: one validated page of the bound connection layer (scope links, candidate associations, shared source evidence,
  // unresolved attempts), optionally only the connections of one candidate's records, with the selected connection's detail.
  function loadBomConnections() {
    const b = store.get().bom8;
    const params = { offset: b.connOffset, size: 25 };
    if (b.connKind) params.kind = b.connKind;
    if (b.connPair) params.family_pair = b.connPair;
    const query = b.connQ.trim();
    if (query) params.query = query;
    if (b.connCand) params.candidate_id = b.connCand;
    if (b.connSel) params.connection_id = b.connSel;
    return bomRequest('conn', params);
  }
  function switchBomView(view) {
    if (view === 'connections') { bomPatch({ view, connSel: null, drawer: false }); return loadBomConnections(); }
    bomPatch(bomContextPatch({ view, offset: 0 }));
    return loadBomQueue();     // the Full graph (if any) is requested by the queue's accepted answer, not here
  }
  // From a candidate's details: its own records' cross-BOM connections (a targeted query; the candidate selection is kept for the way back).
  function openBomConnectionsFor(candidateId) {
    bomPatch({ view: 'connections', connCand: candidateId, connOffset: 0, connSel: null, connKind: null, connPair: null, connQ: '', drawer: false });
    return loadBomConnections();
  }
  function inspectConnection(kind, id) {
    const selected = bomSelectedConnection(store.get().bom8);
    if (!selected) return;
    if (kind === 'node' && !selected.graph.nodes.some((node) => node.node_ref === id)) return;
    if (kind === 'edge' && !selected.graph.edges.some((edge) => edge.edge_id === id)) return;
    bomPatch({ connFocus: kind ? { kind, id } : null, drawer: true });
  }
  // From a connection's details: open one related domain check in the Focused gaps view (exactly that candidate id; nothing is rewritten).
  function openBomCheck(id) {
    const r = bomSelectedConnection(store.get().bom8)?.related_checks.find((x) => x.item_id === id);
    if (!r) return;    // only a check the bound connection detail listed; its recorded title, family and state are carried, never invented
    bomPatch({ ...bomClear(), view: 'gaps', offset: 0, filter: 'all', q: '', queue: null, selected: id, drawer: true,
      pin: { item_id: id, assertion_id: null, display_name: r.title, family: r.family, state: r.state, location: null } });
    loadBomQueue(); loadBomGraph();
    return loadBomDetail();
  }
  return { bomRequest, loadBomQueue, loadBomGraph, loadBomDetail, selectBomCandidate, chooseBomRelated, switchBomView, loadBomConnections, openBomConnectionsFor, inspectConnection, openBomCheck };
}
