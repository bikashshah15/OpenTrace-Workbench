"""Bounded Candidate-gap projection over a bound assessment (I8).

Reads the ``discovery`` section the sealed result carries (candidates with the verdict of the assertion each names) and the
evidence records the sealed source bundle holds. The same binding, session and raw-artifact digest checks as ``project`` run
first, so a stale, cancelled or tampered assessment yields typed errors and no data. Nothing here opens a path or runs a rule.
"""
import copy

from .projection import verify_bound
from .types import AdapterError, TypedError

PAGE_LIMIT = 25
EXCERPT_LIMIT = 600
STATE_LABELS = {"supported": "Represented in the BOM", "contradicted": "Not represented in the BOM", "conflicting_evidence": "Conflicting evidence",
                "unverifiable": "Could not be confirmed"}
CATEGORY_LABELS = {"missing_component": "Missing component", "missing_connection": "Missing connection", "missing_bom_document": "Missing BOM document",
                   "unknown_coverage": "Unknown coverage", "invalid_reference": "Invalid reference"}
_STATES = ("supported", "contradicted", "conflicting_evidence", "unverifiable")


def _discovery(assessment, context, artifacts, read_artifact):
    bound, binding, result, _, _ = verify_bound(assessment, context, artifacts, read_artifact)
    d = result.get("discovery")
    if not isinstance(d, dict) or not isinstance(d.get("candidates"), list):
        raise AdapterError([TypedError("invalid_result", "assessment.result.discovery", "discovery_not_present")])
    return bound, binding, result, d


def _coverage(c):
    """The state shown for a candidate: the rule's verdict when one exists, otherwise an explicit coverage state."""
    f = c.get("finding")
    if f:
        return f["state"], STATE_LABELS[f["state"]], f.get("category")
    if c["category"] == "unknown_coverage":
        return "unknown_coverage", "Coverage unknown: not compared", None
    return "no_rule", "No rule verdict", None


MODEL_RULE = "model_identity.declared_in_aibom/1"


def _row(c, inventories):
    state, label, gap_class = _coverage(c)
    if state == "supported" and (c.get("finding") or {}).get("rule_id") == MODEL_RULE:      # UIP-13: agreement is declaration-level, not "represented"
        label = "Declared in the AI-BOM (declaration level)"
    inv = inventories.get(c.get("selected_inventory")) or {}
    return {"candidate_id": c["candidate_id"], "category": c["category"], "category_label": CATEGORY_LABELS[c["category"]], "title": c["title"],
            "location": c.get("evidence_location"), "state": state, "state_label": label, "gap_class": gap_class,
            "bom": {"inventory_id": c.get("selected_inventory"), "label": inv.get("generator") or c.get("selected_inventory"),
                    "kind": inv.get("kind"), "sha256": inv.get("source_sha256")} if c.get("selected_inventory") else None,
            "rule_id": (c.get("finding") or {}).get("rule_id"), "assertion_id": c.get("assertion_id"), "has_evidence": bool(c.get("evidence_ids"))}


def project_gaps(assessment, *, context, artifacts=(), read_artifact=lambda _id: b"", offset=0, limit=PAGE_LIMIT, category=None, state=None, query=None):
    """One bounded page of candidates plus whole-result totals. Typed errors on a stale or altered assessment."""
    if type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= PAGE_LIMIT:
        raise AdapterError([TypedError("invalid_result", "request", "invalid_projection_request")])
    if category is not None and category not in CATEGORY_LABELS or state is not None and state not in _STATES + ("unknown_coverage", "no_rule"):
        raise AdapterError([TypedError("invalid_result", "request", "invalid_projection_request")])
    bound, binding, result, d = _discovery(assessment, context, artifacts, read_artifact)
    inventories = {i["inventory_id"]: i for i in result["capture"]["inventories"] if isinstance(i, dict) and "inventory_id" in i}
    rows = [_row(c, inventories) for c in d["candidates"]]
    totals = {"candidates": len(rows), "by_category": {k: sum(1 for r in rows if r["category"] == k) for k in CATEGORY_LABELS},
              "by_state": {}}
    for r in rows:
        totals["by_state"][r["state"]] = totals["by_state"].get(r["state"], 0) + 1
    q = (query or "").strip().lower()[:80]
    shown = [r for r in rows if (category is None or r["category"] == category) and (state is None or r["state"] == state)
             and (not q or q in r["title"].lower())]
    page = shown[offset:offset + limit]
    return {"status": "compared", "binding": copy.deepcopy(binding), "totals": totals, "filtered_total": len(shown), "offset": offset, "limit": limit,
            "has_more": offset + len(page) < len(shown), "items": page,
            "inputs": copy.deepcopy(d.get("inputs", [])), "ported_scope": list(d.get("ported_scope", [])), "notes": list(d.get("notes", []))}


def _clip(text, n=EXCERPT_LIMIT):
    return text if not isinstance(text, str) or len(text) <= n else text[: n - 1] + "…"


def _evidence_view(e, role):
    o = e.get("observation", {})
    out = {"evidence_id": e["evidence_id"], "role": role, "method": e.get("method"), "origin": e.get("origin"), "limitations": list(e.get("limitations", []))[:6],
           "kind": o.get("kind")}
    if o.get("kind") == "requirement_declaration":
        out.update(source={"file": o["artifact"]["locator"], "file_sha256": o.get("file_sha256")},
                   declarations=[{"line": x.get("line"), "form": x.get("form"), "text": _clip(x.get("original_text")), "marker": x.get("marker"),
                                  "url": _clip(x.get("url"), 160)} for x in o.get("declarations", [])[:6]],
                   file_summary=o.get("file_summary"))
    elif o.get("kind") == "source_excerpt":     # UIP-12: a statically observed source call site; never a CBOM record
        res = o.get("resolution") if isinstance(o.get("resolution"), dict) else {}
        checks = res.get("checks") if isinstance(res.get("checks"), dict) else {}
        mref = res.get("kind") == "model_reference"      # UIP-13: a model reference is a different object from a crypto call site
        out.update(source={"file": (o.get("artifact") or {}).get("locator"), "file_sha256": o.get("file_sha256"), "lines": o.get("lines")},
                   reference_kind="model_reference" if mref else "call_site",
                   model_reference=({k: (_clip(res.get(k), 300) if isinstance(res.get(k), str) else res.get(k) if isinstance(res.get(k), (int, bool, type(None))) else None)
                                     for k in ("locator", "method", "source_kind", "occurrence_id", "ordinal", "gate", "collector")} if mref else None),
                   excerpt=_clip(o.get("excerpt")), excerpt_truncated=bool(o.get("excerpt_truncated")), operation=o.get("operation"),
                   resolution={k: (res.get(k) if isinstance(res.get(k), (str, bool, type(None))) else None)
                               for k in ("call", "algorithm_source", "algorithm_literal", "binding", "binding_status", "imported_name", "local_module_named_hashlib", "collector")},
                   checks={k: v is True for k, v in sorted(checks.items())})
    elif o.get("kind") == "aibom_document":     # UIP-13: what the selected AI-BOM says (identity, producer, binding), separate from the source observation
        doc, counts, b = o.get("document") or {}, o.get("counts") or {}, o.get("binding") or {}
        out.update(document={"format": doc.get("format"), "spec_version": doc.get("spec_version"), "raw_sha256": doc.get("raw_sha256")}, status=o.get("status"),
                   producer=[{"name": t.get("name"), "version": t.get("version")} for t in (o.get("producer") or [])[:3] if isinstance(t, dict)],
                   binding={"level": b.get("level"), "revision": b.get("revision"), "conflicts": [_clip(x, 200) for x in (b.get("conflicts") or [])[:3]],
                            "notes": [_clip(x, 200) for x in (b.get("notes") or [])[:3]]},
                   census={"models": counts.get("models"), "components": counts.get("components_total")})
    elif o.get("kind") == "cbom_document":      # UIP-12: what the selected CBOM says (census and producer), separate from the source observation
        doc, counts = o.get("document") or {}, o.get("counts") or {}
        out.update(document={"format": doc.get("format"), "spec_version": doc.get("spec_version"), "raw_sha256": doc.get("raw_sha256")}, status=o.get("status"),
                   producer=[{"name": t.get("name"), "version": t.get("version")} for t in (o.get("producer") or [])[:3] if isinstance(t, dict)],
                   census={"components": counts.get("components_total"), "assets": counts.get("assets"), "services": counts.get("services"),
                           "library_mentions": counts.get("library_mentions")},
                   scope=(o.get("acquisition_scope") or {}).get("included_paths"))
    elif o.get("kind") == "inventory_name_lookup":
        parse, sf = o.get("parse", {}), o.get("scanned_file", {})
        out.update(inventory={"format": (o.get("inventory") or {}).get("format"), "generator": (o.get("inventory") or {}).get("generator"),
                              "raw_sha256": (o.get("inventory") or {}).get("raw_sha256")},
                   query={"normalized_name": (o.get("query") or {}).get("normalized_name"), "ecosystem": (o.get("query") or {}).get("ecosystem"),
                          "match": (o.get("query") or {}).get("match")},
                   matches=len(o.get("matches", [])), match_names=[m.get("name") for m in o.get("matches", [])[:5]],
                   parse={"complete": parse.get("complete"), "library_components": parse.get("library_components"),
                          "components_total": parse.get("components_total"), "unclassified": parse.get("unclassified_components")},
                   scanned_file={"path": sf.get("path"), "file_records": sf.get("file_components_matching_path_suffix"),
                                 "recorded_sha256": sf.get("recorded_sha256")})
    return out


def project_gap(assessment, *, context, artifacts=(), read_artifact=lambda _id: b"", candidate_id):
    """One candidate with its verdict, rationale and the bounded records its assertion used or excluded."""
    if not isinstance(candidate_id, str) or not 0 < len(candidate_id) <= 80:
        raise AdapterError([TypedError("invalid_result", "request", "invalid_projection_request")])
    bound, binding, result, d = _discovery(assessment, context, artifacts, read_artifact)
    cand = next((c for c in d["candidates"] if c.get("candidate_id") == candidate_id), None)
    if cand is None:
        raise AdapterError([TypedError("invalid_result", "request.candidate_id", "invalid_projection_request:unknown_candidate")])
    inventories = {i["inventory_id"]: i for i in result["capture"]["inventories"] if isinstance(i, dict) and "inventory_id" in i}
    bundle = bound.get("source_bundle") or {}
    ev = {e["evidence_id"]: e for e in bundle.get("evidence", []) if isinstance(e, dict) and "evidence_id" in e}
    finding = next((f for f in result.get("findings", []) if f.get("assertion_id") == cand.get("assertion_id")), None)
    used = [(u["evidence_id"], u.get("role") or "used", u) for u in (finding or {}).get("used_evidence", [])]
    excluded = [(x["evidence_id"], "excluded", x) for x in (finding or {}).get("excluded_evidence", [])]
    records = []
    for eid, role, ref in used + excluded:
        if eid in ev:
            view = _evidence_view(ev[eid], role)
            view["relation"] = ref.get("relation")
            view["reason_code"] = ref.get("reason_code")
            view["reason"] = _clip(ref.get("reason") or ref.get("detail"))
            records.append(view)
    if finding is None:  # an unknown-coverage candidate names no assertion: show the records it cites, labelled as cited
        records = [_evidence_view(ev[eid], "cited") for eid in cand.get("evidence_ids", []) if eid in ev]
    row = _row(cand, inventories)
    row.update(trigger=cand.get("trigger"), proposed_claim=cand.get("proposed_claim"), identity_basis=cand.get("identity_basis"), next_action=cand.get("next_action"),
               scope=cand.get("scope"), reason_codes=(finding or {}).get("reason_codes", []), rationale=_clip((finding or {}).get("rationale"), 900),
               bounded_meaning=(finding or {}).get("bounded_meaning"), not_established=list((finding or {}).get("not_established", []))[:6],
               coverage_contract=(finding or {}).get("coverage_contract"), records=records)
    if str(cand.get("group") or "").startswith("models:"):     # UIP-13: identity of the compared AI-BOM, matching models, cited-but-not-compared occurrences, counts
        have = {r["evidence_id"] for r in records}
        for eid in cand.get("evidence_ids", []):
            if eid not in have and eid in ev and (finding is not None):
                view = _evidence_view(ev[eid], "cited")
                gate = ((ev[eid].get("observation") or {}).get("resolution") or {}).get("gate")
                view["relation"], view["reason_code"], view["reason"] = None, gate, ("not compared: " + gate.replace("_", " ")) if gate else "cited by the candidate"
                records.append(view)
        row["records"] = records
        d = cand.get("detail") if isinstance(cand.get("detail"), dict) else {}
        row["model_detail"] = {k: (v if isinstance(v, (int, bool, type(None))) else _clip(v, 120) if isinstance(v, str) else [_clip(x, 40) for x in v[:6]] if isinstance(v, list) else None)
                               for k, v in sorted(d.items())}
        inv = inventories.get(cand.get("selected_inventory")) or {}
        if inv.get("kind") == "aibom":
            sc = inv.get("scan_scope") if isinstance(inv.get("scan_scope"), dict) else {}
            row["aibom"] = {"inventory_id": inv.get("inventory_id"), "producer": inv.get("generator"), "sha256": inv.get("source_sha256"), "completeness": inv.get("completeness"),
                            "acquisition": {k: (inv.get("acquisition") or {}).get(k) for k in ("outcome", "reason", "version")},
                            "scan_scope": {"revision": sc.get("revision"), "tree_sha": sc.get("tree_sha"), "file_count": sc.get("file_count"), "listing_sha256": sc.get("listing_sha256"),
                                           "paths": [_clip(x, 160) for x in (sc.get("paths") or [])[:20] if isinstance(x, str)]},
                            "limits": ["the scope states what was intended and prepared for the producer, not that it examined every file or reference",
                                       "declaration agreement is not model acquisition, loading, execution or artifact equality, and is not independent corroboration"]}
        cands_ = (finding or {}).get("candidates")
        if isinstance(cands_, list):
            row["matching_models"] = [{"bom_ref": _clip(x.get("bom_ref"), 120), "name": _clip(x.get("name"), 120), "match": x.get("match"), "has_hash": bool(x.get("has_hash")),
                                       "locators": [_clip(u, 300) for u in (x.get("locators") or [])[:5]]} for x in cands_[:20] if isinstance(x, dict)]
            row["matching_models_total"] = len(cands_)
    alias = (finding or {}).get("algorithm_alias")       # UIP-12 (rule /4 only): which spellings were compared and whether the finite mapping was applied
    if isinstance(alias, dict):
        row["algorithm_alias"] = {k: (alias.get(k) if isinstance(alias.get(k), (str, bool, type(None))) else None) for k in ("canonical", "applied", "assertion_value", "source_value", "cbom_value")}
    excluded_assets = (finding or {}).get("excluded_assets")
    if isinstance(excluded_assets, list) and excluded_assets:
        row["excluded_assets"] = [{"name": _clip(x.get("name"), 80), "reason_code": x.get("reason_code"), "detail": _clip(x.get("detail"), 240)} for x in excluded_assets[:6] if isinstance(x, dict)]
    return {"binding": copy.deepcopy(binding), "candidate": row}

# UIP-08: read-only v1 Workbench projections. These are deliberately independent of
# HTTP routing: the server hunk remains queued while the Cisco writer owns server.py.
import hashlib
import re

_BOM_FAMILIES = ("software", "cryptography", "ai_model", "other")
_BOM_STATES = ("supported", "contradicted", "conflicting_evidence", "unverifiable", "unknown_coverage", "no_rule")
_BOM_GROUPS = {"supported": "represented", "contradicted": "not_represented", "conflicting_evidence": "unknown",
               "unverifiable": "unknown", "unknown_coverage": "unknown", "no_rule": "unknown"}
_LOC = re.compile(r"^(.+):([1-9][0-9]*)$")
_ID = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9._:/@+#~=,-]*|[A-Za-z0-9][A-Za-z0-9._:/@+#~=,-]*_<scan-root>/[A-Za-z0-9][A-Za-z0-9._:/@+#~=,-]*)$")


def _bom_id_ok(value):
    return isinstance(value, str) and len(value) <= 160 and bool(_ID.fullmatch(value))


def _bom_ref(record_class, record_id, native):
    return {"record_class": record_class, "record_id": record_id,
            "binding": {"analysis_digest": native["analysis_digest"], "session_id": native["session_id"],
                        "generation": native["generation"], "configuration": native["configuration"],
                        "bundle_sha256": native["bundle_sha256"]}}


def _bom_source(assessment, context, artifacts, read_artifact, workbench_binding):
    bound, native, result, discovery = _discovery(assessment, context, artifacts, read_artifact)
    block = workbench_binding.get("assessment") or {}
    if (block.get("kind") != "discovery" or block.get("validation_digest") != bound["validation_digest"] or block.get("bundle_sha256") != native["bundle_sha256"] or workbench_binding.get("analysis_digest") != native["analysis_digest"] or workbench_binding.get("generation") != native["generation"]):
        raise AdapterError([TypedError("session_mismatch", "workbench_binding", "assessment_binding_mismatch")])
    return native, result, discovery


def _bom_family(candidate, inventories):
    # I8's typed requirements comparison is software even when its selected
    # inventory is absent. Inventory kind corroborates the family; it does not
    # turn an unclassified declaration into a model or crypto comparison.
    if str(candidate.get("group") or "").startswith("requirements:") and candidate.get("category") in ("missing_component", "unknown_coverage"):
        return "software", "typed_metadata"
    if str(candidate.get("group") or "").startswith("crypto:") and candidate.get("category") == "unknown_coverage":
        return "cryptography", "typed_metadata"    # UIP-12: Python hashlib call sites compared with the selected CBOM
    if str(candidate.get("group") or "").startswith("models:") and candidate.get("category") == "unknown_coverage":
        return "ai_model", "typed_metadata"    # UIP-13: static model references compared with the selected AI-BOM
    return "other", "unclassified"


def _bom_location(value):
    if not value:
        return None
    match = _LOC.fullmatch(value)
    path = match.group(1) if match else value
    if not path or len(path) > 512 or any(ord(ch) < 32 for ch in path):
        raise AdapterError([TypedError("invalid_result", "candidate.evidence_location", "path_not_representable")])
    line = int(match.group(2)) if match else None
    return {"path": path, "line_start": line, "line_end": line}


def _bom_item(candidate, native, inventories, node_ids):
    inv = inventories.get(candidate.get("selected_inventory")) or {}
    fam, basis = _bom_family(candidate, inventories)
    state, _, _ = _coverage(candidate)
    has_assertion = bool(candidate.get("assertion_id") and "assertion:" + candidate["assertion_id"] in node_ids)
    evidence = any("evidence:" + eid in node_ids for eid in candidate.get("evidence_ids", []))
    graph_state = "assertion_graph" if has_assertion else "evidence_only" if evidence else "no_graph_collection_task"
    inventory = ({"inventory_id": candidate["selected_inventory"], "kind": inv["kind"], "generator": inv.get("generator") or inv["kind"],
                  "sha256": inv["source_sha256"]} if inv and inv.get("kind") in ("sbom", "cbom", "aibom") else None)
    title = candidate["title"]
    return {"item_id": candidate["candidate_id"], "item_kind": "candidate", "assertion_id": candidate.get("assertion_id"),
            "canonical_ref": _bom_ref("candidate", candidate["candidate_id"], native),
            "display": {"name": title[:256], "raw_title": title[:256]}, "family": fam, "family_basis": basis,
            "category": candidate["category"], "state": state, "filter_group": _BOM_GROUPS[state], "inherited": False,
            "location": _bom_location(candidate.get("evidence_location")), "inventory": inventory,
            "rule_id": (candidate.get("finding") or {}).get("rule_id"), "graph_state": graph_state}


def _bom_rows(native, result, discovery):
    inventories = {i["inventory_id"]: i for i in result["capture"]["inventories"] if isinstance(i, dict) and i.get("inventory_id")}
    node_ids = {n["id"] for n in result["graph"]["nodes"]}
    return [_bom_item(c, native, inventories, node_ids) for c in discovery["candidates"]]


def project_bom_candidates(assessment, *, context, workbench_binding, artifacts=(), read_artifact=lambda _id: b"",
                           offset=0, family=None, filter_group=None, state=None, category=None, query="", capabilities=None):
    """One frozen-schema queue page; existing I8 queue remains byte-for-byte unchanged.

    ``capabilities`` (UIP-10, optional): the four per-family collection/comparison entries a live analysis has computed. Availability is
    never inferred from candidate counts when it is given. With ``None`` (the recorded case, every existing caller) the legacy inference
    below is unchanged."""
    if type(offset) is not int or offset < 0 or offset > 1000000 or family not in (None,) + _BOM_FAMILIES or filter_group not in (None, "represented", "not_represented", "unknown") or state not in (None,) + _BOM_STATES or query is None or not isinstance(query, str) or len(query.strip()) > 80:
        raise AdapterError([TypedError("invalid_result", "request", "invalid_projection_request")])
    native, result, discovery = _bom_source(assessment, context, artifacts, read_artifact, workbench_binding)
    rows = _bom_rows(native, result, discovery)
    totals = {"candidates_total": len(rows), "assertions_unique": len({r["assertion_id"] for r in rows if r["assertion_id"]}),
              "records_total": len(result["graph"]["nodes"]), "relationships_total": len(result["graph"]["edges"]),
              "filtered_total": 0, "family_counts": {k: sum(r["family"] == k for r in rows) for k in _BOM_FAMILIES},
              "state_counts": {k: sum(r["state"] == k for r in rows) for k in _BOM_STATES},
              "filter_group_counts": {k: sum(r["filter_group"] == k for r in rows) for k in ("represented", "not_represented", "unknown")},
              "family_counts_disjoint": True}
    q = query.strip().lower()
    filtered = [r for r in rows if (family is None or r["family"] == family) and (filter_group is None or r["filter_group"] == filter_group)
                and (state is None or r["state"] == state) and (category is None or r["category"] == category)
                and (not q or any(q in str(value or "").lower() for value in
                    (r["display"]["raw_title"], (r["location"] or {}).get("path"),
                     (r["inventory"] or {}).get("inventory_id"), (r["inventory"] or {}).get("generator"))))]
    totals["filtered_total"] = len(filtered)
    supplied = capabilities
    capabilities = []
    for fam in _BOM_FAMILIES:
        count = totals["family_counts"][fam]
        avail = ("completed", None) if count else ("not_run", "not_configured") if fam in ("cryptography", "ai_model") else ("completed_empty", "no_applicable_assets")
        capabilities.append({"family": fam, "state": avail[0], "reason_code": avail[1]})
    if supplied is not None:
        if [c.get("family") for c in supplied] != list(_BOM_FAMILIES):
            raise AdapterError([TypedError("invalid_result", "capabilities", "capabilities_must_cover_each_family_once")])
        capabilities = [dict(c) for c in supplied]
    page = filtered[offset:offset + 25]
    return {"schema": "opentrace.workbench.bom_candidates/1", "binding": copy.deepcopy(workbench_binding),
            "mode": "discovery_compared", "status_detail": None, "capabilities": capabilities, "counts": totals,
            "filters": {"family": family, "filter_group": filter_group, "state": state, "category": category, "query": query.strip()},
            "items": page, "page": {"offset": offset, "size": 25, "has_more": offset + len(page) < len(filtered)}}


def _bom_edge_id(edge, index):
    # The source graph has no edge ID; this stable handle represents its exact tuple and position, not a new relationship.
    key = "|".join(str(edge.get(k, "")) for k in ("from", "to", "key", "type")) + "|" + str(index)
    return "edge:" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


def _bom_graph_member_ids(candidate, result):
    node_ids = {n["id"] for n in result["graph"]["nodes"]}
    ids = set()
    for prefix, value in (("assertion:", candidate.get("assertion_id")), ("entity:", candidate.get("entity_id"))):
        if value and prefix + value in node_ids:
            ids.add(prefix + value)
    ids.update("evidence:" + eid for eid in candidate.get("evidence_ids", []) if "evidence:" + eid in node_ids)
    # Include only recorded entity neighbors of the assertion/candidate entity. A shared inventory evidence record must not pull in other checks.
    anchors = {x for x in ids if x.startswith(("assertion:", "entity:"))}
    for edge in result["graph"]["edges"]:
        for a, b in ((edge["from"], edge["to"]), (edge["to"], edge["from"])):
            if a in anchors and b.startswith("entity:") and b in node_ids:
                ids.add(b)
    return ids


def _bom_node(node, native, *, role="primary", evidence_role=None, state=None, title=None):
    if not _bom_id_ok(node["id"]):
        raise AdapterError([TypedError("invalid_result", "graph.node.id", "id_not_representable_in_bom_graph_v1")])
    kind = node["type"] if node["type"] in ("entity", "evidence", "assertion") else "inventory"
    full = title or node.get("name") or node.get("object") or node.get("source_locator") or node["id"]
    full = str(full).replace("\n", " ").replace("\r", " ")[:256]
    label = full[:120]
    return {"node_id": node["id"], "canonical_ref": _bom_ref("graph_" + kind, node["id"], native), "kind": kind,
            "label": label, "full_label": full, "origin": (node.get("origin") or "recorded_result")[:120],
            "role": role, "evidence_role": evidence_role if kind == "evidence" else None, "state": state if kind == "assertion" else None}


def _bom_edge(edge, index, *, excluded_ids=frozenset(), focused=False):
    incident_excluded = any(x in excluded_ids for x in (edge["from"], edge["to"]))
    role = "excluded" if incident_excluded else "used" if focused and edge.get("used") is True else "context"
    reason = edge.get("reason")
    return {"edge_id": _bom_edge_id(edge, index), "from": edge["from"], "to": edge["to"],
            "type": edge["type"], "label": edge["type"][:120], "role": role,
            "rationale": str(reason).replace("\n", " ")[:400] if reason else None}


def project_bom_graph(assessment, *, context, workbench_binding, artifacts=(), read_artifact=lambda _id: b"",
                      scope_kind="focused_candidate", candidate_id=None, group=None, query="", offset=0):
    if scope_kind not in ("focused_candidate", "group_summary", "full_view") or type(offset) is not int or not 0 <= offset <= 1000000 or group not in (None,) + _BOM_FAMILIES + ("all",) or not isinstance(query, str) or len(query.strip()) > 80:
        raise AdapterError([TypedError("invalid_result", "request", "invalid_projection_request")])
    native, result, discovery = _bom_source(assessment, context, artifacts, read_artifact, workbench_binding)
    node_map = {n["id"]: n for n in result["graph"]["nodes"]}
    raw_edges = result["graph"]["edges"]
    rows = _bom_rows(native, result, discovery)
    selected = None
    if scope_kind == "focused_candidate":
        selected = next((c for c in discovery["candidates"] if c["candidate_id"] == candidate_id), None)
        if selected is None:
            raise AdapterError([TypedError("invalid_result", "request.candidate_id", "unknown_candidate")])
        ids = _bom_graph_member_ids(selected, result)
        chosen = [n for n in result["graph"]["nodes"] if n["id"] in ids]
        if len(chosen) > 80:
            raise AdapterError([TypedError("size_limit", "graph", "focused_nodes_over_limit")])
        excluded = {"evidence:" + e["evidence_id"] for f in result["findings"] if f.get("assertion_id") == selected.get("assertion_id") for e in f.get("excluded_evidence", [])}
        used = {"evidence:" + e["evidence_id"] for f in result["findings"] if f.get("assertion_id") == selected.get("assertion_id") for e in f.get("used_evidence", [])}
        state, _, _ = _coverage(selected)
        nodes = [_bom_node(n, native, evidence_role=("excluded" if n["id"] in excluded else "used" if n["id"] in used else "context") if n["type"] == "evidence" else None,
                           state=state if n["id"] == "assertion:" + str(selected.get("assertion_id")) else None,
                           title=selected["title"] if n["id"] == "assertion:" + str(selected.get("assertion_id")) else None) for n in chosen]
        edges = [_bom_edge(e, i, excluded_ids=excluded, focused=True) for i, e in enumerate(raw_edges) if e["from"] in ids and e["to"] in ids]
        if len(edges) > 160:
            raise AdapterError([TypedError("size_limit", "graph", "focused_edges_over_limit")])
        graph_state = "assertion_graph" if any(n["kind"] == "assertion" for n in nodes) else "evidence_only" if any(n["kind"] == "evidence" for n in nodes) else "no_graph_collection_task"
    elif scope_kind == "group_summary":
        nodes, edges, graph_state = [], [], "not_compared"
    else:
        if candidate_id is not None:
            raise AdapterError([TypedError("invalid_result", "request.candidate_id", "candidate_only_for_focus")])
        if group in (None, "all"):
            scope_ids = set(node_map)
        else:
            scope_ids = set().union(*(_bom_graph_member_ids(c, result) for c, row in zip(discovery["candidates"], rows) if row["family"] == group)) if any(r["family"] == group for r in rows) else set()
        q = query.strip().lower()
        if q:
            matching = {nid for nid in scope_ids if q in nid.lower() or q in str(node_map[nid].get("object", "")).lower() or q in str(node_map[nid].get("source_locator", "")).lower()}
            scope_ids = matching | {other for e in raw_edges for a, other in ((e["from"], e["to"]), (e["to"], e["from"])) if a in matching and other in scope_ids}
        ordered = [n for n in result["graph"]["nodes"] if n["id"] in scope_ids]
        primary = ordered[offset:offset + 100]
        pids = {n["id"] for n in primary}
        neighbors = [n for n in ordered if n["id"] not in pids and any((e["from"] == n["id"] and e["to"] in pids) or (e["to"] == n["id"] and e["from"] in pids) for e in raw_edges)][:50]
        ids = pids | {n["id"] for n in neighbors}
        chosen = primary + neighbors
        nodes = [_bom_node(n, native, role="primary" if n["id"] in pids else "neighbor", evidence_role="context" if n["type"] == "evidence" else None,
                           state=n.get("state") if n["type"] == "assertion" else None) for n in chosen]
        edges = [_bom_edge(e, i) for i, e in enumerate(raw_edges) if e["from"] in ids and e["to"] in ids][:300]
        # If the page has no assertion, it remains a recorded evidence view; no verdict is invented.
        graph_state = "assertion_graph" if any(n["kind"] == "assertion" for n in nodes) else "evidence_only" if any(n["kind"] == "evidence" for n in nodes) else "no_graph_collection_task"
    counts = {"nodes_in_scope": (len(scope_ids) if scope_kind == "full_view" else len(nodes)), "nodes_shown": len(nodes),
              "primary_shown": sum(n["role"] == "primary" for n in nodes), "neighbors_shown": sum(n["role"] == "neighbor" for n in nodes),
              "edges_in_scope": (sum(e["from"] in scope_ids and e["to"] in scope_ids for e in raw_edges) if scope_kind == "full_view" else len(edges)),
              "edges_shown": len(edges), "omitted_nodes": (len(scope_ids) - len(nodes) if scope_kind == "full_view" else 0),
              "omitted_edges": (sum(e["from"] in scope_ids and e["to"] in scope_ids for e in raw_edges) - len(edges) if scope_kind == "full_view" else 0)}
    return {"schema": "opentrace.workbench.bom_graph/1", "binding": copy.deepcopy(workbench_binding),
            "scope": {"kind": scope_kind, "candidate_id": candidate_id, "group": group, "query": query.strip()},
            "graph_state": graph_state, "message_code": "more_evidence_needed" if graph_state in ("evidence_only", "no_graph_collection_task") else None,
            "nodes": nodes, "edges": edges, "records": [{"node_id": n["node_id"], "full_label": n["full_label"]} for n in nodes],
            "page": {"offset": offset, "primary_size": 100} if scope_kind == "full_view" else None,
            "counts": counts, "truncated": bool(counts["omitted_nodes"] or counts["omitted_edges"])}


def project_bom_related_checks(assessment, *, context, workbench_binding, artifacts=(), read_artifact=lambda _id: b"",
                               subject_kind="record", subject_id="", query="", offset=0):
    if subject_kind not in ("record", "relationship") or not isinstance(subject_id, str) or not _bom_id_ok(subject_id) or not isinstance(query, str) or len(query.strip()) > 80 or type(offset) is not int or not 0 <= offset <= 1000000:
        raise AdapterError([TypedError("invalid_result", "request", "invalid_projection_request")])
    native, result, discovery = _bom_source(assessment, context, artifacts, read_artifact, workbench_binding)
    node_map = {n["id"]: n for n in result["graph"]["nodes"]}
    edge_ids = {_bom_edge_id(e, i) for i, e in enumerate(result["graph"]["edges"])}
    if subject_kind == "record" and subject_id not in node_map and subject_id not in {i["inventory_id"] for i in result["capture"]["inventories"]}:
        raise AdapterError([TypedError("invalid_result", "request.subject_id", "unknown_record")])
    if subject_kind == "relationship" and subject_id not in edge_ids:
        raise AdapterError([TypedError("invalid_result", "request.subject_id", "unknown_relationship")])
    rows = _bom_rows(native, result, discovery)
    related = []
    if subject_kind == "record":
        for c, row in zip(discovery["candidates"], rows):
            membership = _bom_graph_member_ids(c, result) | {c.get("selected_inventory"), c.get("assertion_id"), c.get("entity_id")}
            if subject_id in membership:
                related.append({"item_id": row["item_id"], "assertion_id": row["assertion_id"], "display_name": row["display"]["name"],
                                "family": row["family"], "state": row["state"], "location": row["location"]})
    q = query.strip().lower()
    if q:
        related = [r for r in related if q in r["display_name"].lower() or q in (r["location"] or {}).get("path", "").lower()]
    page = related[offset:offset + 20]
    detail = None
    if subject_kind == "record" and not related:
        record = node_map.get(subject_id) or {}
        detail = {"title": str(record.get("name") or record.get("object") or subject_id)[:256],
                  "kinds": [record.get("type") or "inventory"], "provenance": None,
                  "limitations": [str(x)[:400] for x in record.get("limitations", [])[:6]]}
    return {"schema": "opentrace.workbench.bom_related_checks/1", "binding": copy.deepcopy(workbench_binding),
            "subject": {"kind": subject_kind, "id": subject_id, "canonical_ref": _bom_ref("record", subject_id, native) if subject_kind == "record" else None},
            "resolution": "not_applicable" if subject_kind == "relationship" else "none" if not related else "single" if len(related) == 1 else "multiple",
            "related_total": len(related), "items": page, "record_detail": detail,
            "counts": {"total": len(related), "shown": len(page), "truncated": offset + len(page) < len(related)},
            "page": {"offset": offset, "size": 20, "has_more": offset + len(page) < len(related)}}


# ---------------------------------------------------------------------------------------------------------------------------
# Multi-BOM Stage 1/2: cross-BOM connection view over the bound assessment's versioned connection layer (bombridge.connections/1).
# Read-only. Every row is a scope link, association or unresolved attempt the isolated engine exported and the adapter validated
# (references, evidence, inventories, edge endpoints); nothing is matched here. Bounded pages; a selected connection carries its
# endpoints, evidence records, a small graph whose endpoints all exist, and the related domain checks (for navigation only).
_CONN_KINDS = ("shared_scan_scope", "candidate_association", "shared_source_evidence", "unresolved")
_CONN_PAIRS = ("software|cryptography", "software|ai_model", "cryptography|ai_model")
_CONN_PAGE = 25
_CONN_LEGEND = [
    {"type": "shared_scan_scope", "label": "Shared scope", "line": "solid_thick", "meaning": "two captures of one revision with overlapping recorded scopes; inventory comparability only"},
    {"type": "shared_source_evidence", "label": "Shared source evidence", "line": "dotted", "meaning": "one evidence record observes both endpoints; recorded context, not a functional claim"},
    {"type": "candidate_association", "label": "Candidate association", "line": "dashed", "meaning": "a shared identifier, package name or source file; a hypothesis for investigation"},
    {"type": "verified_correspondence", "label": "Existing verified correspondence", "line": "solid_thin", "meaning": "a source-to-BOM rule finding (shown in the evidence graph); unchanged"},
]


def _conn_id(node_id):
    return node_id if _bom_id_ok(node_id) else "node:" + hashlib.sha256(node_id.encode("utf-8")).hexdigest()[:24]


def _conn_text(value, n=256):
    s = str(value if value is not None else "").replace("\n", " ").replace("\r", " ")
    s = "".join(ch for ch in s if ord(ch) >= 32)
    return (s[: n - 1] + "…") if len(s) > n else (s or "—")


def _conn_endpoint(e):
    loc = (e.get("locations") or [None])[0]
    return {"node_ref": _conn_id(e["graph_node_id"]), "class": e["class"], "family": e["family"], "label": _conn_text(e["label"], 120),
            "describe": _conn_text(e.get("describe") or e["class"], 80), "inventory_id": e.get("inventory_id"),
            "record_id": _conn_text(e["record_id"], 256) if e.get("record_id") else None, "origin": _conn_text(e.get("origin") or "captured", 40),
            "location": ({"path": _conn_text(loc["path"], 512), "line_start": loc.get("line_start"), "line_end": loc.get("line_end")} if loc else None),
            "locations_total": len(e.get("locations") or [])}


def _conn_rows(conn, native, ctx_label):
    rows = []
    for s in conn["scope_links"]:
        a, b = s["context_nodes"]
        rows.append({"connection_id": s["link_id"], "kind": "shared_scan_scope", "status": s["status"], "level": "inventory", "families": list(s["families"]),
                     "basis": "shared_scan_scope", "endpoint_a": {"node_ref": _conn_id(a), "class": "inventory_context", "family": s["families"][0], "label": _conn_text(ctx_label.get(a, a), 120),
                                                                  "describe": "inventory (capture context)", "inventory_id": s["between"][0], "record_id": None, "origin": "captured",
                                                                  "location": None, "locations_total": 0},
                     "endpoint_b": {"node_ref": _conn_id(b), "class": "inventory_context", "family": s["families"][1], "label": _conn_text(ctx_label.get(b, b), 120),
                                    "describe": "inventory (capture context)", "inventory_id": s["between"][1], "record_id": None, "origin": "captured", "location": None, "locations_total": 0},
                     "reason_codes": [s["reason_code"]], "rationale": _conn_text(s["rationale"], 400), "evidence_ids": list(s.get("evidence_ids", []))[:12],
                     "origins": ["captured"], "ambiguous": False, "connects_records": False, "revision": s.get("revision"),
                     "shared_paths": [_conn_text(p, 512) for p in s.get("overlap", [])[:12]], "next_step": _conn_text(s["next_step"], 240) if s.get("next_step") else None,
                     "canonical_ref": _bom_ref("connection", s["link_id"], native), "_raw": s})
    for x in conn["associations"]:
        rows.append({"connection_id": x["association_id"], "kind": x["kind"], "status": x["status"], "level": x["level"], "families": list(x["families"]),
                     "basis": x["basis"][0], "endpoint_a": _conn_endpoint(x["endpoint_a"]), "endpoint_b": _conn_endpoint(x["endpoint_b"]),
                     "reason_codes": list(x["reason_codes"])[:8], "rationale": _conn_text(x["rationale"], 400), "evidence_ids": list(x["evidence_ids"])[:12],
                     "origins": [_conn_text(o, 40) for o in x["input_origins"][:4]], "ambiguous": bool(x.get("ambiguous")), "connects_records": bool(x["connects_records"]),
                     "revision": x["capture_context"].get("revision"), "shared_paths": [_conn_text(p, 512) for p in x["capture_context"].get("shared_paths", [])[:12]],
                     "next_step": "inspect both endpoints' evidence; the association is a hypothesis, not a verified relationship",
                     "canonical_ref": _bom_ref("connection", x["association_id"], native), "_raw": x})
    for u in conn["unresolved"]:
        fams = list(u.get("families") or [])
        rows.append({"connection_id": u["attempt_id"], "kind": "unresolved", "status": "unresolved", "level": _conn_text(u["kind"], 40), "families": fams,
                     "basis": _conn_text(u.get("basis") or u["kind"], 40), "endpoint_a": None, "endpoint_b": None, "reason_codes": [u["reason_code"]],
                     "rationale": _conn_text(f"{u['detail']} ({u['count']} attempt(s))", 400), "evidence_ids": list(u.get("evidence_ids", []))[:12], "origins": [],
                     "ambiguous": False, "connects_records": False, "revision": None, "shared_paths": [], "next_step": "no edge is drawn for an unresolved attempt; see the reason",
                     "canonical_ref": _bom_ref("connection", u["attempt_id"], native), "_raw": u})
    return rows


def _conn_pair(families):
    fam = sorted(families, key=("software", "cryptography", "ai_model").index) if all(f in ("software", "cryptography", "ai_model") for f in families) else families
    return "|".join(fam)


def project_bom_connections(assessment, *, context, workbench_binding, artifacts=(), read_artifact=lambda _id: b"",
                            kind=None, family_pair=None, query="", candidate_id=None, connection_id=None, offset=0):
    """One validated page of the cross-BOM connection layer, optionally restricted to one candidate's records (targeted query), with
    the selected connection's detail. Typed errors on a stale or altered assessment; ``not_available`` when no layer was computed."""
    if kind not in (None,) + _CONN_KINDS or family_pair not in (None,) + _CONN_PAIRS or not isinstance(query, str) or len(query.strip()) > 80 \
            or type(offset) is not int or not 0 <= offset <= 1000000 or (candidate_id is not None and not _bom_id_ok(candidate_id)) \
            or (connection_id is not None and not _bom_id_ok(connection_id)):
        raise AdapterError([TypedError("invalid_result", "request", "invalid_projection_request")])
    native, result, discovery = _bom_source(assessment, context, artifacts, read_artifact, workbench_binding)
    conn = result.get("connections")
    base = {"schema": "opentrace.workbench.bom_connections/1", "binding": copy.deepcopy(workbench_binding), "legend": copy.deepcopy(_CONN_LEGEND),
            "filters": {"kind": kind, "family_pair": family_pair, "query": query.strip(), "candidate_id": candidate_id}}
    if not isinstance(conn, dict):
        return {**base, "mode": "not_available", "status_detail": {"code": "connections_not_computed", "message": "This assessment carries no cross-BOM connection layer."},
                "counts": {k: 0 for k in ("scope_established", "scope_unresolved", "associations", "record_to_record", "record_observation", "observation",
                                          "unresolved_groups", "unresolved_attempts", "filtered_total")},
                "items": [], "page": {"offset": offset, "size": _CONN_PAGE, "has_more": False}, "comparisons": [], "selected": None, "note": None}
    ctx_label = {n["node_id"]: n["label"] for n in conn["context_nodes"]}
    rows = _conn_rows(conn, native, ctx_label)
    members = None
    if candidate_id is not None:
        cand = next((c for c in discovery["candidates"] if c["candidate_id"] == candidate_id), None)
        if cand is None:
            raise AdapterError([TypedError("invalid_result", "request.candidate_id", "unknown_candidate")])
        members = _bom_graph_member_ids(cand, result) | {"evidence:" + e for e in cand.get("evidence_ids", [])}
        inv = cand.get("selected_inventory")
        rows = [r for r in rows if (r["kind"] == "shared_scan_scope" and inv in r["_raw"]["between"])
                or (r["kind"] in ("candidate_association", "shared_source_evidence")
                    and ({r["_raw"]["endpoint_a"]["graph_node_id"], r["_raw"]["endpoint_b"]["graph_node_id"]} & members
                         or {"evidence:" + e for e in r["_raw"]["evidence_ids"]} & members))]
    q = query.strip().lower()

    def hay(r):
        parts = [r["connection_id"], r["basis"], r["rationale"]] + r["shared_paths"] + r["evidence_ids"]
        for ep in (r["endpoint_a"], r["endpoint_b"]):
            if ep:
                parts += [ep["label"], ep.get("inventory_id") or "", ep.get("record_id") or "", (ep.get("location") or {}).get("path", "")]
        return " ".join(str(p) for p in parts).lower()
    shown = [r for r in rows if (kind is None or r["kind"] == kind) and (family_pair is None or _conn_pair(r["families"]) == family_pair) and (not q or q in hay(r))]
    if offset % _CONN_PAGE or (offset and offset >= len(shown)):
        raise AdapterError([TypedError("invalid_result", "request.offset", "invalid_projection_request:offset_outside_filtered_rows")])
    page = shown[offset:offset + _CONN_PAGE]
    sm = conn["summary"]
    counts = {"scope_established": sm["scope_links"]["established"], "scope_unresolved": sm["scope_links"]["unresolved"], "associations": sm["associations"],
              "record_to_record": sm["by_level"]["record"], "record_observation": sm["by_level"]["record_observation"], "observation": sm["by_level"]["observation"],
              "unresolved_groups": sm["unresolved_groups"], "unresolved_attempts": sm["unresolved_attempts"], "filtered_total": len(shown)}
    selected = None
    if connection_id is not None:
        row = next((r for r in _conn_rows(conn, native, ctx_label) if r["connection_id"] == connection_id), None)
        if row is None:
            raise AdapterError([TypedError("invalid_result", "request.connection_id", "unknown_record")])
        selected = _conn_detail(row, conn, result, discovery, assessment)
    items = [{k: v for k, v in r.items() if k != "_raw"} for r in page]
    comparisons = [{"pair_id": c["pair_id"], "between": list(c["between"]), "families": list(c["families"]), "status": c["status"], "reason_code": c["reason_code"],
                    "detail": _conn_text(c["detail"], 400), "records_indexed": list(c["records_indexed"]), "record_associations": c["record_associations"]}
                   for c in conn["record_comparisons"][:30]]
    return {**base, "mode": "connections_compared", "status_detail": None, "counts": counts, "items": items,
            "page": {"offset": offset, "size": _CONN_PAGE, "has_more": offset + len(page) < len(shown)}, "comparisons": comparisons, "selected": selected,
            "note": _conn_text(sm["note"], 400)}


def _conn_evidence(e, conn):
    """A compact, bounded view of one bound evidence record (the full record stays in the sealed bundle and the artifacts)."""
    o = e.get("observation") or {}
    art = o.get("artifact") if isinstance(o.get("artifact"), dict) else {}
    lines = o.get("lines") if isinstance(o.get("lines"), list) and len(o.get("lines")) == 2 and all(type(x) is int for x in o["lines"]) else None
    if o.get("kind") == "requirement_declaration":
        ls = [d.get("line") for d in o.get("declarations", []) if isinstance(d, dict) and type(d.get("line")) is int]
        lines = [min(ls), max(ls)] if ls else None
    doc_inv = None
    raw = ((o.get("document") or {}).get("raw_sha256") or (o.get("inventory") or {}).get("raw_sha256"))
    if raw:
        doc_inv = next((n["inventory_id"] for n in conn["context_nodes"] if n.get("node_kind") == "inventory_context" and n.get("source_sha256") == raw), None)
    excerpt = o.get("excerpt") if isinstance(o.get("excerpt"), str) else None
    if o.get("kind") == "requirement_declaration":
        excerpt = "; ".join(str(d.get("original_text")) for d in o.get("declarations", [])[:3] if isinstance(d, dict)) or None
    return {"evidence_id": _conn_text(e["evidence_id"], 160), "kind": _conn_text(o.get("kind") or "observation", 64), "method": _conn_text(e.get("method"), 120),
            "origin": _conn_text(e.get("origin") or "captured", 40),
            "source": ({"path": _conn_text(art["locator"], 512), "lines": lines, "file_sha256": o.get("file_sha256") if isinstance(o.get("file_sha256"), str) and len(o["file_sha256"]) == 64 else None}
                       if isinstance(art.get("locator"), str) else None),
            "document_inventory": doc_inv, "excerpt": _conn_text(excerpt, 600) if excerpt else None,
            "limitations": [_conn_text(x, 240) for x in (e.get("limitations") or [])[:4]]}


def _conn_detail(row, conn, result, discovery, assessment):
    """Endpoints, bounded evidence records, a small graph (all endpoints exist) and the related domain checks of one connection."""
    raw = row["_raw"]
    bundle = assessment.source_bundle or {}
    ev = {e["evidence_id"]: e for e in bundle.get("evidence", []) if isinstance(e, dict) and "evidence_id" in e}
    records = [_conn_evidence(ev[e], conn) for e in row["evidence_ids"][:8] if e in ev]
    node_label = {n["id"]: (n.get("name") or n.get("source_locator") or n["id"]) for n in result["graph"]["nodes"]}
    node_label.update({n["node_id"]: n["label"] for n in conn["context_nodes"]})
    kind_of = {n["node_id"]: n["node_kind"] for n in conn["context_nodes"]}
    if row["kind"] == "unresolved":
        nodes_ids, edges = [], []
    else:
        if row["kind"] == "shared_scan_scope":
            ends = list(raw["context_nodes"])
        else:
            ends = [raw["endpoint_a"]["graph_node_id"], raw["endpoint_b"]["graph_node_id"]]
        nodes_ids = list(ends)
        edges = [e for e in conn["edges"] if e["ref"] == row["connection_id"]]
        for e in conn["edges"]:
            if e["type"] in ("recorded_in", "backed_by") and e["from"] in ends and len(nodes_ids) < 14:
                if e["to"] not in nodes_ids:
                    nodes_ids.append(e["to"])
                edges.append(e)
        for eid in row["evidence_ids"][:6]:
            nid = "evidence:" + eid
            if nid in node_label and nid not in nodes_ids and len(nodes_ids) < 16:
                nodes_ids.append(nid)
        present = set(nodes_ids)
        for i, e in enumerate(result["graph"]["edges"]):
            if e["type"] == "observes" and e["from"] in present and e["to"] in present and len(edges) < 32:
                edges.append({"edge_id": _bom_edge_id(e, i), "from": e["from"], "to": e["to"], "type": "observes", "status": "recorded", "ref": None, "label": "observes"})
    def nkind(n):
        if n in kind_of:
            return kind_of[n]
        return "evidence" if n.startswith("evidence:") else "entity"
    nodes = [{"node_ref": _conn_id(n), "kind": nkind(n), "label": _conn_text(node_label.get(n, n), 120)} for n in nodes_ids]
    gedges = [{"edge_id": _conn_text(e["edge_id"], 160), "from": _conn_id(e["from"]), "to": _conn_id(e["to"]), "type": e["type"], "status": e["status"],
               "label": _conn_text(e.get("label") or e["type"], 120)} for e in edges if e["from"] in nodes_ids and e["to"] in nodes_ids]
    related, seen = [], set()
    ends_set = set(nodes_ids)
    assertion_ids = {a["assertion_id"] for a in raw.get("related_assertions", [])} if isinstance(raw, dict) else set()
    for c in discovery["candidates"]:
        m = _bom_graph_member_ids(c, result)
        if (m & ends_set) or (c.get("assertion_id") in assertion_ids):
            if c["candidate_id"] in seen:
                continue
            seen.add(c["candidate_id"])
            state, _, _ = _coverage(c)
            fam, _ = _bom_family(c, {})
            related.append({"item_id": c["candidate_id"], "title": _conn_text(c["title"], 256), "family": fam, "state": state})
            if len(related) >= 10:
                break
    out = {k: v for k, v in row.items() if k != "_raw"}
    out.update(limitations=[_conn_text(x, 400) for x in (raw.get("limitations") or ["no edge is drawn for an unresolved attempt"])[:8]],
               evidence=records, graph={"nodes": nodes, "edges": gedges}, related_checks=related,
               examples=[_conn_text(x.get("detail"), 400) for x in raw.get("examples", [])[:3]] if row["kind"] == "unresolved" else [])
    return out
