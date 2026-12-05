"""Multi-BOM Stage 1/2: validator for the additive ``opentrace.workbench.bom_connections/1`` contract.

Kept outside the frozen v1 set on purpose: the schema lives in ``contracts/workbench/v1/schemas/connections/`` with its own request
definition and limits, so the twelve frozen schemas, ``limits.json`` and ``view_contracts.py`` (protected surfaces) stay byte-identical.
The structural interpreter, binding check, link check and typed errors are reused from ``view_contracts`` unchanged; the semantic
invariants below are specific to the connection payload. No I/O except loading the schema once; no engine import; no network.
"""
import re

from . import view_contracts as vc

NAME = "connections/bom_connections"
SCHEMA_ID = "opentrace.workbench.bom_connections/1"
_INT_RE = re.compile(r"^[0-9]{1,9}(?!\n)$")
_CONN_STATUS = {"shared_scan_scope": {"established", "unresolved"}, "candidate_association": {"candidate"},
                "shared_source_evidence": {"recorded"}, "unresolved": {"unresolved"}}
_FAMILY_ORDER = ("software", "cryptography", "ai_model")
LEGEND_TYPES = ["shared_scan_scope", "shared_source_evidence", "candidate_association", "verified_correspondence"]


def limits():
    return vc._schema(NAME)["$defs"]["limits"]["const"]


def validate_request(params):
    """Normalize and validate the query (decimal strings or ints; a repeated parameter is refused). Raises vc.ContractError."""
    schema = vc._schema(NAME)["$defs"]["request"]
    out = {}
    for name, value in params.items():
        if isinstance(value, (list, tuple)):
            if len(value) != 1:
                vc._fail("invalid_request", "duplicate_parameter", name, "parameter repeated")
            value = value[0]
        prop = schema["properties"].get(name)
        if prop is None:
            vc._fail("invalid_request", "unknown_parameter", name, "unknown parameter")
        if prop.get("type") == "integer" or isinstance(prop.get("const"), int):
            if isinstance(value, str):
                if not _INT_RE.match(value):
                    vc._fail("invalid_request", "type_error", name, "decimal integer expected")
                value = int(value)
            elif not isinstance(value, int) or isinstance(value, bool):
                vc._fail("invalid_request", "type_error", name)
        elif isinstance(value, str) and name == "query":
            value = value.strip()
        out[name] = value
    if "schema_version" in out and out["schema_version"] != 1:
        vc._fail("unsupported_version", "schema_version", "schema_version", "only schema_version 1 is served")
    out.setdefault("offset", 0)
    out.setdefault("query", "")
    vc._structural(schema, out, "", "invalid_request")
    return out


def semantic(p):
    need, unique = vc._need, vc._unique
    items, c, page, f = p["items"], p["counts"], p["page"], p["filters"]
    unique(items, "connection_id", "duplicate_id", "/items")
    need([x["type"] for x in p["legend"]] == LEGEND_TYPES, "legend", "/legend", "every relationship kind has its own legend entry")
    if p["mode"] == "not_available":
        need(items == [] and p["selected"] is None and p["comparisons"] == [] and all(v == 0 for v in c.values()) and p["status_detail"] is not None,
             "not_available_shape", "/items", "no connection layer, no rows")
    else:
        need(p["status_detail"] is None, "status_detail", "/status_detail")
    need(len(items) <= c["filtered_total"], "filtered_total", "/counts/filtered_total")
    vc._page_offset(page["offset"], page["size"], c["filtered_total"], "/page/offset")
    need(page["has_more"] == (page["offset"] + len(items) < c["filtered_total"]), "has_more", "/page")
    for i, r in enumerate(list(items) + ([p["selected"]] if p["selected"] else [])):
        path = "/items/%d" % i if i < len(items) else "/selected"
        need(r["status"] in _CONN_STATUS[r["kind"]], "connection_status", path, "a candidate is never a verdict; statuses stay within their kind")
        eps = [r["endpoint_a"], r["endpoint_b"]]
        if r["kind"] == "unresolved":
            need(eps == [None, None] and not r["connects_records"], "unresolved_shape", path, "an unresolved attempt has no endpoints and no edge")
        else:
            need(None not in eps, "endpoints", path)
            classes = {e["class"] for e in eps if e}
            if r["kind"] == "shared_scan_scope":
                need(classes == {"inventory_context"} and not r["connects_records"], "scope_shape", path, "a shared scope relates inventories only")
            else:
                need("inventory_context" not in classes, "association_endpoints", path)
                need(r["connects_records"] == (classes == {"inventory_record"}), "connects_records", path,
                     "connects_records is true exactly for two inventory-record endpoints")
                need(eps[0]["family"] != eps[1]["family"], "cross_family", path, "an association joins two BOM families")
        if i < len(items) and f["kind"] is not None:
            need(r["kind"] == f["kind"], "filter_predicate", path)
        if i < len(items) and f["family_pair"] is not None:
            need("|".join(sorted(r["families"], key=_FAMILY_ORDER.index)) == f["family_pair"], "filter_predicate", path)
    sel = p["selected"]
    if sel is not None:
        unique(sel["graph"]["nodes"], "node_ref", "duplicate_id", "/selected/graph/nodes")
        refs = {n["node_ref"] for n in sel["graph"]["nodes"]}
        for j, e in enumerate(sel["graph"]["edges"]):
            need(e["from"] in refs and e["to"] in refs, "edge_endpoint", "/selected/graph/edges/%d" % j)
        if sel["kind"] == "unresolved":
            need(sel["graph"]["nodes"] == [] and sel["graph"]["edges"] == [], "unresolved_graph", "/selected/graph")
        else:
            ends = {sel["endpoint_a"]["node_ref"], sel["endpoint_b"]["node_ref"]}
            need(ends <= refs and any(e["type"] == sel["kind"] and {e["from"], e["to"]} == ends for e in sel["graph"]["edges"]),
                 "selected_edge", "/selected/graph", "the selected connection is drawn between its own endpoints")


def validate_payload(payload, *, request=None, expected_binding=None):
    """Structural, semantic, request generation, binding (every canonical_ref), links, then the byte ceiling. Raises vc.ContractError."""
    vc._structural(vc._schema(NAME), payload, "", "projection_failed")
    semantic(payload)
    if request is not None and request.get("generation") != payload["binding"]["generation"]:
        raise vc.ContractError("stale_generation", "invariant:generation", "/binding/generation", "payload generation differs from the request")
    vc.check_binding("bom_connections", payload, expected_binding)
    vc.check_links(payload)
    n = len(vc.canonical_bytes(payload))
    cap = min(limits()["payload_max_bytes"], vc.LIMITS["response_max_bytes"])
    if n > cap:
        raise vc.ContractError("response_too_large", "bound_exceeded", "", "%d bytes exceeds the %d byte ceiling for bom_connections" % (n, cap))
