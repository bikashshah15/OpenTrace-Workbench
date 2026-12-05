"""Cross-BOM connection layer (``bombridge.connections/1``): shared scan scope and evidence-backed candidate associations.

Derived output, computed from a bundle that has already been validated, after the source-to-BOM rules have run. Nothing here
changes a finding, the admissible evidence of a rule, or the four finding states; a candidate is not a fifth state.

Three relationship kinds are kept apart:

  shared_scan_scope       two acquired inventories of different BOM families record the same revision and their recorded scan
                          scopes overlap (path-component aware). Inventory-level comparability only; it connects no record.
  candidate_association   two endpoints of different BOM families share an exact compatible identifier (package URL, URL), a
                          compatible normalized package name (weak), or the same repository-relative source file at the same
                          pinned revision. An association hypothesis for investigation, not identity, function or data flow.
  shared_source_evidence  one bound evidence record explicitly observes both endpoints. Shared evidence context, recorded with
                          its origin (a curated 'observes' list stays labelled curated); not a functional claim.

Endpoints are actual records or observations, never invented:
  inventory_record    a record of an acquired SBOM/CBOM/AI-BOM, bound to the inventory by the captured document digest
                      (an entity whose source names the inventory and bom-ref/raw pointer, a model/asset/library record of a
                      document observation, or a component returned by an exact SBOM name lookup);
  source_observation  an observed source entity or observation (requirement declaration, call site, model reference, ...),
                      with its file, lines, file digest and revision;
  inventory_context   the acquired inventory itself (capture metadata), used only by shared_scan_scope.

Comparisons use deterministic indexes (identifier, package name, revision+path, evidence id), never a Cartesian product of all
records. A key whose per-family collision set exceeds GROUP_LIMIT is reported as bounded, not expanded. Anything that cannot be
attributed without guessing (unsafe path, unbound document, revision mismatch, conflicting digests or versions) is reported as
unresolved with a reason and produces no edge.
"""

import hashlib
import json
import re
from urllib.parse import unquote

SCHEMA = "bombridge.connections/1"
FAMILY_OF_KIND = {"sbom": "software", "cbom": "cryptography", "aibom": "ai_model"}
FAMILIES = ("software", "cryptography", "ai_model")
FAMILY_LABEL = {"software": "SBOM", "cryptography": "CBOM", "ai_model": "AI-BOM"}
FAMILY_NAME = {"software": "software", "cryptography": "cryptography", "ai_model": "AI-model"}
FAMILY_PAIRS = (("software", "cryptography"), ("software", "ai_model"), ("cryptography", "ai_model"))
BASES = ("shared_exact_identifier", "shared_name", "shared_source_location", "explicit_shared_evidence")
GROUP_LIMIT = 24            # endpoints of one family under one index key that are expanded into pairs
ASSOCIATION_LIMIT = 500     # associations exported (deterministic prefix); the remainder is disclosed as omitted
UNRESOLVED_EXAMPLES = 3
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+#~=,-]*$")
_REV = re.compile(r"^[0-9A-Za-z._/-]{1,80}$")
_CRYPTO_ASSERTION = "crypto_attribution"
_ASSERTION_FAMILY = {"crypto_attribution": "cryptography", "model_identity": "ai_model", "inventory_coverage": "software",
                     "dependency_requirement": "software", "dependency_mapping": "software"}
_KIND_FAMILY = {"requirement": "software", "library": "software", "package": "software", "model": "ai_model"}
_CONTEXT_KINDS = {"inventory", "source_file", "detector", "dataset", "configuration"}

NO_FUNCTION = "no functional relationship, data flow, model loading, runtime use or integrity protection is established"
LIMITS = {
    "shared_scan_scope": ["relates two capture scopes at one revision; it connects no record of one BOM to a record of the other",
                          "the recorded scope states what was intended for the generator, not that it examined every file"],
    "shared_exact_identifier": ["a shared identifier is a candidate association, not verified identity", NO_FUNCTION],
    "shared_name": ["name equality alone is a weak candidate; it never establishes identity", NO_FUNCTION],
    "shared_source_location": ["the same source file at the same revision is source context, not data flow between the endpoints", NO_FUNCTION],
    "explicit_shared_evidence": ["one evidence record observing both endpoints is shared context; shared underlying provenance is not independent corroboration",
                                 NO_FUNCTION],
}


def _h(*parts, n=24):
    return hashlib.sha256(json.dumps(parts, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:n]


def _text(value, limit=240):
    s = str(value).replace("\n", " ").replace("\r", " ")
    return s if len(s) <= limit else s[: limit - 1] + "…"


# ---------------------------------------------------------------- paths, scopes, identifiers
def norm_path(p, *, rooted=False):
    """Canonical repository-relative POSIX path, or None when the value is unsafe or unresolvable.

    ``rooted``: a leading '/' or '<scan-root>/' means the scan root (allowed only where the caller established that the scan root
    is the repository root). '.' is never returned here; a scope of '.' is handled by ``norm_scope``.
    """
    if not isinstance(p, str) or not p or len(p) > 512 or "\\" in p or any(ord(c) < 32 for c in p):
        return None
    s = p
    if s.startswith("<scan-root>/"):
        if not rooted:
            return None
        s = s[len("<scan-root>/"):]
    elif s.startswith("/"):
        if not rooted:
            return None
        s = s[1:]
    while s.startswith("./"):
        s = s[2:]
    parts = s.split("/")
    if not s or any(x in ("", ".", "..") for x in parts):
        return None
    return s


def norm_scope(paths):
    """(normalized scope paths, invalid raw paths). '.' stays '.' only when recorded as '.'."""
    ok, bad = [], []
    for p in paths if isinstance(paths, list) else []:
        n = "." if p == "." else norm_path(p)
        (ok if n else bad).append(n or p)
    return sorted(set(ok)), bad


def inside(path, scope):
    """Path-component aware containment: 'src/ab' is not inside 'src/a'."""
    return scope == "." or path == scope or path.startswith(scope + "/")


def scope_overlap(pa, pb):
    """The exact normalized overlap of two scopes: the maximal common subtrees (no prefix-string matching)."""
    out = set()
    for x in pa:
        for y in pb:
            if inside(y, x):
                out.add(y)
            elif inside(x, y):
                out.add(x)
    return sorted(p for p in out if not any(q != p and inside(p, q) for q in out))


def parse_purl(purl):
    """(type, namespace, name, version) of a package URL with ecosystem-aware name normalization, or None.

    Only the parts compared here are parsed; qualifiers and subpath are ignored. pypi names follow PEP 503; github/bitbucket
    names are case-insensitive; other ecosystems keep their recorded case.
    """
    if not isinstance(purl, str) or not purl.startswith("pkg:") or len(purl) > 512:
        return None
    rest = purl[4:].lstrip("/")
    rest = rest.split("#", 1)[0].split("?", 1)[0]
    if "/" not in rest:
        return None
    typ, rest = rest.split("/", 1)
    typ = typ.lower()
    version = None
    if "@" in rest:
        rest, version = rest.rsplit("@", 1)
        version = unquote(version) or None
    segs = [unquote(s) for s in rest.strip("/").split("/") if s]
    if not typ or not segs:
        return None
    name, ns = segs[-1], "/".join(segs[:-1]) or None
    if typ == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif typ in ("github", "bitbucket"):
        name, ns = name.lower(), (ns.lower() if ns else ns)
    return typ, ns, name, version


def _norm_pkg_name(name):
    return re.sub(r"[-_.]+", "-", str(name)).lower()


def _url(u):
    """Exact URL comparison key: scheme and host are case-insensitive; path, query and their case are kept."""
    if not isinstance(u, str) or not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", u) or len(u) > 2048 or any(ord(c) < 32 for c in u):
        return None
    scheme, rest = u.split("://", 1)
    host, sep, tail = rest.partition("/")
    return f"{scheme.lower()}://{host.lower()}{sep}{tail}"


# ---------------------------------------------------------------- inventories and scope links
def _inventories(doc):
    out = []
    for inv in doc["capture"].get("inventories", []):
        if not isinstance(inv, dict) or inv.get("kind") not in FAMILY_OF_KIND:
            continue
        sc = inv.get("scan_scope") if isinstance(inv.get("scan_scope"), dict) else {}
        rev = sc.get("revision") if isinstance(sc.get("revision"), str) and _REV.match(sc.get("revision")) else None
        paths, bad = norm_scope(sc.get("paths"))
        acq = inv.get("acquisition") if isinstance(inv.get("acquisition"), dict) else {}
        acquired = inv.get("acquired") is not False and acq.get("outcome", "acquired") == "acquired"
        iid = inv["inventory_id"]
        out.append({"inventory_id": iid, "kind": inv["kind"], "family": FAMILY_OF_KIND[inv["kind"]], "generator": inv.get("generator"),
                    "source_sha256": inv.get("source_sha256"), "revision": rev, "paths": paths, "invalid_paths": bad,
                    "scope_recorded": bool(sc), "acquired": acquired,
                    "unavailable_note": inv.get("not_acquired_note") or acq.get("reason"),
                    "node_id": "inventory:" + (iid if _ID.match(iid) and len(iid) <= 140 else _h(iid))})
    return sorted(out, key=lambda i: (FAMILIES.index(i["family"]), i["inventory_id"]))


def _scope_link(a, b, documents, legacy):
    base = {"link_id": "scope:" + _h(a["inventory_id"], b["inventory_id"], n=20), "kind": "shared_scan_scope",
            "between": [a["inventory_id"], b["inventory_id"]], "families": [a["family"], b["family"]],
            "context_nodes": [a["node_id"], b["node_id"]], "scope_a": a["paths"], "scope_b": b["paths"],
            "evidence_ids": sorted({e for x in (a, b) for e in documents.get(x["inventory_id"], [])}),
            "legacy_link_id": legacy.get(("shared_scan_paths", a["inventory_id"], b["inventory_id"])),
            "limitations": list(LIMITS["shared_scan_scope"])}
    pair = f"{FAMILY_LABEL[a['family']]} {a['inventory_id']} and {FAMILY_LABEL[b['family']]} {b['inventory_id']}"
    def unresolved(code, why, step):
        return {**base, "status": "unresolved", "revision": a["revision"] if a["revision"] == b["revision"] else None, "overlap": [],
                "reason_code": code, "rationale": f"Shared scan scope not established for {pair}: {why}.", "next_step": step}
    for x in (a, b):
        if not x["acquired"]:
            note = f" ({x['unavailable_note']})" if x.get("unavailable_note") else ""
            return unresolved("inventory_unavailable", f"{x['inventory_id']} was not acquired{note}", "acquire the inventory for the same pinned revision")
    for x in (a, b):
        if not x["scope_recorded"]:
            return unresolved("scope_not_recorded", f"{x['inventory_id']} records no scan scope (revision and paths)", "record the scan scope and revision")
    for x in (a, b):
        if not x["revision"]:
            return unresolved("revision_not_recorded", f"{x['inventory_id']} records no revision", "record the pinned revision the generator read")
    for x in (a, b):
        if x["invalid_paths"]:
            return unresolved("scope_path_invalid", f"{x['inventory_id']} records a scope path that is not a safe repository-relative path",
                              "record repository-relative scope paths")
        if not x["paths"]:
            return unresolved("scope_not_recorded", f"{x['inventory_id']} records no scan scope paths", "record the scan scope paths")
    if a["revision"] != b["revision"]:
        return unresolved("revision_mismatch", f"the captures record different revisions ({a['revision'][:12]} vs {b['revision'][:12]})",
                          "compare captures of one pinned revision")
    ov = scope_overlap(a["paths"], b["paths"])
    if not ov:
        return unresolved("scope_disjoint", f"no recorded scan path of one capture lies inside or contains a path of the other "
                          f"({', '.join(a['paths'])} vs {', '.join(b['paths'])})", "scan an overlapping scope")
    return {**base, "status": "established", "revision": a["revision"], "overlap": ov, "reason_code": "same_revision_overlapping_scope",
            "rationale": f"Both captures record revision {a['revision'][:12]} and their recorded scan scopes overlap at {', '.join(ov)}. "
                         "This establishes comparable capture context only.", "next_step": None}


# ---------------------------------------------------------------- association inputs (endpoints)
class _Items:
    def __init__(self):
        self.by_key, self.not_indexed = {}, {}

    def skip(self, reason):
        self.not_indexed[reason] = self.not_indexed.get(reason, 0) + 1

    def add(self, key, **kw):
        it = self.by_key.get(key)
        if it is None:
            it = self.by_key[key] = {"key": key, "evidence_ids": set(), "locations": [], "identifiers": set(), "names": set(),
                                     "origins": set(), "entity_id": None, **{k: v for k, v in kw.items() if k not in ("evidence_ids", "locations", "identifiers", "names", "origins")}}
        else:
            for k, v in kw.items():
                if k not in ("evidence_ids", "locations", "identifiers", "names", "origins") and v is not None and it.get(k) is None:
                    it[k] = v
        it["evidence_ids"].update(kw.get("evidence_ids", ()))
        it["identifiers"].update(kw.get("identifiers", ()))
        it["names"].update(kw.get("names", ()))
        it["origins"].update(kw.get("origins", ()))
        for loc in kw.get("locations", ()):
            if loc not in it["locations"]:
                it["locations"].append(loc)
        return it


def _loc(path, lines=None, sha=None, revision=None, evidence_id=None):
    ls = le = None
    if isinstance(lines, (list, tuple)) and lines and all(type(x) is int and x > 0 for x in lines):
        ls, le = min(lines), max(lines)
    elif type(lines) is int and lines > 0:
        ls = le = lines
    return {"path": path, "line_start": ls, "line_end": le, "file_sha256": sha if isinstance(sha, str) else None, "revision": revision,
            "evidence_id": evidence_id}


def _purl_ids(purl):
    p = parse_purl(purl)
    if not p:
        return set(), set()
    typ, ns, name, version = p
    return {("purl", typ, ns or "", name, version or "")}, {("package", typ, (ns + "/" if ns else "") + name)}


def _record_location(inv, raw_path, line=None, evidence_id=None):
    """A record's file as recorded by its generator; a scan-root path is repository-relative only when the scope is the root."""
    rooted = inv["paths"] == ["."]
    p = norm_path(raw_path, rooted=rooted)
    if p is None and isinstance(raw_path, str) and not raw_path.startswith(("/", "<scan-root>/")):
        p = norm_path(raw_path)
    if p is None or not any(inside(p, s) for s in inv["paths"]):
        return None
    if isinstance(line, str) and line.isdigit():
        line = int(line)
    return _loc(p, line, None, inv["revision"], evidence_id)


def _entity_family(en, assertion_families):
    fams = assertion_families.get(en["entity_id"], set())
    if len(fams) == 1:
        return next(iter(fams))
    if len(fams) > 1:
        return "ambiguous"
    if en.get("kind") in _CONTEXT_KINDS:
        return None
    return _KIND_FAMILY.get(en.get("kind"))


def _observation_family(o):
    kind = o.get("kind")
    if kind in ("requirement_declaration", "python_import", "distribution_declaration"):
        return "software"
    if kind == "source_excerpt":
        res = o.get("resolution") if isinstance(o.get("resolution"), dict) else {}
        if res.get("kind") == "model_reference":
            return "ai_model"
        if o.get("operation") or res.get("call") or res.get("algorithm_source"):
            return "cryptography"
    return None


def _collect(doc, invs):
    """Index every attributable endpoint; returns (_Items, unresolved entries, document evidence per inventory, shared evidence)."""
    items, unresolved, documents = _Items(), [], {}
    scope_id = doc["capture"].get("scope_id")
    inv_by_id = {i["inventory_id"]: i for i in invs}
    by_sha = {}
    for i in invs:
        if isinstance(i["source_sha256"], str) and i["acquired"]:
            by_sha.setdefault(i["source_sha256"], []).append(i)
    entities = {e["entity_id"]: e for e in doc["entities"]}
    assertion_families = {}
    for a in doc["assertions"]:
        fam = _ASSERTION_FAMILY.get(a.get("family"))
        if fam:
            assertion_families.setdefault(a["subject"], set()).add(fam)

    def bound(e, raw_sha, want_kind, what):
        cands = [i for i in by_sha.get(raw_sha, []) if i["kind"] == want_kind]
        if e.get("scope_id") != scope_id:
            unresolved.append(_unres("document_binding", "evidence_scope_mismatch", [e["evidence_id"]], None,
                                     f"{what} {e['evidence_id']} belongs to another capture scope; its records are not indexed"))
            return None
        if len(cands) != 1:
            unresolved.append(_unres("document_binding", "document_not_bound_to_inventory" if not cands else "document_binding_ambiguous",
                                     [e["evidence_id"]], None,
                                     f"{what} {e['evidence_id']} does not name exactly one acquired {want_kind.upper()} by its recorded digest; its records are not indexed"))
            return None
        inv = cands[0]
        rev = (e.get("scope") or {}).get("revision")
        if rev and inv["revision"] and rev != inv["revision"]:
            unresolved.append(_unres("document_binding", "revision_mismatch", [e["evidence_id"]], [inv["inventory_id"]],
                                     f"{what} {e['evidence_id']} records revision {str(rev)[:12]}, the inventory records {inv['revision'][:12]}"))
            return None
        return inv

    def record(inv, rid, label, ev_id, origin, locs=(), ids=(), names=(), pointer=None):
        if not isinstance(rid, str) or not rid or len(rid) > 512:
            items.skip("record_without_reference")
            return None
        for x in locs:
            if x is None:
                items.skip("record_location_unresolvable")
        return items.add(("rec", inv["inventory_id"], rid), cls="inventory_record", family=inv["family"], inventory_id=inv["inventory_id"],
                         record_id=rid, label=_text(label or rid, 160), revision=inv["revision"], record_pointer=pointer,
                         backing_evidence=ev_id, evidence_ids={ev_id}, locations=[x for x in locs if x], identifiers=ids, names=names,
                         origins={origin or "captured"})

    for e in sorted(doc["evidence"], key=lambda x: x["evidence_id"]):
        o = e["observation"]
        kind = o.get("kind")
        if kind in ("aibom_document", "cbom_document"):
            inv = bound(e, (o.get("document") or {}).get("raw_sha256"), "aibom" if kind == "aibom_document" else "cbom", "document")
            if not inv:
                continue
            documents.setdefault(inv["inventory_id"], []).append(e["evidence_id"])
            if kind == "aibom_document":
                for m in o.get("models", []):
                    gp = m.get("generator_properties") if isinstance(m.get("generator_properties"), dict) else {}
                    locs = [_record_location(inv, m.get("scan_relative_file"), gp.get("cisco-aibom:line"), e["evidence_id"])] if m.get("scan_relative_file") else []
                    locs += [_record_location(inv, x.get("file"), x.get("line"), e["evidence_id"]) for x in m.get("locations", []) if isinstance(x, dict)]
                    ids, nm = _purl_ids(m.get("purl"))
                    ids |= {("url", u) for u in (_url(r.get("url")) for r in m.get("external_references", []) if isinstance(r, dict)) if u}
                    record(inv, m.get("bom_ref") or m.get("raw_pointer"), m.get("name"), e["evidence_id"], e.get("origin"), locs, ids, nm, m.get("raw_pointer"))
            else:
                for a in o.get("assets", []):
                    locs = [_record_location(inv, oc.get("file"), oc.get("line"), e["evidence_id"]) for oc in a.get("occurrences", []) if isinstance(oc, dict)]
                    ids, nm = _purl_ids(a.get("purl"))
                    record(inv, a.get("bom_ref") or a.get("raw_pointer"), a.get("name"), e["evidence_id"], e.get("origin"), locs, ids, nm, a.get("raw_pointer"))
                for lib in o.get("library_mentions", []):
                    ids, nm = _purl_ids(lib.get("purl"))
                    if not nm and lib.get("name"):
                        nm = {("package", "*", _norm_pkg_name(lib["name"]))}   # ecosystem not recorded by the CBOM record
                    record(inv, lib.get("bom_ref") or lib.get("raw_pointer"), lib.get("name"), e["evidence_id"], e.get("origin"), (), ids, nm, lib.get("raw_pointer"))
        elif kind == "inventory_name_lookup":
            inv = bound(e, (o.get("inventory") or {}).get("raw_sha256"), "sbom", "lookup")
            if not inv:
                continue
            for m in o.get("matches", []):
                ids, nm = _purl_ids(m.get("purl"))
                eco = (o.get("query") or {}).get("ecosystem")
                if not nm and eco and m.get("name"):
                    nm = {("package", str(eco).lower(), _norm_pkg_name(m["name"]) if eco == "pypi" else m["name"])}
                locs = [_record_location(inv, p, None, e["evidence_id"]) for p in m.get("locations", []) if isinstance(p, str)]
                record(inv, m.get("bom_ref"), f"{m.get('name')} {m.get('version') or ''}".strip(), e["evidence_id"], e.get("origin"), locs, ids, nm)

    # entities that are records of an acquired inventory (bom-ref / raw pointer) take the record's place as its graph node
    for en in sorted(doc["entities"], key=lambda x: x["entity_id"]):
        src = en.get("source") if isinstance(en.get("source"), dict) else {}
        inv = inv_by_id.get(src.get("inventory_id"))
        if not inv:
            continue
        rid = src.get("bom_ref") or src.get("raw_pointer")
        if not isinstance(rid, str):
            continue
        match = items.by_key.get(("rec", inv["inventory_id"], rid))
        if match is None and src.get("raw_pointer"):
            match = next((x for k, x in items.by_key.items() if k[0] == "rec" and x["inventory_id"] == inv["inventory_id"]
                          and x.get("record_pointer") == src.get("raw_pointer")), None)
        if match is None:
            if not inv["acquired"] or inv["inventory_id"] not in documents:
                items.skip("record_entity_without_bound_document")
                continue
            match = record(inv, rid, en.get("name"), documents[inv["inventory_id"]][0], en.get("origin"), pointer=src.get("raw_pointer"))
            if match is None:
                continue
        match["entity_id"] = en["entity_id"]
        match["origins"].add(en.get("origin") or "captured")

    # source observations: entities observed by source evidence, or the observation itself when it observes no family entity
    shared = []
    for e in sorted(doc["evidence"], key=lambda x: x["evidence_id"]):
        o = e["observation"]
        kind = o.get("kind")
        if kind in ("aibom_document", "cbom_document", "inventory_name_lookup"):
            continue
        rev = (e.get("scope") or {}).get("revision")
        rev = rev if isinstance(rev, str) and _REV.match(rev) else None
        if e.get("scope_id") != scope_id:
            items.skip("evidence_scope_mismatch")
            continue
        art = o.get("artifact") if isinstance(o.get("artifact"), dict) else {}
        raw = art.get("locator") if isinstance(art.get("locator"), str) else None
        path = norm_path(raw) if raw and not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", raw) else None
        if raw and path is None and not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", raw):
            items.skip("unsafe_or_unresolvable_path")
        ofam = _observation_family(o)
        ids, names, base_lines = set(), set(), o.get("lines")
        res = o.get("resolution") if isinstance(o.get("resolution"), dict) else {}
        if ofam == "ai_model" and _url(res.get("locator")):
            ids.add(("url", _url(res.get("locator"))))
        decl_lines = []
        if kind == "requirement_declaration":
            for d in o.get("declarations", []):
                if isinstance(d, dict) and d.get("normalized_name"):
                    names.add(("package", "pypi", _norm_pkg_name(d["normalized_name"])))
                    if type(d.get("line")) is int:
                        decl_lines.append(d["line"])
                    if _url(d.get("url")):
                        ids.add(("url", _url(d.get("url"))))
        lines = decl_lines or base_lines
        loc = _loc(path, lines, o.get("file_sha256"), rev, e["evidence_id"]) if path else None
        observed = []
        for ref in sorted(set(e.get("observes", []))):
            en = entities.get(ref)
            if not en:
                continue
            src = en.get("source") if isinstance(en.get("source"), dict) else {}
            if src.get("inventory_id") in inv_by_id:     # an inventory record observed by this evidence (handled above)
                rec = next((x for x in items.by_key.values() if x.get("entity_id") == ref), None)
                if rec:
                    observed.append(rec)
                continue
            fam = ofam if (ofam and len(e.get("observes", [])) == 1) else _entity_family(en, assertion_families)
            if fam == "ambiguous":
                items.skip("entity_family_ambiguous")
                continue
            if not fam:
                continue
            if ofam and fam != ofam and kind != "source_excerpt":
                continue
            it = items.add(("ent", ref), cls="source_observation", family=fam, inventory_id=None, record_id=None, label=_text(en.get("name") or ref, 160),
                           revision=rev, evidence_ids={e["evidence_id"]}, locations=[loc] if loc else [],
                           identifiers=ids if fam == ofam else set(), names=names if fam == ofam else set(),
                           origins={en.get("origin") or "captured", e.get("origin") or "captured"})
            it["entity_id"] = ref
            observed.append(it)
        if not observed and ofam:
            observed.append(items.add(("ev", e["evidence_id"]), cls="source_observation", family=ofam, inventory_id=None, record_id=None,
                                      label=_text(f"{res.get('call') or res.get('locator') or o.get('operation') or kind} at {path or raw or e['evidence_id']}"
                                                  + (f":{loc['line_start']}" if loc and loc["line_start"] else ""), 160), revision=rev,
                                      evidence_ids={e["evidence_id"]}, locations=[loc] if loc else [], identifiers=ids, names=names,
                                      origins={e.get("origin") or "captured"}))
        fams = {x["family"] for x in observed}
        if len(fams) > 1:
            shared.append((e, observed, loc))
    return items, unresolved, documents, shared


def _no_records_reason(inv, documents):
    label = f"{FAMILY_LABEL[inv['family']]} {inv['inventory_id']}"
    if inv["kind"] == "sbom":
        return (f"no record of {label} is available to compare: SBOM records are indexed only from bound exact-name lookup matches and "
                "record entities, and none was recorded")
    if inv["inventory_id"] not in documents:
        return f"no document observation bound to {label} by its recorded digest is in the bundle, so none of its records can be attributed"
    return f"the bound {label} document reports no record that carries a reference (bom-ref or pointer) to index"


def _unres(kind, code, evidence, between, detail, **extra):
    return {"attempt_id": "unres:" + _h(kind, code, evidence, between, detail, n=20), "kind": kind, "reason_code": code,
            "evidence_ids": sorted(evidence or []), "between": between, "detail": _text(detail, 400), **extra}


# ---------------------------------------------------------------- pairing
def _node(it):
    if it.get("entity_id"):
        return "entity:" + it["entity_id"]
    if it["cls"] == "inventory_record":
        return "record:" + _h(it["inventory_id"], it["record_id"])
    return "evidence:" + it["key"][1]


def _endpoint(it):
    loc = sorted(({k: v for k, v in x.items() if k not in ("revision", "evidence_id")} for x in it["locations"]),
                 key=lambda x: (x["path"], x["line_start"] or 0, x["line_end"] or 0))[:6]
    return {"graph_node_id": _node(it), "class": it["cls"], "family": it["family"],
            "bom": FAMILY_LABEL[it["family"]] if it["cls"] == "inventory_record" else None,
            "describe": (f"{FAMILY_LABEL[it['family']]} record" if it["cls"] == "inventory_record" else f"{FAMILY_NAME[it['family']]} source observation"),
            "inventory_id": it.get("inventory_id"), "record_id": it.get("record_id"), "record_pointer": it.get("record_pointer"),
            "entity_id": it.get("entity_id"), "label": it["label"], "locations": loc, "evidence_ids": sorted(it["evidence_ids"]),
            "origin": "curated" if "curated" in it["origins"] else sorted(it["origins"])[0] if it["origins"] else "captured"}


def _context_ok(a, b, links_by_pair, inv_by_id):
    """(ok, reason_code, detail): both endpoints must belong to one comparable capture context."""
    for x in (a, b):
        if not x.get("revision"):
            return False, "revision_not_recorded", f"{x['label']} has no recorded revision"
    if a["revision"] != b["revision"]:
        return False, "revision_mismatch", "the endpoints are bound to different revisions"
    recs = [x for x in (a, b) if x["cls"] == "inventory_record"]
    if len(recs) == 2:
        link = links_by_pair.get(tuple(sorted((a["inventory_id"], b["inventory_id"]))))
        if not link or link["status"] != "established":
            return False, "scope_not_established", "the two inventories have no established shared scan scope"
    return True, None, None


def _pair_key(a, b):
    return (a, b) if (FAMILIES.index(a["family"]), a["cls"], str(a["key"])) <= (FAMILIES.index(b["family"]), b["cls"], str(b["key"])) else (b, a)


def derive(doc, findings=None, legacy_links=None):
    """The ``connections`` section for a validated bundle (and, optionally, its unchanged findings for navigation only)."""
    invs = _inventories(doc)
    inv_by_id = {i["inventory_id"]: i for i in invs}
    legacy = {}
    for x in legacy_links or []:
        if x.get("kind") == "shared_scan_paths" and len(x.get("between", [])) == 2:
            legacy[("shared_scan_paths",) + tuple(x["between"])] = x["id"]
            legacy[("shared_scan_paths",) + tuple(reversed(x["between"]))] = x["id"]
    items, unresolved, documents, shared = _collect(doc, invs)
    scope_links = [_scope_link(a, b, documents, legacy) for i, a in enumerate(invs) for b in invs[i + 1:] if a["family"] != b["family"]]
    links_by_pair = {tuple(sorted(x["between"])): x for x in scope_links}
    all_items = sorted(items.by_key.values(), key=lambda x: (FAMILIES.index(x["family"]), x["cls"], str(x["key"])))

    # indexes
    by_id, by_name, by_path = {}, {}, {}
    for it in all_items:
        for ident in it["identifiers"]:
            k = ident[:4] if ident[0] == "purl" else ident
            by_id.setdefault(k, []).append((it, ident))
        for nm in it["names"]:
            if nm[1] != "*":
                by_name.setdefault(nm, []).append((it, nm[1]))
            # every package name is also indexed under the ecosystem-free key; a pair found only there needs one side without a recorded ecosystem
            by_name.setdefault(("package", "*", _norm_pkg_name(nm[2].split("/")[-1])), []).append((it, nm[1]))
        for loc in it["locations"]:
            if loc["revision"]:
                by_path.setdefault((loc["revision"], loc["path"]), []).append((it, loc))

    found = {}            # (a.key, b.key, basis) -> association draft
    bounded = []

    def groups(entries, describe, basis):
        fam = {}
        for ent in entries:
            it = ent[0] if isinstance(ent, tuple) else ent
            fam.setdefault(it["family"], {}).setdefault(str(it["key"]), []).append(ent)
        for fa, fb in FAMILY_PAIRS:
            if fa in fam and fb in fam:
                if len(fam[fa]) > GROUP_LIMIT or len(fam[fb]) > GROUP_LIMIT:
                    bounded.append(_unres("candidate_association", "collision_set_over_limit", [], None,
                                          f"{describe}: {len(fam[fa])} {FAMILY_LABEL[fa]}-family and {len(fam[fb])} {FAMILY_LABEL[fb]}-family endpoints share this "
                                          f"key (limit {GROUP_LIMIT} per family); the pairs were not expanded and no unique match is claimed",
                                          basis=basis, families=[fa, fb], counts=[len(fam[fa]), len(fam[fb])]))
                    continue
                yield fam[fa], fam[fb]

    def note(a, b, basis, kind, evidence, codes, ctx, extra=None):
        a, b = _pair_key(a, b)
        k = (str(a["key"]), str(b["key"]), basis)
        d = found.setdefault(k, {"a": a, "b": b, "basis": basis, "kind": kind, "evidence": set(), "codes": set(), "paths": set(), "lines": [],
                                 "details": [], "ambiguous": False})
        d["evidence"].update(evidence)
        d["codes"].update(codes)
        d["paths"].update(ctx.get("paths", ()))
        for ln in ctx.get("lines", ()):
            if ln not in d["lines"]:
                d["lines"].append(ln)
        if extra:
            d["details"].append(extra)
        return d

    def reject(a, b, basis, code, detail, evidence=()):
        a, b = _pair_key(a, b)
        unresolved.append(_unres("candidate_association", code, sorted(set(evidence) | a["evidence_ids"] | b["evidence_ids"]), None, detail,
                                 basis=basis, families=[a["family"], b["family"]], endpoints=[_node(a), _node(b)]))

    conflicted = set()   # pairs whose identifiers conflict: no weaker name candidate is offered for them
    # 1. shared exact identifier (package URL by ecosystem identity; exact URL)
    for key in sorted(by_id, key=str):
        desc = f"identifier {key[0]} {'/'.join(x for x in key[1:] if x)}"
        for side_a, side_b in groups(by_id[key], desc, "shared_exact_identifier"):
            for ka in sorted(side_a):
                for kb in sorted(side_b):
                    (a, ia), (b, ib) = side_a[ka][0], side_b[kb][0]
                    ok, code, why = _context_ok(a, b, links_by_pair, inv_by_id)
                    if not ok:
                        reject(a, b, "shared_exact_identifier", code, f"{desc}: {why}")
                        continue
                    if key[0] == "purl":
                        va, vb = ia[4], ib[4]
                        if va and vb and va != vb:
                            reject(a, b, "shared_exact_identifier", "identifier_version_conflict", f"{desc}: recorded versions differ ({va} vs {vb})")
                            pa, pb = _pair_key(a, b)
                            conflicted.add((str(pa["key"]), str(pb["key"])))
                            continue
                        codes = {"same_package_url" if va == vb else "same_package_identity_version_unstated"}
                        text = f"package URL pkg:{key[1]}/{(key[2] + '/') if key[2] else ''}{key[3]}" + (f"@{va or vb}" if (va or vb) else "")
                    else:
                        codes, text = {"same_exact_url"}, f"URL {key[1]}"
                    note(a, b, "shared_exact_identifier", "candidate_association", a["evidence_ids"] | b["evidence_ids"], codes, {}, text)
    have_id = {(k[0], k[1]) for k in found}

    # 2. shared normalized package name (weak; only where no identifier basis exists for the pair)
    def peers(side, it):
        """Other endpoints of the same class (and, for records, the same inventory) under one key: a duplicate name or provider."""
        return sum(1 for k, v in side.items() if v[0][0]["cls"] == it["cls"] and v[0][0].get("inventory_id") == it.get("inventory_id") and k != str(it["key"]))

    for key in sorted(by_name, key=str):
        wild = key[1] == "*"
        desc = f"{'package' if wild else key[1] + ' package'} name {key[2]!r}"
        for side_a, side_b in groups(by_name[key], desc, "shared_name"):
            for ka in sorted(side_a):
                for kb in sorted(side_b):
                    (a, eco_a), (b, eco_b) = side_a[ka][0], side_b[kb][0]
                    if wild and eco_a != "*" and eco_b != "*":
                        continue      # both ecosystems are recorded: only the ecosystem-specific key may pair them
                    pa, pb = _pair_key(a, b)
                    if (str(pa["key"]), str(pb["key"])) in have_id or (str(pa["key"]), str(pb["key"])) in conflicted:
                        continue
                    amb = peers(side_a, a) > 0 or peers(side_b, b) > 0
                    ok, code, why = _context_ok(a, b, links_by_pair, inv_by_id)
                    if not ok:
                        reject(a, b, "shared_name", code, f"{desc}: {why}")
                        continue
                    d = note(a, b, "shared_name", "candidate_association", a["evidence_ids"] | b["evidence_ids"],
                             {"same_package_name_ecosystem_unstated" if wild else "same_normalized_package_name"}, {}, desc)
                    if amb:
                        d["ambiguous"] = True
                        d["codes"].add("ambiguous_name_multiple_endpoints")
                        d["details"].append(f"ambiguous: {peers(side_a, a) + 1} and {peers(side_b, b) + 1} endpoints of the same kind carry this name")

    # 3. shared source location (same repository-relative file at the same revision; digests must agree when both are recorded)
    for key in sorted(by_path):
        rev, path = key
        desc = f"source file {path} at {rev[:12]}"
        for side_a, side_b in groups(by_path[key], desc, "shared_source_location"):
            for ka in sorted(side_a):
                for kb in sorted(side_b):
                    a, b = side_a[ka][0][0], side_b[kb][0][0]
                    # locations contributed by one and the same evidence record are covered by the explicit-shared-evidence basis
                    pairs = [(x[1], y[1]) for x in side_a[ka] for y in side_b[kb] if x[1]["evidence_id"] != y[1]["evidence_id"]]
                    if not pairs:
                        continue
                    la = [x for x, _ in pairs]
                    lb = [y for _, y in pairs]
                    ok, code, why = _context_ok(a, b, links_by_pair, inv_by_id)
                    if ok:
                        for rec, other in ((a, b), (b, a)):
                            if rec["cls"] == "inventory_record" and other["cls"] != "inventory_record":
                                if not any(inside(path, s) for s in inv_by_id[rec["inventory_id"]]["paths"]):
                                    ok, code, why = False, "path_outside_inventory_scope", f"{path} is outside the recorded scope of {rec['inventory_id']}"
                    if not ok:
                        reject(a, b, "shared_source_location", code, f"{desc}: {why}")
                        continue
                    shas = {x["file_sha256"] for x in la + lb if x["file_sha256"]}
                    if len(shas) > 1:
                        reject(a, b, "shared_source_location", "file_digest_conflict", f"{desc}: the endpoints record different file digests")
                        continue
                    overlap = any(x["line_start"] and y["line_start"] and x["line_start"] <= y["line_end"] and y["line_start"] <= x["line_end"]
                                  for x, y in pairs)
                    lines = [[x["line_start"], x["line_end"]] for x in la + lb if x["line_start"]]
                    note(a, b, "shared_source_location", "candidate_association", {x["evidence_id"] for x in la + lb if x["evidence_id"]},
                         {"overlapping_source_region" if overlap else "same_source_file"}, {"paths": [path], "lines": lines}, desc)

    # 4. explicit shared evidence: one bound evidence record observes endpoints of different families
    for e, observed, loc in shared:
        by_fam = {}
        for it in observed:
            by_fam.setdefault(it["family"], {})[str(it["key"])] = it
        for fa, fb in FAMILY_PAIRS:
            if fa in by_fam and fb in by_fam:
                for ka in sorted(by_fam[fa]):
                    for kb in sorted(by_fam[fb]):
                        a, b = by_fam[fa][ka], by_fam[fb][kb]
                        rev = (e.get("scope") or {}).get("revision")
                        bad = [x for x in (a, b) if x["cls"] == "inventory_record" and rev and x["revision"] != rev]
                        if bad:
                            reject(a, b, "explicit_shared_evidence", "revision_mismatch", f"evidence {e['evidence_id']} and the record differ in revision",
                                   [e["evidence_id"]])
                            continue
                        note(a, b, "explicit_shared_evidence", "shared_source_evidence", {e["evidence_id"]}, {"evidence_observes_both"},
                             {"paths": [loc["path"]] if loc else [], "lines": [[loc["line_start"], loc["line_end"]]] if loc and loc["line_start"] else []},
                             f"evidence {e['evidence_id']} ({e.get('origin') or 'captured'})")

    # ---------------------------------------------------------------- export
    assertions_by_subject = {}
    by_assertion = {f["assertion_id"]: f for f in findings or []}
    for a in doc["assertions"]:
        targets = [a["subject"]] + ([a["object"].get("inventory_entity")] if isinstance(a["object"], dict) else [])
        for t in targets:
            if isinstance(t, str):
                f = by_assertion.get(a["assertion_id"]) or {}
                assertions_by_subject.setdefault(t, []).append({"assertion_id": a["assertion_id"], "family": a["family"],
                                                                 "state": f.get("state"), "rule_id": f.get("rule_id")})
    ev_origin = {e["evidence_id"]: e.get("origin") or "captured" for e in doc["evidence"]}
    order = {b: i for i, b in enumerate(BASES)}
    drafts = sorted(found.values(), key=lambda d: (FAMILY_PAIRS.index(tuple(sorted((d["a"]["family"], d["b"]["family"]), key=FAMILIES.index))),
                                                   order[d["basis"]], str(d["a"]["key"]), str(d["b"]["key"])))
    assocs = []
    for d in drafts:
        a, b = d["a"], d["b"]
        ea, eb = _endpoint(a), _endpoint(b)
        evidence = sorted(d["evidence"] or (a["evidence_ids"] | b["evidence_ids"]))   # the evidence the basis rests on; endpoints list all of theirs
        origins = sorted({ev_origin.get(x, "captured") for x in evidence} | {ea["origin"], eb["origin"]})
        rev = a.get("revision") or b.get("revision")
        inv_ids = sorted({x for x in (a.get("inventory_id"), b.get("inventory_id")) if x})
        scope_ids = [links_by_pair[tuple(inv_ids)]["link_id"]] if len(inv_ids) == 2 and tuple(inv_ids) in links_by_pair else []
        both_rec = ea["class"] == eb["class"] == "inventory_record"
        level = "record" if both_rec else "record_observation" if "inventory_record" in (ea["class"], eb["class"]) else "observation"
        lim = list(LIMITS[d["basis"]])
        if "curated" in origins:
            lim.append("an endpoint or evidence mapping was supplied by the bundle author (curated); the association repeats that declaration")
        if level != "record":
            lim.append("source-level association: at least one endpoint is a source observation, not an inventory record")
        if d["ambiguous"]:
            lim.append("ambiguous: more than one endpoint carries this name; no unique match is claimed")
        basis_text = {"shared_exact_identifier": "carry the same " + "; ".join(sorted(set(d["details"]))),
                      "shared_name": "carry the same normalized " + "; ".join(sorted(set(x for x in d["details"] if not x.startswith("ambiguous")))),
                      "shared_source_location": f"are located in {', '.join(sorted(d['paths']))} at revision {str(rev)[:12]}"
                                                + (" with overlapping line ranges" if "overlapping_source_region" in d["codes"] else ""),
                      "explicit_shared_evidence": "are both observed by " + "; ".join(sorted(set(d["details"])))}[d["basis"]]
        assoc = {"association_id": "assoc:" + _h(str(a["key"]), str(b["key"]), d["basis"]), "kind": d["kind"],
                 "status": "recorded" if d["kind"] == "shared_source_evidence" else "candidate", "level": level,
                 "endpoint_a": ea, "endpoint_b": eb, "families": [a["family"], b["family"]], "basis": [d["basis"]],
                 "evidence_ids": evidence, "input_origins": origins,
                 "capture_context": {"revision": rev, "shared_paths": sorted(d["paths"]), "line_ranges": sorted(d["lines"])[:8],
                                     "inventories": inv_ids, "scope_link_ids": scope_ids},
                 "reason_codes": sorted(d["codes"]), "ambiguous": d["ambiguous"],
                 "rationale": _text(f"The {ea['describe']} '{ea['label']}' and the {eb['describe']} '{eb['label']}' {basis_text}. "
                                    + ("Candidate association for investigation." if d["kind"] == "candidate_association" else "Recorded shared evidence context."), 600),
                 "limitations": lim, "connects_records": both_rec,
                 "related_assertions": sorted({json.dumps(x, sort_keys=True) for t in (ea.get("entity_id"), eb.get("entity_id")) if t
                                               for x in assertions_by_subject.get(t, [])})}
        assoc["related_assertions"] = [json.loads(x) for x in assoc["related_assertions"]][:12]
        assocs.append(assoc)
    omitted = max(0, len(assocs) - ASSOCIATION_LIMIT)
    assocs = assocs[:ASSOCIATION_LIMIT]

    # unresolved: aggregate by (kind, basis, reason, families) with bounded examples
    agg = {}
    for u in sorted(unresolved + bounded, key=lambda x: x["attempt_id"]):
        k = (u["kind"], u.get("basis"), u["reason_code"], tuple(u.get("families") or ()), tuple(u.get("between") or ()))
        g = agg.setdefault(k, {**u, "count": 0, "examples": []})
        g["count"] += 1
        if len(g["examples"]) < UNRESOLVED_EXAMPLES:
            g["examples"].append({"detail": u["detail"], "evidence_ids": u["evidence_ids"][:6], "endpoints": u.get("endpoints")})
    unresolved_out = []
    for g in agg.values():
        g = {k: v for k, v in g.items() if k not in ("endpoints",)}
        g["attempt_id"] = "unres:" + _h(g["kind"], g.get("basis"), g["reason_code"], g.get("families"), g.get("between"), n=20)
        g["evidence_ids"] = sorted({x for ex in g["examples"] for x in ex["evidence_ids"]})[:12]
        g["detail"] = g["examples"][0]["detail"]
        unresolved_out.append(g)
    unresolved_out.sort(key=lambda x: x["attempt_id"])

    # record comparisons per heterogeneous inventory pair (what was compared, and why no candidate was found)
    indexed = {}
    for it in all_items:
        if it["cls"] == "inventory_record":
            indexed[it["inventory_id"]] = indexed.get(it["inventory_id"], 0) + 1
    comparisons = []
    for link in scope_links:
        a_id, b_id = link["between"]
        n = sum(1 for x in assocs if x["connects_records"] and {x["endpoint_a"]["inventory_id"], x["endpoint_b"]["inventory_id"]} == {a_id, b_id})
        na, nb = indexed.get(a_id, 0), indexed.get(b_id, 0)
        if link["status"] != "established":
            st, code, why = "not_compared", "scope_not_established", f"record comparison needs an established shared scan scope ({link['reason_code']})"
        elif not na or not nb:
            st, code = "not_compared", "no_indexed_records"
            why = "; ".join(_no_records_reason(inv_by_id[i], documents) for i, c in ((a_id, na), (b_id, nb)) if not c)
        else:
            st, code = "compared", "candidates_found" if n else "no_qualifying_shared_evidence"
            why = (f"{n} record-to-record candidate association(s)" if n else
                   f"no shared identifier, package name or source file was found among {na} indexed record(s) of {a_id} and {nb} of {b_id}")
        comparisons.append({"pair_id": "records:" + _h(a_id, b_id, n=20), "between": [a_id, b_id], "families": link["families"], "status": st,
                            "reason_code": code, "detail": why, "records_indexed": [na, nb], "record_associations": n})

    # graph extension: inventory context nodes, record nodes, typed edges (both endpoints always exist)
    context_nodes = [{"node_id": i["node_id"], "node_kind": "inventory_context", "label": _text(f"{FAMILY_LABEL[i['family']]} · {i['generator'] or i['inventory_id']}", 160),
                      "inventory_id": i["inventory_id"], "family": i["family"], "kind": i["kind"], "generator": i["generator"],
                      "source_sha256": i["source_sha256"], "revision": i["revision"], "scope_paths": i["paths"], "acquired": i["acquired"],
                      "document_evidence": sorted(documents.get(i["inventory_id"], []))} for i in invs]
    record_nodes, edges = {}, []
    graph_nodes = {"entity:" + e["entity_id"] for e in doc["entities"]} | {"evidence:" + e["evidence_id"] for e in doc["evidence"]}

    def edge(typ, u, v, ref, status, label):
        edges.append({"edge_id": "conn:" + _h(typ, u, v, ref), "from": u, "to": v, "type": typ, "status": status, "ref": ref, "label": label})

    for link in scope_links:
        if link["status"] == "established":
            edge("shared_scan_scope", link["context_nodes"][0], link["context_nodes"][1], link["link_id"], "established", "Shared scope")
    for x in assocs:
        for ep in (x["endpoint_a"], x["endpoint_b"]):
            nid = ep["graph_node_id"]
            if nid.startswith("record:") and nid not in record_nodes:
                record_nodes[nid] = {"node_id": nid, "node_kind": "inventory_record", "label": _text(f"{ep['bom']} record · {ep['label']}", 160),
                                     "inventory_id": ep["inventory_id"], "family": ep["family"], "record_id": ep["record_id"],
                                     "record_pointer": ep["record_pointer"], "backed_by": ep["evidence_ids"][:1]}
            if ep["class"] == "inventory_record":
                edge("recorded_in", nid, inv_by_id[ep["inventory_id"]]["node_id"], ep["inventory_id"], "context", "Recorded in (context)")
        edge(x["kind"], x["endpoint_a"]["graph_node_id"], x["endpoint_b"]["graph_node_id"], x["association_id"], x["status"],
             "Shared source evidence" if x["kind"] == "shared_source_evidence" else "Candidate association")
    for nid, rn in record_nodes.items():
        for ev in rn["backed_by"]:
            if "evidence:" + ev in graph_nodes:
                edge("backed_by", nid, "evidence:" + ev, ev, "context", "Backed by document (context)")
    dedup = {}
    for e in edges:
        dedup.setdefault(e["edge_id"], e)
    edges = sorted(dedup.values(), key=lambda e: (e["type"], e["from"], e["to"], e["edge_id"]))
    known = graph_nodes | {n["node_id"] for n in context_nodes} | set(record_nodes)
    if not all(e["from"] in known and e["to"] in known for e in edges):
        raise ValueError("connection layer: an edge endpoint does not exist")

    def count(pred):
        return sum(1 for x in assocs if pred(x))
    summary = {
        "note": "Connection counts are separate from verification findings: a candidate or a shared scope is not a finding state, "
                "is not a successful source-to-BOM verification, and changes no finding.",
        "inventories": len(invs), "inventory_pairs_applicable": len(scope_links), "inventory_pairs_evaluated": len(scope_links),
        "scope_links": {"established": sum(1 for x in scope_links if x["status"] == "established"),
                        "unresolved": sum(1 for x in scope_links if x["status"] != "established")},
        "associations": len(assocs) + omitted, "associations_exported": len(assocs), "omitted": omitted, "truncated": bool(omitted),
        "by_kind": {k: count(lambda x, k=k: x["kind"] == k) for k in ("candidate_association", "shared_source_evidence")},
        "by_basis": {b: count(lambda x, b=b: x["basis"][0] == b) for b in BASES},
        "by_level": {lv: count(lambda x, lv=lv: x["level"] == lv) for lv in ("record", "record_observation", "observation")},
        "by_family_pair": {f"{fa}|{fb}": count(lambda x, fa=fa, fb=fb: set(x["families"]) == {fa, fb}) for fa, fb in FAMILY_PAIRS},
        "record_to_record_candidates": count(lambda x: x["connects_records"]),
        "ambiguous": count(lambda x: x["ambiguous"]),
        "unresolved_groups": len(unresolved_out), "unresolved_attempts": sum(g["count"] for g in unresolved_out),
        "endpoints_indexed": {f: {c: sum(1 for it in all_items if it["family"] == f and it["cls"] == c) for c in ("inventory_record", "source_observation")}
                              for f in FAMILIES},
        "not_indexed": dict(sorted(items.not_indexed.items())),
        "limits": {"group_limit": GROUP_LIMIT, "association_limit": ASSOCIATION_LIMIT},
    }
    return {"schema": SCHEMA, "scope_id": doc["capture"].get("scope_id"), "context_nodes": context_nodes + sorted(record_nodes.values(), key=lambda n: n["node_id"]),
            "scope_links": scope_links, "record_comparisons": comparisons, "associations": assocs, "unresolved": unresolved_out,
            "edges": edges, "summary": summary,
            "semantics": {"shared_scan_scope": "inventory comparability only (same revision, overlapping recorded scope)",
                          "candidate_association": "an association hypothesis with evidence; not identity, function, data flow or runtime use",
                          "shared_source_evidence": "one evidence record observes both endpoints; recorded context with its origin, not a functional claim",
                          "existing_findings": "source-to-BOM findings keep their rule's bounded meaning and state; nothing here changes them"}}


# ---------------------------------------------------------------- validation (used by the CLI, the tests and OpenTrace's adapter)
FORBIDDEN_EDGE_TYPES = {"depends_on", "hashes", "uses", "verified", "same_asset", "hashes_model_with", "loads", "protects", "identity", "supported"}
EDGE_TYPES = {"shared_scan_scope", "candidate_association", "shared_source_evidence", "recorded_in", "backed_by"}


def validate(conn, doc):
    """Reference, binding and semantic checks of a connections section against the bundle it was derived from. Returns error strings."""
    errs = []
    if not isinstance(conn, dict) or conn.get("schema") != SCHEMA:
        return ["connections: unsupported schema"]
    if conn.get("scope_id") != doc["capture"].get("scope_id"):
        errs.append("connections: scope_id differs from the capture")
    inv = {i["inventory_id"]: i for i in doc["capture"].get("inventories", []) if isinstance(i, dict)}
    evidence = {e["evidence_id"] for e in doc["evidence"]}
    graph = {"entity:" + e["entity_id"] for e in doc["entities"]} | {"evidence:" + e for e in evidence}
    ctx = {}
    for n in conn.get("context_nodes", []):
        if n.get("node_id") in ctx or n.get("node_id") in graph:
            errs.append(f"context node {n.get('node_id')!r}: duplicate id")
        ctx[n.get("node_id")] = n
        if n.get("inventory_id") not in inv:
            errs.append(f"context node {n.get('node_id')!r}: unknown inventory")
        if n.get("node_kind") not in ("inventory_context", "inventory_record"):
            errs.append(f"context node {n.get('node_id')!r}: unknown node kind")
        if n.get("node_kind") == "inventory_record" and not set(n.get("backed_by", [])) <= evidence:
            errs.append(f"record node {n.get('node_id')!r}: backing evidence is not in the bundle")
    known = graph | set(ctx)
    for s in conn.get("scope_links", []):
        a, b = (s.get("between") or [None, None])[:2]
        if a not in inv or b not in inv or inv[a].get("kind") == inv[b].get("kind"):
            errs.append(f"scope link {s.get('link_id')}: must relate two inventories of different BOM kinds")
            continue
        if s.get("status") == "established":
            ra, rb = ((inv[x].get("scan_scope") or {}).get("revision") for x in (a, b))
            if not ra or ra != rb or not s.get("overlap"):
                errs.append(f"scope link {s.get('link_id')}: established without one revision and a non-empty overlap")
        elif s.get("status") != "unresolved" or not s.get("reason_code"):
            errs.append(f"scope link {s.get('link_id')}: an unresolved link needs a reason")
        if not set(s.get("evidence_ids", [])) <= evidence:
            errs.append(f"scope link {s.get('link_id')}: unknown evidence")
    ids = set()
    for x in conn.get("associations", []):
        aid = x.get("association_id")
        if aid in ids:
            errs.append(f"association {aid}: duplicate id")
        ids.add(aid)
        if x.get("kind") not in ("candidate_association", "shared_source_evidence") or x.get("status") not in ("candidate", "recorded"):
            errs.append(f"association {aid}: kind/status outside the vocabulary")
        if x.get("kind") == "candidate_association" and x.get("status") != "candidate":
            errs.append(f"association {aid}: a candidate association keeps status 'candidate'")
        eps = [x.get("endpoint_a") or {}, x.get("endpoint_b") or {}]
        if eps[0].get("family") == eps[1].get("family"):
            errs.append(f"association {aid}: endpoints must belong to different BOM families")
        for ep in eps:
            if ep.get("graph_node_id") not in known:
                errs.append(f"association {aid}: endpoint {ep.get('graph_node_id')!r} does not resolve")
            if ep.get("class") == "inventory_record":
                if ep.get("inventory_id") not in inv or not ep.get("record_id"):
                    errs.append(f"association {aid}: an inventory-record endpoint needs a bound inventory and record id")
                elif FAMILY_OF_KIND.get(inv[ep["inventory_id"]].get("kind")) != ep.get("family"):
                    errs.append(f"association {aid}: record family differs from its inventory kind")
            elif ep.get("class") != "source_observation" or ep.get("inventory_id") is not None or ep.get("record_id") is not None:
                errs.append(f"association {aid}: a source observation carries no inventory record reference")
            if not set(ep.get("evidence_ids", [])) <= evidence:
                errs.append(f"association {aid}: endpoint evidence is not in the bundle")
        want = all(ep.get("class") == "inventory_record" for ep in eps)
        if x.get("connects_records") is not want:
            errs.append(f"association {aid}: connects_records must be true exactly for two inventory-record endpoints")
        if not x.get("evidence_ids") or not set(x["evidence_ids"]) <= evidence:
            errs.append(f"association {aid}: evidence references missing or unknown")
        if not x.get("basis") or any(b not in BASES for b in x["basis"]) or not x.get("rationale") or not x.get("limitations"):
            errs.append(f"association {aid}: basis, rationale and limitations are required")
    eids = set()
    for e in conn.get("edges", []):
        if e.get("edge_id") in eids:
            errs.append(f"edge {e.get('edge_id')}: duplicate id")
        eids.add(e.get("edge_id"))
        if e.get("type") in FORBIDDEN_EDGE_TYPES or e.get("type") not in EDGE_TYPES:
            errs.append(f"edge {e.get('edge_id')}: type {e.get('type')!r} is not a connection-layer relation")
        if e.get("from") not in known or e.get("to") not in known:
            errs.append(f"edge {e.get('edge_id')}: dangling endpoint")
        if e.get("type") == "shared_scan_scope" and not any(s.get("link_id") == e.get("ref") and s.get("status") == "established" for s in conn.get("scope_links", [])):
            errs.append(f"edge {e.get('edge_id')}: a scope edge needs an established scope link")
        if e.get("type") in ("candidate_association", "shared_source_evidence") and e.get("ref") not in ids:
            errs.append(f"edge {e.get('edge_id')}: association edge without its association")
    return errs
