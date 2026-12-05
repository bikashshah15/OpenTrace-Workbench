"""Derived cross-inventory link attempts (not supplied in a bundle; computed from recorded scan scopes, identifiers and paths).

Two different things are kept apart:
  shared_scan_paths  two captures scanned the same paths of the same pinned revision. This relates the scopes of two captures.
                     It does not connect any record of one BOM to any record of the other.
  record links       a record of one BOM and a record of another carry the same identifier (purl, name) or the same path.
                     Established only on such an identifier or path; otherwise reported as unresolved with the reason.
Three loaded inventories alone establish nothing about model loading, runtime use or hash protection.

This is the legacy ``inventory_links`` output (kept byte-identical for existing exports and recorded replays). The versioned
connection layer (``associations.py``, ``bombridge.connections/1``) is the authoritative record-level comparison: it also reports
unresolved scope attempts (missing revision/scope) and record/observation candidates with real endpoints and evidence.
"""

LABEL = {"sbom": "SBOM", "cbom": "CBOM", "aibom": "AI-BOM"}


def _norm(name):
    return str(name or "").strip().lower().replace("_", "-")


def _overlap(a, b):
    """Path prefixes of a that lie inside b or contain b (repo-relative; '.' is the whole checkout)."""
    out = []
    for x in a:
        for y in b:
            if x == "." or y == "." or x == y or x.startswith(y + "/") or y.startswith(x + "/"):
                out.append(y if (x == "." or x == y or y.startswith(x + "/")) else x)
    return sorted(set(out))


def _document(doc, inv):
    for e in doc["evidence"]:
        o = e["observation"]
        if o.get("kind") in ("aibom_document", "cbom_document") and o["document"]["raw_sha256"] == inv.get("source_sha256"):
            return e["evidence_id"], o
    return None, None


def _sbom_cbom_shared_purls(doc, sbom, cbom_obs):
    """Package identities (type/namespace/name) recorded both by a CBOM record and by an SBOM record of exact-name lookups."""
    from .associations import parse_purl
    def ident(purl):
        p = parse_purl(purl)
        return f"pkg:{p[0]}/{(p[1] + '/') if p[1] else ''}{p[2]}" if p else None
    cbom = {ident(x.get("purl")) for x in list(cbom_obs.get("assets", [])) + list(cbom_obs.get("library_mentions", [])) if isinstance(x, dict)}
    sb = set()
    for e in doc["evidence"]:
        o = e["observation"]
        if o.get("kind") == "inventory_name_lookup" and (o.get("inventory") or {}).get("raw_sha256") == sbom.get("source_sha256"):
            sb |= {ident(m.get("purl")) for m in o.get("matches", []) if isinstance(m, dict)}
    return sorted(x for x in cbom & sb if x)


def derive_links(doc):
    """Link attempts for every applicable pair of inventories (all SBOMs x all AI-BOMs, ...), never one chosen by list position.

    With one inventory per kind the ids keep their short form (records:sbom-aibom); with several, each id names its pair.
    """
    invs = [i for i in doc["capture"]["inventories"] if i.get("kind") in LABEL]
    byk = {}
    for i in invs:
        byk.setdefault(i["kind"], []).append(i)
    docs = {i["inventory_id"]: _document(doc, i) for i in invs}
    out, order = [], [("sbom", "aibom"), ("sbom", "cbom"), ("cbom", "aibom")]
    for ka, kb in order:
        pairs = [(a, b) for a in sorted(byk.get(ka, []), key=lambda x: x["inventory_id"]) for b in sorted(byk.get(kb, []), key=lambda x: x["inventory_id"])]
        multi = len(pairs) > 1
        for a, b in pairs:
            out += _pair_links(ka, kb, a, b, docs, doc, f":{a['inventory_id']}|{b['inventory_id']}" if multi else "")
    return out


def _pair_links(ka, kb, a, b, docs, doc, suffix):
    out = []
    pair = [a["inventory_id"], b["inventory_id"]]
    title = f"{LABEL[ka]} · {a.get('generator', '').split(' ')[0]} ↔ {LABEL[kb]} · {b.get('generator', '').split(' ')[0]}"
    # an inventory that was prepared but not obtained (on either side): the attempt stays visible as unresolved
    missing = [(x, k) for x, k in ((b, kb), (a, ka)) if x.get("acquired") is False]
    if missing:
        x, k = missing[0]
        other = ka if x is b else kb
        why = (f"no {LABEL[k]} document was acquired for this repository, so there is no {LABEL[k]} record to compare with the {LABEL[other]}"
               + (f" ({x['not_acquired_note']})" if x.get("not_acquired_note") else ""))
        if len(missing) == 2:
            why = f"neither the {LABEL[ka]} nor the {LABEL[kb]} document was acquired for this repository, so there is no record to compare"
        return [{"id": f"records:{ka}-{kb}{suffix}", "between": pair, "title": title, "kind": "record_identifier_or_path", "connects_records": False, "status": "unresolved", "evidence": [],
                 "reason": why}]
    sa, sb = a.get("scan_scope") or {}, b.get("scan_scope") or {}
    if not (sa and sb):
        return out  # links are attempted only between captures that each record their own scan scope
    same_rev = sa.get("revision") and sa.get("revision") == sb.get("revision")
    ov = _overlap(sa.get("paths", []), sb.get("paths", [])) if same_rev else []
    out.append({"id": f"scope:{ka}-{kb}{suffix}", "between": pair, "title": title, "kind": "shared_scan_paths", "connects_records": False,
                "status": "established" if ov else "unresolved",
                "reason": (f"both captures read these paths at the same pinned revision: {', '.join(ov)}. This relates two scan scopes; it does not connect any record of one BOM to a record of the other."
                           if ov else "no common scanned path at one revision is recorded for these two captures"), "evidence": []})
    need = [docs[x["inventory_id"]][1] for x, k in ((a, ka), (b, kb)) if k != "sbom"]
    if all(need):  # a record comparison needs the loaded document of every non-SBOM side
        out.append(_record_link(ka, kb, a, b, pair, title, docs, doc, suffix))
    return out


def _record_link(ka, kb, a, b, pair, title, docs, doc, suffix=""):
    link = {"id": f"records:{ka}-{kb}{suffix}", "between": pair, "title": title, "kind": "record_identifier_or_path", "connects_records": False, "status": "unresolved", "evidence": []}
    da, db = docs[a["inventory_id"]], docs[b["inventory_id"]]
    for d in (da, db):
        if d[0]:
            link["evidence"].append(d[0])
    if ka == "sbom" and kb == "aibom":
        names = [m["name"] for m in db[1]["models"]]
        looked = {x["name"]: x for x in a.get("name_lookups", [])}
        hits = [n for n in names if looked.get(n, {}).get("matches")]
        miss = [n for n in names if n in looked and not looked[n].get("matches")]
        if hits:
            link.update(status="candidate", reason=f"a name equal to {', '.join(hits)} exists in the SBOM; name equality alone is a candidate, not an identity")
        else:
            checked = max([x.get("components_checked", 0) for x in looked.values()] or [0])
            link["reason"] = (f"exact-name lookup of {', '.join(repr(n) for n in miss)} found no component among the {checked} SBOM components; "
                              "the AI-BOM model also carries no purl, hash or external reference that could be compared with package identifiers" if names else
                              "the AI-BOM reports no model, so there is no record to compare with the SBOM")
    elif ka == "sbom" and kb == "cbom":
        o = db[1]
        shared = _sbom_cbom_shared_purls(doc, a, o)
        if shared:  # evidence-aware: a CBOM record and an SBOM record carry the same package identity (bom-refs of both sides recorded)
            link.update(status="candidate", reason=f"a CBOM record and an SBOM record carry the same package identity ({', '.join(shared)}); "
                                                   "a shared identifier is a candidate, not an identity or a functional relationship")
        else:  # wording kept verbatim so earlier exports and recorded replays stay byte-identical; connections/1 states what was compared
            link["reason"] = (f"the CBOM contains {o['counts']['components_total']} component(s) and {o['counts'].get('assets', 0)} cryptographic asset(s) ({o['counts'].get('services', 0)} service record(s) are endpoint listings), "
                              "so there is no CBOM record that carries an identifier to compare with the SBOM's components")
    else:  # cbom <-> aibom
        o, ai = da[1], db[1]
        mods = ai["models"]
        names = {_norm(m["name"]) for m in mods}
        hit = [x["name"] for x in o["assets"] if _norm(x["name"]) in names]
        files = {m.get("scan_relative_file") for m in mods if m.get("scan_relative_file")}
        at = [x["name"] for x in o["assets"] for oc in x["occurrences"] if oc["file"] in files]
        if not mods:
            link["reason"] = f"the AI-BOM reports no model, so there is no record to compare with the CBOM (which reports {o['counts'].get('assets', 0)} cryptographic asset(s))"
        elif hit or at:
            link.update(status="candidate", reason="a CBOM asset shares a name or a source file with an AI-BOM model; candidate only")
        else:
            inside = [f for f in sorted(files) if any(f == p or f.startswith(p + "/") for p in (a.get("scan_scope") or {}).get("paths", []))]
            link["reason"] = (f"the CBOM reports {o['counts'].get('assets', 0)} cryptographic asset(s) and no model; the AI-BOM reports {len(mods)} model(s) ({', '.join(m['name'] for m in mods)}). "
                              + (f"The model's source file {', '.join(inside)} lies inside the CBOM scan scope, but the CBOM has no record located there. " if inside else "")
                              + "A model and a cryptographic asset are different record types; no shared identifier or path links them.")
    return link
