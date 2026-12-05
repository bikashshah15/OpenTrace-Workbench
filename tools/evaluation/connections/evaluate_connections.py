#!/usr/bin/env python3
"""Offline evaluation of the cross-BOM connection layer on the controlled cases (fixtures/connections) and, descriptively, on replays.

    python3 tools/evaluate_connections.py [--engine standalone|opentrace] [--root PATH] [--out DIR] [--replay NAME=BUNDLE ...]

--engine standalone imports ``bombridge`` from ROOT/src (default: this repository); --engine opentrace imports
``opentrace_core.bombridge`` from ROOT/src/core, so the same expected outcomes check both implementations.
Expected outcomes are read from fixtures/connections/expected.json (hand-written; never derived from the system under test).
Writes OUT/results.json, OUT/summary.json, OUT/summary.csv and OUT/actual/<case>.connections.json. Exit status 1 if a check fails.
Association metrics are reported separately from source-to-BOM findings; a scope link is never counted as an association.
"""
import argparse
import csv
import hashlib
import importlib
import json
import os
import platform
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def _find_repo(start):
    """The repository holding the controlled cases: fixtures/connections (standalone) or evaluation_data/connections (OpenTrace copy)."""
    d = start
    while True:
        for rel in (("fixtures", "connections"), ("evaluation_data", "connections")):
            if os.path.isfile(os.path.join(d, *rel, "expected.json")):
                return d, os.path.join(d, *rel)
        parent = os.path.dirname(d)
        if parent == d:
            return os.path.abspath(os.path.join(start, "..")), os.path.join(os.path.abspath(os.path.join(start, "..")), "fixtures", "connections")
        d = parent


REPO, FIXTURES = _find_repo(HERE)


def load_engine(engine, root):
    if engine == "standalone":
        sys.path.insert(0, os.path.join(root, "src"))
        pkg = "bombridge"
    else:
        sys.path.insert(0, os.path.join(root, "src", "core"))
        pkg = "opentrace_core.bombridge"
    return importlib.import_module(pkg + ".pipeline"), importlib.import_module(pkg + ".associations")


def _read(path, mode="rb"):
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as fh:
        return fh.read()


def canon(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def ep_match(ep, desc):
    for k, v in desc.items():
        if k == "label_prefix" and not str(ep.get("label", "")).startswith(v):
            return False
        if k in ("class", "family", "record_id") and ep.get(k) != v:
            return False
        if k == "inventory" and ep.get("inventory_id") != v:
            return False
    return True


def assoc_match(x, rule, names):
    for k, v in rule.items():
        if k == "basis" and x["basis"][0] != v:
            return False
        if k in ("kind", "status", "level", "connects_records", "ambiguous") and x.get(k) != v:
            return False
        if k == "reason_codes" and not set(v) <= set(x["reason_codes"]):
            return False
        if k == "shared_paths" and not set(v) <= set(x["capture_context"]["shared_paths"]):
            return False
        if k == "shared_path" and v not in x["capture_context"]["shared_paths"]:
            return False
        if k == "evidence_includes" and not set(v) <= set(x["evidence_ids"]):
            return False
        if k == "any_endpoint" and not any(ep_match(e, names[v]) for e in (x["endpoint_a"], x["endpoint_b"])):
            return False
        if k == "any_endpoint_inventory" and v not in (x["endpoint_a"].get("inventory_id"), x["endpoint_b"].get("inventory_id")):
            return False
    if "a" in rule or "b" in rule:
        A, B = names.get(rule.get("a"), {}), names.get(rule.get("b"), {})
        ea, eb = x["endpoint_a"], x["endpoint_b"]
        if not ((ep_match(ea, A) and ep_match(eb, B)) or (ep_match(eb, A) and ep_match(ea, B))):
            return False
    return True


def findings_view(result):
    return [{k: f.get(k) for k in ("assertion_id", "state", "rule_id", "reason_codes", "used_evidence", "excluded_evidence", "category")} for f in result["findings"]]


def run_case(pipeline, assoc, case, names, outdir):
    bundle_path = os.path.join(FIXTURES, "bundles", case["case"] + ".bundle.json")
    raw = _read(bundle_path)
    doc = json.loads(raw)
    t0 = time.perf_counter()
    legacy = pipeline.run_doc(json.loads(raw))
    connected = pipeline.run_doc(json.loads(raw), connections=True)
    elapsed = time.perf_counter() - t0
    again = pipeline.run_doc(json.loads(raw), connections=True)
    c = connected["connections"]
    checks = []

    def check(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": str(detail)[:400]})

    errs = assoc.validate(c, doc)
    check("validates", not errs, "; ".join(errs[:3]))
    check("findings_unchanged", findings_view(legacy) == findings_view(connected), "")
    check("legacy_keys_unchanged", {k: v for k, v in connected.items() if k != "connections"} == legacy, "")
    check("deterministic_repeat", canon(c) == canon(again["connections"]), "")
    bad_types = sorted({e["type"] for e in c["edges"]} - {"shared_scan_scope", "candidate_association", "shared_source_evidence", "recorded_in", "backed_by"})
    check("edge_types_allowed", not bad_types, bad_types)
    known = {"entity:" + e["entity_id"] for e in doc["entities"]} | {"evidence:" + e["evidence_id"] for e in doc["evidence"]} | {n["node_id"] for n in c["context_nodes"]}
    evidence = {e["evidence_id"] for e in doc["evidence"]}
    trace = all(x["endpoint_a"]["graph_node_id"] in known and x["endpoint_b"]["graph_node_id"] in known and x["evidence_ids"] and set(x["evidence_ids"]) <= evidence
                for x in c["associations"])
    check("evidence_traceable", trace, "")
    invs = [i for i in doc["capture"]["inventories"] if i.get("kind") in ("sbom", "cbom", "aibom")]
    expected_pairs = sum(1 for i, a in enumerate(invs) for b in invs[i + 1:] if a["kind"] != b["kind"])
    check("pair_coverage", c["summary"]["inventory_pairs_evaluated"] == expected_pairs == len(c["scope_links"]),
          f"expected {expected_pairs}, evaluated {c['summary']['inventory_pairs_evaluated']}")
    scope_total = scope_ok = 0
    for s in case.get("scope", []):
        scope_total += 1
        link = next((x for x in c["scope_links"] if set(x["between"]) == set(s["between"])), None)
        ok = bool(link) and link["status"] == s["status"] and (s.get("overlap") is None or link["overlap"] == s["overlap"]) and \
            (s.get("reason_code") is None or link["reason_code"] == s["reason_code"])
        scope_ok += ok
        check(f"scope {'|'.join(s['between'])} {s['status']}", ok, link and {k: link[k] for k in ("status", "overlap", "reason_code")})
    if "scope_count" in case:
        check("scope_count", c["summary"]["scope_links"] == case["scope_count"], c["summary"]["scope_links"])
    if "pairs_evaluated" in case:
        check("pairs_evaluated", c["summary"]["inventory_pairs_evaluated"] == case["pairs_evaluated"], c["summary"]["inventory_pairs_evaluated"])
    req_total = req_ok = 0
    for r in case.get("required", []):
        req_total += 1
        hit = [x for x in c["associations"] if assoc_match(x, r, names)]
        req_ok += bool(hit)
        check(f"required {r.get('basis')} {r.get('a')}~{r.get('b')}", hit, [x["association_id"] for x in hit])
    for r in case.get("required_count", []):
        req_total += 1
        rule = {k: v for k, v in r.items() if k != "count"}
        n = sum(1 for x in c["associations"] if assoc_match(x, rule, names))
        req_ok += n == r["count"]
        check(f"required_count {r.get('basis')} {r.get('a')}~{r.get('b')} == {r['count']}", n == r["count"], n)
    false_promotions = 0
    for r in case.get("forbidden", []):
        hit = [x for x in c["associations"] if assoc_match(x, r, names)]
        false_promotions += len(hit)
        check(f"forbidden {canon(r)}", not hit, [x["association_id"] for x in hit])
    if "exact_associations" in case:
        check("exact_associations", len(c["associations"]) == case["exact_associations"], len(c["associations"]))
    for code in case.get("unresolved", []):
        check(f"unresolved {code}", any(u["reason_code"] == code for u in c["unresolved"]), [u["reason_code"] for u in c["unresolved"]])
    for rc in case.get("record_comparisons", []):
        got = next((x for x in c["record_comparisons"] if set(x["between"]) == set(rc["between"])), None)
        check(f"record_comparison {'|'.join(rc['between'])}", got and got["status"] == rc["status"] and got["reason_code"] == rc["reason_code"],
              got and {k: got[k] for k in ("status", "reason_code")})
    for k, n in case.get("not_indexed_at_least", {}).items():
        check(f"not_indexed {k} >= {n}", c["summary"]["not_indexed"].get(k, 0) >= n, c["summary"]["not_indexed"])
    for ll in case.get("legacy_links", []):
        got = next((x for x in connected.get("inventory_links", []) if x["id"] == ll["id"]), None)
        check(f"legacy_link {ll['id']}", got and got["status"] == ll["status"], got and got["status"])
    if case.get("family_pairs_with_associations"):
        have = {k for k, v in c["summary"]["by_family_pair"].items() if v}
        check("family_pairs_reachable", set(case["family_pairs_with_associations"]) <= have, sorted(have))
    if case.get("parallel_edges_between"):
        A, B, n = case["parallel_edges_between"]
        ids = {x["association_id"] for x in c["associations"] if (ep_match(x["endpoint_a"], names[A]) and ep_match(x["endpoint_b"], names[B]))
               or (ep_match(x["endpoint_b"], names[A]) and ep_match(x["endpoint_a"], names[B]))}
        edges = [e for e in c["edges"] if e["ref"] in ids]
        check(f"parallel_edges {A}~{B} >= {n}", len(edges) >= n and len({e["edge_id"] for e in edges}) == len(edges)
              and len({(e["from"], e["to"]) for e in edges}) == 1, len(edges))
    os.makedirs(os.path.join(outdir, "actual"), exist_ok=True)
    with open(os.path.join(outdir, "actual", case["case"] + ".connections.json"), "w", encoding="utf-8") as fh:
        json.dump(c, fh, sort_keys=True, indent=1, ensure_ascii=False)
        fh.write("\n")
    return {"case": case["case"], "spec": case.get("spec", []), "title": case.get("title"), "bundle_sha256": hashlib.sha256(raw).hexdigest(),
            "connections_sha256": hashlib.sha256(canon(c).encode("utf-8")).hexdigest(), "checks": checks,
            "passed": all(x["ok"] for x in checks), "scope_expected": scope_total, "scope_correct": scope_ok,
            "required_expected": req_total, "required_found": req_ok, "false_promotions": false_promotions,
            "associations": len(c["associations"]), "record_to_record": c["summary"]["record_to_record_candidates"],
            "scope_links": c["summary"]["scope_links"], "pairs_expected": expected_pairs, "pairs_evaluated": c["summary"]["inventory_pairs_evaluated"],
            "findings": len(connected["findings"]), "seconds": round(elapsed, 4)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--engine", choices=("standalone", "opentrace"), default="standalone")
    ap.add_argument("--root", default=REPO)
    ap.add_argument("--out", default=os.path.join(REPO, "evaluation_results" if os.path.isdir(os.path.join(REPO, "evaluation_data")) else "evaluation", "connections", "latest"))
    ap.add_argument("--replay", action="append", default=[], help="NAME=BUNDLE.json: descriptive run on a real capture bundle")
    ap.add_argument("--fixtures", help="directory with expected.json and bundles/ (default: found next to this tool)")
    args = ap.parse_args()
    global FIXTURES
    if args.fixtures:
        FIXTURES = os.path.abspath(args.fixtures)
    pipeline, assoc = load_engine(args.engine, os.path.abspath(args.root))
    spec = json.loads(_read(os.path.join(FIXTURES, "expected.json"), "r"))
    names = spec["endpoints"]
    os.makedirs(args.out, exist_ok=True)
    rows = [run_case(pipeline, assoc, case, names, args.out) for case in spec["cases"] if "same_connections_as" not in case]
    by = {r["case"]: r for r in rows}
    for case in spec["cases"]:
        if "same_connections_as" in case:
            r = run_case(pipeline, assoc, dict(case), names, args.out)
            ref = by[case["same_connections_as"]]
            r["checks"].append({"check": f"same_connections_as {case['same_connections_as']}", "ok": r["connections_sha256"] == ref["connections_sha256"],
                                "detail": f"{r['connections_sha256'][:16]} vs {ref['connections_sha256'][:16]}"})
            r["passed"] = all(x["ok"] for x in r["checks"])
            rows.append(r)
    replays = []
    for item in args.replay:
        name, path = item.split("=", 1)
        raw = _read(path)
        doc = json.loads(raw)
        res = pipeline.run_doc(doc, connections=True)
        c = res["connections"]
        with open(os.path.join(args.out, "actual", f"replay-{name}.connections.json"), "w", encoding="utf-8") as fh:
            json.dump(c, fh, sort_keys=True, indent=1, ensure_ascii=False)
            fh.write("\n")
        replays.append({"name": name, "bundle_sha256": hashlib.sha256(raw).hexdigest(), "validates": not assoc.validate(c, doc),
                        "findings_unchanged": findings_view(pipeline.run_doc(json.loads(raw))) == findings_view(res),
                        "summary": c["summary"], "scope_links": [{k: s[k] for k in ("between", "status", "overlap", "reason_code")} for s in c["scope_links"]],
                        "record_comparisons": c["record_comparisons"],
                        "associations": [{"kind": x["kind"], "basis": x["basis"], "level": x["level"], "a": x["endpoint_a"]["label"], "b": x["endpoint_b"]["label"],
                                          "reason_codes": x["reason_codes"], "input_origins": x["input_origins"], "evidence_ids": x["evidence_ids"]} for x in c["associations"]]})
    total = lambda k: sum(r[k] for r in rows)
    summary = {"schema": "bombridge.connection_evaluation/1", "engine": args.engine, "root": os.path.basename(os.path.abspath(args.root)),
               "python": platform.python_version(), "platform": platform.platform(), "command": " ".join(sys.argv),
               "expected_sha256": hashlib.sha256(_read(os.path.join(FIXTURES, "expected.json"))).hexdigest(),
               "cases": len(rows), "cases_passed": sum(r["passed"] for r in rows), "checks": sum(len(r["checks"]) for r in rows),
               "checks_passed": sum(x["ok"] for r in rows for x in r["checks"]),
               "inventory_pairs": {"expected_applicable": total("pairs_expected"), "evaluated": total("pairs_evaluated")},
               "scope_classification": {"expected": total("scope_expected"), "correct": total("scope_correct")},
               "required_associations": {"expected": total("required_expected"), "found": total("required_found")},
               "false_promotions_on_forbidden_rules": total("false_promotions"),
               "findings_unchanged_cases": sum(any(x["check"] == "findings_unchanged" and x["ok"] for x in r["checks"]) for r in rows),
               "deterministic_cases": sum(any(x["check"] == "deterministic_repeat" and x["ok"] for x in r["checks"]) for r in rows),
               "traceable_cases": sum(any(x["check"] == "evidence_traceable" and x["ok"] for x in r["checks"]) for r in rows),
               "note": "Controlled synthetic cases: these counts describe the predefined cases only; they are not general precision, recall or semantic accuracy. "
                       "Scope links are counted separately and never as associations.",
               "replays": [{k: v for k, v in r.items() if k in ("name", "bundle_sha256", "validates", "findings_unchanged")} | {"associations": r["summary"]["associations"],
                            "by_basis": r["summary"]["by_basis"], "scope_links": r["summary"]["scope_links"]} for r in replays]}
    with open(os.path.join(args.out, "results.json"), "w", encoding="utf-8") as fh:
        json.dump({"summary": summary, "cases": rows, "replays": replays}, fh, indent=1, sort_keys=True)
    with open(os.path.join(args.out, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=1, sort_keys=True)
    with open(os.path.join(args.out, "summary.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["case", "spec", "passed", "checks", "checks_passed", "scope_expected", "scope_correct", "required_expected", "required_found",
                    "false_promotions", "associations", "record_to_record", "pairs_expected", "pairs_evaluated", "findings"])
        for r in rows:
            w.writerow([r["case"], " ".join(r["spec"]), r["passed"], len(r["checks"]), sum(x["ok"] for x in r["checks"]), r["scope_expected"], r["scope_correct"],
                        r["required_expected"], r["required_found"], r["false_promotions"], r["associations"], r["record_to_record"], r["pairs_expected"],
                        r["pairs_evaluated"], r["findings"]])
    for r in rows:
        if not r["passed"]:
            for x in r["checks"]:
                if not x["ok"]:
                    print(f"FAIL {r['case']}: {x['check']} {x['detail']}")
    print(json.dumps({k: summary[k] for k in ("engine", "cases", "cases_passed", "checks", "checks_passed", "inventory_pairs", "scope_classification",
                                              "required_associations", "false_promotions_on_forbidden_rules")}, sort_keys=True))
    return 0 if summary["cases_passed"] == summary["cases"] else 1


if __name__ == "__main__":
    sys.exit(main())
