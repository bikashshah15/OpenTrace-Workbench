#!/usr/bin/env python3
"""Build the CONTROLLED SYNTHETIC replay fixture for the cross-BOM connection layer (multi-BOM Stage 1/2).

    python3 -I tools/demo_replay/build_controlled_fixture.py [OUT_DIR]

Input (all synthetic, offline): the invented repository tree evaluation_data/connections/model-loader/source and its three invented
CycloneDX documents evaluation_data/connections/model-loader/boms (byte-identical to the updated standalone BOMBridge fixtures). The
source declarations are produced by OpenTrace's own live collector (``live.source_declarations.collect``: requirement files, hashlib call
sites, model references) over that tree; nothing is executed. The scan record, advisory report and manifest follow the format of the
recorded Frigate fixture (``app/demo/frigate-3bca9b8``) so the unchanged replay path (``app/replay.py`` -> ``server._run_live_pipeline``)
can run it. Every file says that it is synthetic; the GitHub-shaped repository URL is a label for the intake parser, and the replay never
contacts GitHub. Output default: evaluation_data/connections/replay/model-loader. Writes MANIFEST.json last.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "src", "core"))
from opentrace_core.live import source_declarations as decl  # noqa: E402

SRC = os.path.join(REPO, "evaluation_data", "connections", "model-loader", "source")
BOMS = os.path.join(REPO, "evaluation_data", "connections", "model-loader", "boms")
TEMPLATE = os.path.join(REPO, "src", "core", "opentrace_core", "app", "demo", "frigate-3bca9b8")
OWNER, NAME = "synthetic-controlled-fixture", "model-loader"
URL = f"https://github.com/{OWNER}/{NAME}"
REVISION = "4b6e2f0c9d8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"
JOB = "job:000000000000000000c0ffee"
NOTE = "SYNTHETIC CONTROLLED FIXTURE (multi-BOM connection layer): an invented repository and invented BOMs; not a real project, scan or advisory result."


def sha(b):
    return hashlib.sha256(b).hexdigest()


def canon(obj):
    return (json.dumps(obj, sort_keys=True, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def tree_listing():
    files = []
    for base, _, names in os.walk(SRC):
        for n in names:
            p = os.path.join(base, n)
            files.append((os.path.relpath(p, SRC).replace(os.sep, "/"), open(p, "rb").read()))
    files.sort()
    with tempfile.TemporaryDirectory() as tmp:      # a real git tree id of exactly these blobs (no commit is needed)
        env = {"GIT_DIR": os.path.join(tmp, "g"), "GIT_INDEX_FILE": os.path.join(tmp, "i"), "PATH": os.environ.get("PATH", "")}
        subprocess.run(["git", "init", "-q", "--bare", env["GIT_DIR"]], check=True, env=env)
        for path, data in files:
            blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], input=data, capture_output=True, check=True, env=env).stdout.decode().strip()
            subprocess.run(["git", "update-index", "--add", "--cacheinfo", f"100644,{blob},{path}"], check=True, env=env)
        tree = subprocess.run(["git", "write-tree"], capture_output=True, check=True, env=env).stdout.decode().strip()
    inputs = [{"path": p, "sha256": sha(d)} for p, d in files]
    listing = sha("".join(f"{i['path']}\0{i['sha256']}\n" for i in inputs).encode("utf-8"))
    return files, inputs, tree, listing


def main():
    out = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "evaluation_data", "connections", "replay", "model-loader"))
    os.makedirs(out, exist_ok=True)
    files, inputs, tree, listing = tree_listing()
    raw = {n: open(os.path.join(BOMS, n), "rb").read() for n in ("syft-sbom.cdx.json", "cdxgen-cbom.cdx.json", "cisco-aibom.cdx.json")}
    sink = decl.collect(SRC, URL, REVISION)
    if sink.get("status") != "collected":
        sys.exit("collector did not complete: %r" % sink.get("status"))
    decl_bytes = decl.bundle_bytes(sink)
    tpl = json.load(open(os.path.join(TEMPLATE, "scan-record.json"), encoding="utf-8"))
    scope = {"basis": "whole synthetic repository tree (controlled fixture)", "file_count": len(inputs), "listing_sha256": listing, "paths": ["."],
             "revision": REVISION, "tree_sha": tree}
    runs = []
    counts = {"sbom": ("components", {"components": len(json.loads(raw["syft-sbom.cdx.json"])["components"])}),
              "cbom": ("crypto_assets", {"components": len(json.loads(raw["cdxgen-cbom.cdx.json"])["components"]), "crypto_assets": 1, "services": 0}),
              "aibom": ("components", {"components": len(json.loads(raw["cisco-aibom.cdx.json"])["components"])})}
    for t in tpl["runs"]:
        name = {"sbom": "syft-sbom.cdx.json", "cbom": "cdxgen-cbom.cdx.json", "aibom": "cisco-aibom.cdx.json"}[t["kind"]]
        unit, rc = counts[t["kind"]]
        r = dict(t, sha256=sha(raw[name]), size=len(raw[name]), scope=dict(scope), warnings=[], log_sha256=sha(b""), duration_ms=0, record_count_unit=unit,
                 record_counts=rc, record_count=rc.get(unit, 0), isolation="synthetic-fixture (no scanner ran)",
                 meaning="synthetic controlled fixture document; no scanner ran", rejected_sha256=None)
        if t["kind"] == "aibom":
            r["completeness"] = "complete"
        runs.append(r)
    ident = dict(tpl["identity"], commit=REVISION, owner=OWNER, name=NAME, repository=URL,
                 requested={"kind": "commit", "origin": "url_tree", "text": REVISION}, analysis_digest="sha256:" + sha((URL + REVISION).encode()))
    source = dict(tpl["source"], commit_sha=REVISION, repository_url=URL, file_count=len(inputs), byte_count=sum(len(d) for _, d in files),
                  listing_sha256=listing, tree_sha=tree, skipped=[])
    inv_detail = {"manifests": [{"kind": "requirements_txt", "path": "requirements.txt", "state": "selected"}], "notes": [NOTE], "occurrences": 0,
                  "status": "complete", "reason": None, "rows": [], "summary": {}}
    for k, v in tpl["inventory_detail"].items():
        if k not in inv_detail:
            inv_detail[k] = [] if isinstance(v, list) else {} if isinstance(v, dict) else 0 if isinstance(v, int) and not isinstance(v, bool) else v
    record = dict(tpl, identity=ident, source=source, runs=runs, inventory_detail=inv_detail, job_id=JOB, analysis_digest=ident["analysis_digest"],
                  source_inputs="full", source_inputs_cited=inputs, checks="none_assessed", source_checks=[], isolation=NOTE, advisory_state="complete")
    full = {"commit_sha": REVISION, "tree_sha": tree, "listing_sha256": listing, "file_count": len(inputs), "inputs": inputs, "note": NOTE}
    adv_t = json.load(open(os.path.join(TEMPLATE, "advisory-report.json"), encoding="utf-8"))
    summary = {k: (0 if isinstance(v, int) and not isinstance(v, bool) else [] if isinstance(v, list) else {} if isinstance(v, dict) else v)
               for k, v in adv_t["report"]["summary"].items()}
    advisory = {"schema": adv_t["schema"], "queried_at": "2026-12-03T00:00:00Z", "records": {},
                "report": {"families": {}, "rows": [], "summary": summary, "not_established": adv_t["report"]["not_established"]}}
    lk_t = json.load(open(os.path.join(TEMPLATE, "advisory-lookup.json"), encoding="utf-8"))
    lookup = {k: ([] if isinstance(v, list) else {} if isinstance(v, dict) else v) for k, v in lk_t.items()}
    lookup.update(schema=lk_t["schema"], status="complete", reason=None, notes=[NOTE], counts={k: 0 for k in lk_t["counts"]})
    written = {"syft-sbom.cdx.json": raw["syft-sbom.cdx.json"], "cdxgen-cbom.cdx.json": raw["cdxgen-cbom.cdx.json"], "cisco-aibom.cdx.json": raw["cisco-aibom.cdx.json"],
               "source-declarations.json": decl_bytes, "scan-record.json": canon(record), "source-inputs.json": canon(full),
               "advisory-report.json": canon(advisory), "advisory-lookup.json": canon(lookup)}
    result_path = os.path.join(out, "bombridge-result.json")
    written["bombridge-result.json"] = open(result_path, "rb").read() if os.path.isfile(result_path) else b"{}\n"   # pass 2 records the replayed bytes
    for name, data in written.items():
        with open(os.path.join(out, name), "wb") as fh:
            fh.write(data)
    manifest = {"schema": "opentrace.demo_replay.manifest/1", "revision": REVISION, "repository": URL, "job_id": JOB, "analysis_digest": ident["analysis_digest"],
                "capture": {"note": NOTE}, "evidence_map": {"cross-bom connections (synthetic positive case)": "bombridge connection layer recomputed at replay from these files"},
                "files": {n: {"sha256": sha(d), "size": len(d), "origin": "synthetic controlled fixture"} for n, d in sorted(written.items())},
                "limits": {"source_inputs": "synthetic tree; full listing", "advisory_report": "no advisory lookup ran (empty synthetic report)"}}
    with open(os.path.join(out, "MANIFEST.json"), "wb") as fh:
        fh.write(canon(manifest))
    print(f"wrote {len(written) + 1} files to {os.path.relpath(out, REPO)} (tree {tree[:12]}, {len(inputs)} files, "
          f"{len(sink['record'].get('crypto_call_sites') or [])} call site(s), {len(sink['record'].get('model_references') or [])} model reference(s))")


if __name__ == "__main__":
    main()
