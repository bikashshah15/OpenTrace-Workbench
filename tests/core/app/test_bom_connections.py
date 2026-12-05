"""Multi-BOM Stage 1/2: the validated cross-BOM connection route on the recorded Frigate replay (3bca9b8). Loopback server only."""
import os
import shutil
import tempfile
import threading
import unittest

from opentrace_core.app import make_server, replay as demo_replay
from tests.core.app.test_server import Client

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
FIXTURE = os.path.join(ROOT, "src", "core", "opentrace_core", "app", "demo", "frigate-3bca9b8")
REVISION = "3bca9b8676846d175f6b9f53f5818cbb9d36ec3e"
ROUTE = "/api/workbench/v1/bom-connections?generation=%d"


@unittest.skipUnless(os.path.isfile(os.path.join(FIXTURE, "MANIFEST.json")), "replay fixture not present")
class FrigateReplayConnections(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="ot-conn-app-")
        cls.server = make_server(os.path.join(cls.dir, "s"), reap_seconds=3600, live=None, replay=demo_replay.ReplayCapture(FIXTURE))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.c = Client(cls.server)
        cls.c.start()
        cls.body = cls.c.json("POST", "/api/analysis/demo", {})[1]
        cls.gen = cls.body["generation"]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.app.close()
        cls.server.server_close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def get(self, extra=""):
        return self.c.json("GET", (ROUTE % self.gen) + extra)

    def test_scope_links_and_real_candidates_only(self):
        resp, p = self.get()
        self.assertEqual(resp.status, 200, p)
        self.assertEqual((p["schema"], p["mode"]), ("opentrace.workbench.bom_connections/1", "connections_compared"))
        c = p["counts"]
        self.assertEqual((c["scope_established"], c["scope_unresolved"], c["associations"], c["record_to_record"]), (3, 0, 3, 0))
        scope = [r for r in p["items"] if r["kind"] == "shared_scan_scope"]
        self.assertEqual({tuple(sorted((r["endpoint_a"]["inventory_id"], r["endpoint_b"]["inventory_id"]))) for r in scope},
                         {("inv:cdxgen-cbom", "inv:syft-source-dir"), ("inv:cisco-aibom", "inv:syft-source-dir"), ("inv:cdxgen-cbom", "inv:cisco-aibom")})
        self.assertTrue(all(r["status"] == "established" and r["revision"] == REVISION and r["shared_paths"] == ["."] for r in scope))
        assoc = [r for r in p["items"] if r["kind"] != "shared_scan_scope"]
        self.assertTrue(all(r["status"] == "candidate" and not r["connects_records"] for r in assoc))
        name = [r for r in assoc if r["basis"] == "shared_name"]
        self.assertEqual(len(name), 1)
        self.assertEqual({name[0]["endpoint_a"]["class"], name[0]["endpoint_b"]["class"]}, {"source_observation", "inventory_record"})
        same_file = [r for r in assoc if r["basis"] == "shared_source_location"]
        self.assertEqual({tuple(r["shared_paths"]) for r in same_file}, {("frigate/util/runtime_deps.py",)})

    def test_the_md5_call_keeps_its_unverifiable_cbom_check_and_gets_no_invented_association(self):
        _, p = self.get("&query=detector_config")
        self.assertEqual(p["counts"]["filtered_total"], 0)
        cand = self.c.json("GET", "/api/workbench/v1/bom-candidates?generation=%d&family=cryptography&query=detector_config" % self.gen)[1]
        md5 = [i for i in cand["items"] if "md5" in i["display"]["raw_title"]]
        self.assertTrue(md5)
        self.assertTrue(all(i["state"] == "unverifiable" for i in md5))
        _, t = self.get("&candidate_id=" + md5[0]["item_id"])
        self.assertEqual(t["filters"]["candidate_id"], md5[0]["item_id"])
        self.assertEqual([r["kind"] for r in t["items"]], ["shared_scan_scope", "shared_scan_scope"])   # its CBOM's scope context only
        _, comp = self.get()
        cbom_ai = next(x for x in comp["comparisons"] if set(x["between"]) == {"inv:cdxgen-cbom", "inv:cisco-aibom"})
        self.assertEqual((cbom_ai["status"], cbom_ai["reason_code"], cbom_ai["record_associations"]), ("compared", "no_qualifying_shared_evidence", 0))

    def test_filters_search_and_selected_detail(self):
        _, p = self.get("&kind=candidate_association")
        self.assertEqual(p["counts"]["filtered_total"], 3)
        _, p = self.get("&family_pair=software%7Ccryptography")
        self.assertEqual(sorted(r["kind"] for r in p["items"]), ["candidate_association", "shared_scan_scope"])
        _, p = self.get("&query=runtime_deps")
        self.assertEqual(p["counts"]["filtered_total"], 2)
        cid = p["items"][0]["connection_id"]
        resp, d = self.get("&query=runtime_deps&connection_id=" + cid)
        self.assertEqual(resp.status, 200, d)
        sel = d["selected"]
        self.assertEqual(sel["connection_id"], cid)
        self.assertTrue(any(e["kind"] == "source_excerpt" and e["source"]["path"] == "frigate/util/runtime_deps.py" for e in sel["evidence"]))
        refs = {n["node_ref"] for n in sel["graph"]["nodes"]}
        self.assertTrue(all(e["from"] in refs and e["to"] in refs for e in sel["graph"]["edges"]))
        self.assertTrue(any(e["type"] == "candidate_association" for e in sel["graph"]["edges"]))
        self.assertTrue(any(r["family"] == "cryptography" for r in sel["related_checks"]))
        self.assertTrue(any("no functional relationship" in x for x in sel["limitations"]), sel["limitations"])

    def test_typed_errors_for_bad_requests_and_stale_sessions(self):
        for extra, status in (("&kind=depends_on", 400), ("&offset=25", 400), ("&connection_id=assoc:000000000000000000000000", 404), ("&unexpected=1", 400)):
            resp, body = self.get(extra)
            self.assertEqual(resp.status, status, (extra, body))
            self.assertEqual(body["schema"], "opentrace.workbench.error/1")
        resp, body = self.c.json("GET", ROUTE % (self.gen + 1))
        self.assertEqual(resp.status, 409, body)
        other = Client(self.server)
        other.start()
        resp, _ = other.json("GET", ROUTE % self.gen)
        self.assertIn(resp.status, (409,))   # another session never receives this capture's connections


if __name__ == "__main__":
    unittest.main()


CONTROLLED = os.path.join(ROOT, "evaluation_data", "connections", "replay", "model-loader")


@unittest.skipUnless(os.path.isfile(os.path.join(CONTROLLED, "MANIFEST.json")), "controlled replay fixture not present")
class ControlledFixtureReplay(unittest.TestCase):
    """The synthetic positive case through the real replay path: OpenTrace's collectors' recorded output, the unchanged rules, the connection layer."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="ot-conn-fx-")
        cls.server = make_server(os.path.join(cls.dir, "s"), reap_seconds=3600, live=None, replay=demo_replay.ReplayCapture(CONTROLLED))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.c = Client(cls.server)
        cls.c.start()
        cls.body = cls.c.json("POST", "/api/analysis/demo", {})[1]
        cls.gen = cls.body["generation"]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.app.close()
        cls.server.server_close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def test_record_level_candidates_with_real_endpoints_and_no_functional_edge(self):
        self.assertTrue(self.body["ok"], self.body)
        resp, p = self.c.json("GET", ROUTE % self.gen)
        self.assertEqual(resp.status, 200, p)
        self.assertEqual((p["counts"]["scope_established"], p["counts"]["scope_unresolved"]), (3, 0))
        rec = [r for r in p["items"] if r["connects_records"]]
        got = {(r["basis"], r["endpoint_a"]["inventory_id"], r["endpoint_b"]["inventory_id"]) for r in rec}
        self.assertIn(("shared_exact_identifier", "inv:syft-source-dir", "inv:cdxgen-cbom"), got)
        self.assertIn(("shared_source_location", "inv:cdxgen-cbom", "inv:cisco-aibom"), got)
        md5 = next(r for r in rec if r["basis"] == "shared_source_location")
        self.assertEqual((md5["status"], md5["shared_paths"]), ("candidate", ["app/model_loader.py"]))
        self.assertEqual({md5["endpoint_a"]["record_id"], md5["endpoint_b"]["record_id"]}, {"crypto/algorithm/md5@1.2.840.113549.2.5", "model/detector.onnx"})
        _, d = self.c.json("GET", (ROUTE % self.gen) + "&connection_id=" + md5["connection_id"])
        types = {e["type"] for e in d["selected"]["graph"]["edges"]}
        self.assertIn("candidate_association", types)
        self.assertIn("recorded_in", types)
        self.assertFalse(types & {"depends_on", "hashes", "uses", "verified", "same_asset", "hashes_model_with", "loads", "protects"})
        self.assertEqual({e["document_inventory"] for e in d["selected"]["evidence"]} - {None}, {"inv:cdxgen-cbom", "inv:cisco-aibom"})

    def test_the_recomputed_capture_result_matches_the_recorded_bytes(self):
        import hashlib
        import json as _json
        manifest = _json.load(open(os.path.join(CONTROLLED, "MANIFEST.json"), encoding="utf-8"))["files"]
        _, data = self.c.req("GET", "/api/artifacts/bombridge-result.json")
        self.assertEqual(hashlib.sha256(data).hexdigest(), manifest["bombridge-result.json"]["sha256"])
