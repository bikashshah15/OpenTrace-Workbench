"""Multi-BOM Stage 1/2: the additive bom_connections/1 contract (own directory and validator; the frozen v1 set is unchanged)."""
import copy
import glob
import json
import os
import shutil
import tempfile
import threading
import unittest

from opentrace_core.app import connection_contracts as cc, make_server, replay as demo_replay, view_contracts as vc
from tests.core.app.test_server import Client

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
SCHEMA = os.path.join(ROOT, "contracts", "workbench", "v1", "schemas", "connections", "bom_connections.schema.json")
CONTROLLED = os.path.join(ROOT, "evaluation_data", "connections", "replay", "model-loader")


class Schema(unittest.TestCase):
    def test_schema_is_valid_closed_and_outside_the_frozen_set(self):
        import jsonschema
        doc = json.load(open(SCHEMA, encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(doc)
        self.assertEqual(doc["properties"]["schema"]["const"], cc.SCHEMA_ID)
        self.assertNotIn(SCHEMA, glob.glob(os.path.join(ROOT, "contracts", "workbench", "v1", "schemas", "*.schema.json")))

        def walk(node, where):
            if isinstance(node, dict):
                if node.get("type") == "object" and "properties" in node:
                    self.assertIs(node.get("additionalProperties"), False, where)
                for k, v in node.items():
                    walk(v, where + "/" + k)
            elif isinstance(node, list):
                for i, v in enumerate(node):
                    walk(v, "%s/%d" % (where, i))
        walk(doc, "")
        self.assertNotIn("bom_connections", vc.PAYLOADS)      # the frozen validator is untouched

    def test_requests(self):
        self.assertEqual(cc.validate_request({"generation": "3"}), {"generation": 3, "offset": 0, "query": ""})
        cc.validate_request({"generation": 1, "kind": "unresolved", "family_pair": "software|ai_model", "query": " q ", "offset": "25", "size": "25"})
        for bad, code in (({"generation": 1, "kind": "depends_on"}, "invalid_request"), ({"generation": 1, "unexpected": "1"}, "invalid_request"),
                          ({"generation": 1, "offset": "-1"}, "invalid_request"), ({"kind": "unresolved"}, "invalid_request"),
                          ({"generation": 1, "schema_version": 2}, "unsupported_version"), ({"generation": ["1", "2"]}, "invalid_request"),
                          ({"generation": 1, "connection_id": "x" * 200}, "invalid_request")):
            with self.assertRaises(vc.ContractError) as ctx:
                cc.validate_request(bad)
            self.assertEqual(ctx.exception.code, code, bad)


@unittest.skipUnless(os.path.isfile(os.path.join(CONTROLLED, "MANIFEST.json")), "controlled replay fixture not present")
class Payload(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="ot-conn-cc-")
        server = make_server(os.path.join(cls.dir, "s"), reap_seconds=3600, live=None, replay=demo_replay.ReplayCapture(CONTROLLED))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            c = Client(server)
            c.start()
            gen = c.json("POST", "/api/analysis/demo", {})[1]["generation"]
            first = c.json("GET", "/api/workbench/v1/bom-connections?generation=%d" % gen)[1]
            rec = next(r for r in first["items"] if r["connects_records"])
            cls.payload = c.json("GET", "/api/workbench/v1/bom-connections?generation=%d&connection_id=%s" % (gen, rec["connection_id"]))[1]
        finally:
            server.shutdown(); server.app.close(); server.server_close()
        cls.req = {"generation": cls.payload["binding"]["generation"]}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def refused(self, mutate, detail):
        p = copy.deepcopy(self.payload)
        mutate(p)
        with self.assertRaises(vc.ContractError) as ctx:
            cc.validate_payload(p, request=self.req)
        self.assertIn(detail, ctx.exception.detail_code)

    def test_the_served_payload_validates(self):
        cc.validate_payload(copy.deepcopy(self.payload), request=self.req)

    def test_semantic_invariants(self):
        assoc = next(i for i, r in enumerate(self.payload["items"]) if r["kind"] == "candidate_association")
        scope = next(i for i, r in enumerate(self.payload["items"]) if r["kind"] == "shared_scan_scope")
        self.refused(lambda p: p["items"][assoc].update(status="established"), "connection_status")          # a candidate is never a verdict
        self.refused(lambda p: p["items"][scope].update(connects_records=True), "scope_shape")
        self.refused(lambda p: p["items"][assoc]["endpoint_b"].update(family=p["items"][assoc]["endpoint_a"]["family"]), "cross_family")
        self.refused(lambda p: p["items"][assoc].update(connects_records=not p["items"][assoc]["connects_records"]), "connects_records")
        self.refused(lambda p: p["selected"]["graph"]["edges"].append(dict(p["selected"]["graph"]["edges"][0], edge_id="conn:dangling", to="entity:not-drawn")), "edge_endpoint")
        self.refused(lambda p: p["selected"]["graph"].update(edges=[e for e in p["selected"]["graph"]["edges"] if e["type"] != p["selected"]["kind"]]), "selected_edge")
        self.refused(lambda p: p["filters"].update(kind="shared_source_evidence"), "filter_predicate")
        self.refused(lambda p: p["page"].update(has_more=True), "has_more")
        self.refused(lambda p: p["legend"].reverse(), "legend")
        self.refused(lambda p: p["items"].append(copy.deepcopy(p["items"][0])), "duplicate_id")
        self.refused(lambda p: p["items"][0]["canonical_ref"]["binding"].update(analysis_digest="sha256:" + "0" * 64), "canonical_ref_analysis_digest")
        self.refused(lambda p: p["items"][0].update(kind="depends_on"), "enum_violation")   # structural: no functional relation kind exists
        with self.assertRaises(vc.ContractError) as ctx:
            cc.validate_payload(copy.deepcopy(self.payload), request={"generation": self.req["generation"] + 1})
        self.assertEqual(ctx.exception.code, "stale_generation")


if __name__ == "__main__":
    unittest.main()
