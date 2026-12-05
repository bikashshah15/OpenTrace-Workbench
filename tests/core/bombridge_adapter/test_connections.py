"""Multi-BOM Stage 1/2: adapter validation of the connection layer (result side). Pure; no server, no worker."""
import copy
import json
import pathlib
import unittest

from opentrace_core.bombridge import pipeline
from opentrace_core.bombridge_adapter import validation as v

CASES = pathlib.Path(__file__).resolve().parents[3] / "evaluation_data" / "connections" / "bundles"
BUNDLE = json.loads((CASES / "base.bundle.json").read_text())
RESULT = pipeline.run_doc(copy.deepcopy(BUNDLE), connections=True)
codes = lambda errs: sorted({(e.code, e.detail.split(":")[0]) for e in errs})


class ResultSide(unittest.TestCase):
    def test_a_valid_layer_validates_and_presence_must_match_the_request(self):
        self.assertEqual(v._validate_result_connections(RESULT, BUNDLE, True), [])
        legacy = {k: x for k, x in RESULT.items() if k != "connections"}
        self.assertEqual(v._validate_result_connections(legacy, BUNDLE, False), [])
        self.assertEqual(codes(v._validate_result_connections(legacy, BUNDLE, True)), [("invalid_result", "connections_missing")])
        self.assertEqual(codes(v._validate_result_connections(RESULT, BUNDLE, False)), [("invalid_result", "connections_not_requested")])

    def test_tampered_references_vocabulary_and_size_are_rejected(self):
        r = copy.deepcopy(RESULT)
        r["connections"]["associations"][0]["endpoint_b"]["graph_node_id"] = "entity:invented"
        self.assertIn(("dangling_reference", "connections_invalid"), codes(v._validate_result_connections(r, BUNDLE, True)))
        r = copy.deepcopy(RESULT)
        r["connections"]["edges"][0]["type"] = "depends_on"
        self.assertIn(("invalid_result", "connections_invalid"), codes(v._validate_result_connections(r, BUNDLE, True)))
        r = copy.deepcopy(RESULT)
        r["connections"]["associations"][0]["evidence_ids"] = ["ev-from-another-capture"]
        self.assertTrue(v._validate_result_connections(r, BUNDLE, True))
        r = copy.deepcopy(RESULT)
        r["connections"]["associations"] = r["connections"]["associations"] * 60
        self.assertEqual(codes(v._validate_result_connections(r, BUNDLE, True)), [("size_limit", "connections_over_limit")])
        r = copy.deepcopy(RESULT)
        r["connections"]["schema"] = "bombridge.connections/0"
        self.assertEqual(codes(v._validate_result_connections(r, BUNDLE, True)), [("unsupported_schema", "unsupported_connections_schema")])
        other = copy.deepcopy(BUNDLE)
        other["capture"]["scope_id"] = "scope:another-capture"
        self.assertTrue(v._validate_result_connections(RESULT, other, True))


if __name__ == "__main__":
    unittest.main()
