"""Multi-BOM Stage 1/2: the cross-BOM connection layer of the vendored core on the standalone's controlled cases.

The bundles and the hand-written expected outcomes in evaluation_data/connections are byte-identical copies of the updated standalone
BOMBridge fixtures (generated there by tools/build_connection_fixtures.py); the same evaluator runs here against
opentrace_core.bombridge, so both implementations are checked against one set of expectations.
"""
import importlib.util
import json
import pathlib
import tempfile
import unittest

from opentrace_core.bombridge import associations, pipeline

ROOT = pathlib.Path(__file__).resolve().parents[3]
CASES = ROOT / "evaluation_data" / "connections"
FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"


def evaluator():
    spec = importlib.util.spec_from_file_location("evaluate_connections", ROOT / "tools" / "evaluation" / "connections" / "evaluate_connections.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.FIXTURES = str(CASES)
    return mod


class ControlledCases(unittest.TestCase):
    def test_every_controlled_case_meets_its_hand_written_expectation(self):
        ev = evaluator()
        spec = json.loads((CASES / "expected.json").read_text())
        rows = {}
        with tempfile.TemporaryDirectory() as out:
            for case in spec["cases"]:
                with self.subTest(case=case["case"]):
                    r = ev.run_case(pipeline, associations, case, spec["endpoints"], out)
                    rows[case["case"]] = r
                    self.assertEqual([x for x in r["checks"] if not x["ok"]], [])
        for case in spec["cases"]:
            if "same_connections_as" in case:   # G02/S06: reordered input gives the same canonical connections
                self.assertEqual(rows[case["case"]]["connections_sha256"], rows[case["same_connections_as"]]["connections_sha256"])
        self.assertEqual(sum(r["false_promotions"] for r in rows.values()), 0)


class LegacyParity(unittest.TestCase):
    def test_default_export_and_findings_are_unchanged(self):
        for rel in ("bundles/frigate-v0.18.2-cpu-pilot.json", "bundles/viseron-v3.7.0-hailo-detector.json"):
            doc = json.loads((FIXTURES / rel).read_text())
            legacy, connected = pipeline.run_doc(json.loads(json.dumps(doc))), pipeline.run_doc(doc, connections=True)
            self.assertEqual({k: v for k, v in connected.items() if k != "connections"}, legacy, rel)
            self.assertEqual(associations.validate(connected["connections"], doc), [], rel)

    def test_curated_md5_reading_stays_unverifiable_and_is_labelled_curated(self):
        doc = json.loads((FIXTURES / "bundles/frigate-v0.18.2-cpu-pilot.json").read_text())
        r = pipeline.run_doc(doc, connections=True)
        p4 = next(f for f in r["findings"] if f["assertion_id"] == "p4-model-hashed-with-md5")
        self.assertEqual((p4["state"], p4["reason_codes"]), ("unverifiable", ["rule_not_implemented"]))
        self.assertFalse(any(x["connects_records"] for x in r["connections"]["associations"]))
        shared = [x for x in r["connections"]["associations"] if "ev10-md5-model-hash" in x["evidence_ids"] and x["kind"] == "shared_source_evidence"]
        self.assertEqual(len(shared), 1)
        self.assertIn("curated", shared[0]["input_origins"])


if __name__ == "__main__":
    unittest.main()
