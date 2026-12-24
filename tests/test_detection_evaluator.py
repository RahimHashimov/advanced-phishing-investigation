import unittest
from pathlib import Path

from automation.email_analyzer import analyze_bytes
from automation.detection_evaluator import evaluate

FIXTURE = Path(__file__).resolve().parents[1] / "evidence" / "sanitized-sample.eml"


def event(mismatch=0, admin=False, markers=0):
    return {"schema_version": "1.0", "event_type": "email_analysis",
            "link_mismatch_count": mismatch, "admin_request": admin,
            "simulation_marker_count": markers}


def ids(record):
    return [s["detection_id"] for s in evaluate(record)["signals"]]


class DetectionTests(unittest.TestCase):
    def test_public_fixture_end_to_end(self):
        self.assertEqual(ids(analyze_bytes(FIXTURE.read_bytes())), ["PH-01", "PH-02"])

    def test_content_only_signal(self):
        self.assertEqual(ids(event(mismatch=1, admin=True)), ["PH-01"])

    def test_simulation_review_stream(self):
        self.assertEqual(ids(event(markers=2)), ["PH-02"])

    def test_both_signals_retained(self):
        result = evaluate(event(mismatch=1, admin=True, markers=3))
        self.assertEqual([x["detection_id"] for x in result["signals"]], ["PH-01", "PH-02"])
        self.assertEqual(result["signals"][0]["review_context"], "verify simulation authorization")

    def test_conjunction_requires_context(self):
        self.assertEqual(ids(event(mismatch=3)), [])
        self.assertEqual(ids(event(admin=True)), [])

    def test_strict_event_contract(self):
        for invalid in (event(mismatch=-1), event(admin="false"), event(markers=True), {}):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    evaluate(invalid)


if __name__ == "__main__":
    unittest.main()
