import unittest
from email.message import EmailMessage
from pathlib import Path

from automation.email_analyzer import analyze_bytes, MAX_BYTES


FIXTURE = Path(__file__).resolve().parents[1] / "evidence" / "sanitized-sample.eml"


def message(html="", plain=""):
    m = EmailMessage()
    m["From"] = "case@example.org"
    m["To"] = "analyst@example.net"
    m.set_content(plain)
    if html:
        m.add_alternative(html, subtype="html")
    return m


class AnalyzerTests(unittest.TestCase):
    def test_sanitized_fixture(self):
        result = analyze_bytes(FIXTURE.read_bytes())
        self.assertEqual(result["attachment_count"], 0)
        self.assertEqual(result["link_mismatch_count"], 1)
        self.assertEqual(result["simulation_marker_count"], 3)
        self.assertTrue(result["admin_request"])
        self.assertEqual(result["assessment"], "simulation_indicators_present")
        self.assertEqual(set(result["declared_authentication"].values()), {"pass"})
        self.assertFalse(result["authentication_verified"])
        self.assertEqual(result["documentation_ips"], ["192[.]0[.]2[.]12"])

    def test_normal_matching_link(self):
        result = analyze_bytes(message('<a href="https://EXAMPLE.org./path">example.org</a>').as_bytes())
        self.assertEqual(result["link_mismatch_count"], 0)
        self.assertEqual(result["assessment"], "no_supported_signal_observed")

    def test_nested_anchor_and_mismatch(self):
        result = analyze_bytes(message('<a href="https://other.example.net/"><b>example.org</b></a>').as_bytes())
        self.assertEqual(result["link_mismatches"], [
            {"display_host": "example[.]org", "href_host": "other[.]example[.]net"}
        ])
        self.assertEqual(result["assessment"], "review_recommended")

    def test_generic_anchor_and_non_http_ignored(self):
        result = analyze_bytes(message('<a href="https://example.net">Read more</a><a href="mailto:test@example.net">example.org</a>').as_bytes())
        self.assertEqual(result["link_mismatch_count"], 0)
        self.assertEqual(result["html_http_link_count"], 1)

    def test_conflicting_declared_auth(self):
        m = message()
        m["Authentication-Results"] = "mx.example.org; dkim=pass; spf=pass"
        m["Authentication-Results"] = "other.example.net; dkim=fail"
        result = analyze_bytes(m.as_bytes())
        self.assertEqual(result["declared_authentication"]["dkim"], "conflicting")
        self.assertEqual(result["declared_authentication"]["arc"], "unknown")
        self.assertFalse(result["authentication_verified"])

    def test_attached_html_not_treated_as_body(self):
        m = message(plain="Normal update")
        m.add_attachment('<a href="https://example.net">example.org</a>',
                         subtype="html", filename="attached.html")
        result = analyze_bytes(m.as_bytes())
        self.assertEqual(result["attachment_count"], 1)
        self.assertEqual(result["link_mismatch_count"], 0)

    def test_benign_tracking_link_requires_review_not_malicious_verdict(self):
        result = analyze_bytes(message('<a href="https://tracking.example.net">example.org</a>').as_bytes())
        self.assertEqual(result["link_mismatch_count"], 1)
        self.assertEqual(result["assessment"], "review_recommended")

    def test_duplicate_links_deduplicated(self):
        html = '<a href="https://example.net">example.org</a>' * 2
        result = analyze_bytes(message(html).as_bytes())
        self.assertEqual(result["html_http_link_count"], 2)
        self.assertEqual(result["link_mismatch_count"], 1)

    def test_signature_claim_pass_does_not_verify(self):
        m = message()
        m["Authentication-Results"] = "mx.example.net; spf=pass (dkim=pass)"
        result = analyze_bytes(m.as_bytes())
        self.assertEqual(result["declared_authentication"]["dkim"], "unknown")
        self.assertFalse(result["authentication_verified"])

    def test_script_text_not_used_as_admin_signal(self):
        result = analyze_bytes(message('<script>verify administrative settings</script>').as_bytes())
        self.assertFalse(result["admin_request"])

    def test_example_domain_in_signature_is_not_placeholder(self):
        m = message()
        m["DKIM-Signature"] = "v=1; d=example.org; s=test; bh=YWJj; b=YWJj"
        result = analyze_bytes(m.as_bytes())
        self.assertNotIn("signature_placeholder", result["simulation_markers"])

    def test_attached_simulation_marker_not_outer_body(self):
        inner = message("<p>fixture</p>")
        inner.set_boundary("SimEngine-Attached")
        outer = message(plain="Outer body")
        outer.add_attachment(inner)
        result = analyze_bytes(outer.as_bytes())
        self.assertNotIn("explicit_simulation_boundary", result["simulation_markers"])

    def test_oversized_input(self):
        with self.assertRaises(ValueError):
            analyze_bytes(b"x" * (MAX_BYTES + 1))


if __name__ == "__main__":
    unittest.main()
