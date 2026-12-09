import importlib.util
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "skills" / "client-side-hunt" / "scripts" / "browser_canary.py"
SPEC = importlib.util.spec_from_file_location("browser_canary", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class BrowserCanaryTests(unittest.TestCase):
    def test_marker_is_inert_ascii_token(self):
        self.assertTrue(MODULE.inert_marker("CSH_7f2"))
        self.assertFalse(MODULE.inert_marker("<img src=x>"))

    def test_origin_rejects_credentials_and_normalizes_default_port(self):
        self.assertEqual(MODULE.origin("https://example.test/a"),
                         MODULE.origin("https://example.test:443/b"))
        with self.assertRaises(ValueError):
            MODULE.origin("https://user:pass@example.test/")

    def test_compare_reports_request_shape_without_values(self):
        baseline = {"requests": [MODULE.request_summary(
            "https://example.test/api?item=1", "GET", "CSH_1", None, {"example.test"})]}
        probe = {"requests": [MODULE.request_summary(
            "https://example.test/api?item=CSH_1", "GET", "CSH_1", None, {"example.test"}),
            MODULE.request_summary("https://example.test/extra?x=CSH_1", "GET", "CSH_1", None,
                                   {"example.test"}),
            MODULE.request_summary("https://analytics.invalid/track", "POST", "CSH_1", "CSH_1",
                                   {"example.test"}, blocked=True)]}
        result = MODULE.compare(baseline, probe)
        self.assertEqual(result["new_request_count"], 2)
        self.assertEqual(result["marker_request_count"], 3)
        self.assertEqual(len(result["new_target_client_requests"]), 1)
        self.assertTrue(result["other_host_marker_requests"][0]["blocked"])
        self.assertNotIn("item=CSH_1", str(result))


if __name__ == "__main__":
    unittest.main()
