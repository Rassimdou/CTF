import json
import shutil
import subprocess
import unittest
from pathlib import Path


SCRIPT = (Path(__file__).resolve().parents[1] / "skills" /
          "client-navigation-boundaries" / "scripts" / "navigation_matrix.mjs")


@unittest.skipUnless(shutil.which("node"), "Node.js is not installed")
class NavigationMatrixTests(unittest.TestCase):
    def run_matrix(self, *arguments):
        result = subprocess.run(
            ["node", str(SCRIPT), "--base", "https://app.example.test/login", *arguments],
            capture_output=True, text=True, check=True,
        )
        return [json.loads(line) for line in result.stdout.splitlines()]

    def test_normalized_path_can_change_origin_only_after_reparse(self):
        value = "/..//attacker.example/landing"
        pathname = self.run_matrix("--value", value, "--replay", "pathname")[0]
        self.assertTrue(pathname["first_same_origin"])
        self.assertEqual(pathname["first_pathname"], "//attacker.example/landing")
        self.assertFalse(pathname["replayed_same_origin"])
        self.assertEqual(pathname["replayed_origin"], "https://attacker.example")

        href = self.run_matrix("--value", value, "--replay", "href")[0]
        self.assertTrue(href["first_same_origin"])
        self.assertTrue(href["replayed_same_origin"])

    def test_direct_external_url_is_visible_at_first_parse(self):
        result = self.run_matrix("--value", "//attacker.example/landing")[0]
        self.assertFalse(result["first_same_origin"])

    def test_invalid_decode_is_recorded_without_hiding_other_cases(self):
        results = self.run_matrix("--decode", "1", "--value", "%ZZ", "--value", "/safe")
        self.assertEqual(results[0]["error"], "URIError")
        self.assertTrue(results[1]["first_same_origin"])


if __name__ == "__main__":
    unittest.main()
