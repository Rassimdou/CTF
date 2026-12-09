import importlib.util
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "skills" / "client-side-hunt" / "scripts" / "js_surface_index.py"
SPEC = importlib.util.spec_from_file_location("js_surface_index", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class SurfaceIndexTests(unittest.TestCase):
    def test_close_route_to_request_lead(self):
        text = "const id = location.hash.slice(1); fetch('/api/items/' + id);"
        pairs = MODULE.scan_text(text, "bundle.js")
        self.assertTrue(any(p["source"] == "route_source" and p["sink"] == "request_sink" for p in pairs))

    def test_distant_matches_are_not_pairs(self):
        text = "location.hash;" + "x" * 2000 + "element.innerHTML = value;"
        self.assertEqual(MODULE.scan_text(text, "bundle.js", max_distance=1800), [])

    def test_minified_excerpts_are_bounded_and_lines_correct(self):
        text = "// header\n" + "location.search;" + "a" * 400 + "document.write(value);"
        pairs = MODULE.scan_text(text, "bundle.js")
        self.assertEqual(pairs[0]["source_line"], 2)
        self.assertEqual(pairs[0]["sink_line"], 2)
        self.assertLessEqual(len(pairs[0]["excerpt"]), 320)
        self.assertIn("document.write", pairs[0]["excerpt"])

    def test_two_regions_on_one_minified_line_are_visible(self):
        text = (
            "location.hash;fetch('/one');" + "x" * 2000 +
            "location.search;fetch('/two');"
        )
        pairs = MODULE.scan_text(text, "bundle.js")
        self.assertEqual(len([p for p in pairs if p["source"] == "route_source" and p["sink"] == "request_sink"]), 2)

    def test_unrelated_function_blocks_are_hidden_by_default(self):
        text = "function read(){return location.hash} function write(){fetch('/api/x')}"
        self.assertEqual(MODULE.scan_text(text, "bundle.js"), [])
        self.assertTrue(MODULE.scan_text(text, "bundle.js", include_cross_block=True))

    def test_ignores_patterns_in_strings_comments_and_html_markup(self):
        js = "const example = 'location.hash;fetch(1)'; // location.search;fetch(2)\n"
        self.assertEqual(MODULE.scan_text(js, "bundle.js"), [])
        html = '<div data-example="location.hash;fetch(1)"></div><script>location.search;fetch(1)</script>'
        self.assertEqual(len(MODULE.scan_text(html, "page.html")), 1)

    def test_template_expressions_are_code_but_raw_text_is_not(self):
        text = (
            'const decoy = `location.search;fetch("fake")`;'
            'const path = `${`${location.hash}`}`; fetch(path);'
        )
        pairs = MODULE.scan_text(text, "bundle.js")
        self.assertEqual(len(pairs), 1)
        self.assertEqual((pairs[0]["source"], pairs[0]["sink"]), ("route_source", "request_sink"))
        self.assertEqual(pairs[0]["source_offset"], text.index("location.hash"))


if __name__ == "__main__":
    unittest.main()
