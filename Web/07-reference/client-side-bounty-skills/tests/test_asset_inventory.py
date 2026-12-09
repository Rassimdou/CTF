import importlib.util
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "skills" / "client-side-hunt" / "scripts" / "asset_inventory.py"
SPEC = importlib.util.spec_from_file_location("asset_inventory", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class AssetInventoryTests(unittest.TestCase):
    def test_base_url_dedup_and_exact_host_filter(self):
        html = (
            '<base href="/app/">'
            '<script src="main.js#v1"></script>'
            '<link rel="modulepreload" href="main.js#v2">'
            '<script src="https://cdn.example.test/lib.js"></script>'
            '<script src="https://cdn.example.test.evil.invalid/lookalike.js"></script>'
        )
        assets = MODULE.inventory_html(html, "https://app.example.test/home", {"cdn.example.test"})
        self.assertEqual([a["url"] for a in assets], [
            "https://app.example.test/app/main.js",
            "https://cdn.example.test/lib.js",
        ])
        self.assertTrue(assets[0]["same_origin"])
        self.assertFalse(assets[1]["same_origin"])
        default_port = MODULE.inventory_html('<script src="https://app.example.test:443/a.js">',
                                             "https://app.example.test/home", set())
        self.assertTrue(default_port[0]["same_origin"])

    def test_preload_and_non_http_reference(self):
        html = (
            '<link rel="preload" as="script" href="/chunk.js">'
            '<link rel="preload" as="style" href="/style.css">'
            '<script src="data:text/javascript,alert(1)"></script>'
            '<script src="https://other.invalid/a.js"></script>'
        )
        assets = MODULE.inventory_html(html, "https://app.example.test/", set())
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["kind"], "preload")
        external = MODULE.inventory_html(html, "https://app.example.test/", set(), include_external=True)
        self.assertEqual(len(external), 2)
        self.assertFalse(external[1]["allowed_host"])

    def test_reference_uses_base_at_its_position_and_skips_inert_scripts(self):
        html = (
            '<script src="early.js"></script>'
            '<base href="/later/">'
            '<template><base href="/wrong/"><script src="inert.js"></script></template>'
            '<noscript><script src="disabled.js"></script></noscript>'
            '<script src="late.js"></script>'
            '<script type="application/json" src="data.js"></script>'
            '<script type="text/javascript; charset=utf-8" src="invalid-type.js"></script>'
            '<script type="module" src="module.js"></script>'
            '<script type="text/javascript" src="classic.js"></script>'
            '<link rel="modulepreload" href="chunk.js">'
        )
        assets = MODULE.inventory_html(html, "https://app.example.test/start", set())
        self.assertEqual([asset["url"] for asset in assets], [
            "https://app.example.test/early.js",
            "https://app.example.test/later/late.js",
            "https://app.example.test/later/module.js",
            "https://app.example.test/later/classic.js",
            "https://app.example.test/later/chunk.js",
        ])


if __name__ == "__main__":
    unittest.main()
