import importlib.util
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "skills" / "client-parser-zero-day" / "scripts" / "parser_matrix.py"
SPEC = importlib.util.spec_from_file_location("parser_matrix", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ParserMatrixTests(unittest.TestCase):
    def test_load_cases_rejects_duplicate_ids(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "cases.jsonl"
            path.write_text('{"id":"one","input":"<p>x</p>"}\n'
                            '{"id":"one","input":"<p>y</p>"}\n')
            with self.assertRaises(ValueError):
                MODULE.load_cases(path)

    def test_load_cases_preserves_structure_and_hashes_input(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "cases.jsonl"
            path.write_text('{"id":"svg","input":"<svg><foreignObject>x</foreignObject></svg>"}\n')
            cases = MODULE.load_cases(path)
            self.assertEqual(cases[0]["id"], "svg")
            self.assertEqual(len(MODULE.digest(cases[0]["input"])), 16)


if __name__ == "__main__":
    unittest.main()
