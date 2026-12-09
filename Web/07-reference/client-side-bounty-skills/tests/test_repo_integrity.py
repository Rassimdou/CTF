import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class RepoIntegrityTests(unittest.TestCase):
    def test_skill_names_and_frontmatter(self):
        skills = sorted((ROOT / "skills").glob("*/SKILL.md"))
        self.assertGreaterEqual(len(skills), 11)
        for skill in skills:
            text = skill.read_text()
            self.assertTrue(text.startswith("---\n"), skill)
            frontmatter = text.split("---", 2)[1]
            self.assertRegex(frontmatter, rf"(?m)^name: {re.escape(skill.parent.name)}$")
            self.assertRegex(frontmatter, r"(?m)^description: .{20,}$")

    def test_local_markdown_links_resolve(self):
        broken = []
        for doc in ROOT.rglob("*.md"):
            for link in re.findall(r"\[[^]]+\]\(([^)]+)\)", doc.read_text()):
                if link.startswith(("http://", "https://", "#")):
                    continue
                if not (doc.parent / link.split("#")[0]).resolve().exists():
                    broken.append((str(doc.relative_to(ROOT)), link))
        self.assertEqual(broken, [])


if __name__ == "__main__":
    unittest.main()
