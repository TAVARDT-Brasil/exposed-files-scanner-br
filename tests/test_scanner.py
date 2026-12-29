import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import scanner


class TestExposedFilesScanner(unittest.TestCase):
    def test_soft_404_html_is_ignored_for_env_and_git(self):
        html_404 = "<!DOCTYPE html><html><body>Not Found</body></html>"
        self.assertFalse(scanner.matches_signature("env", html_404, "text/html"))
        self.assertFalse(scanner.matches_signature("git_head", html_404, "text/html"))
        self.assertFalse(scanner.matches_signature("sql", html_404, "text/html"))

    def test_real_signatures_are_detected(self):
        self.assertTrue(scanner.matches_signature("env", "DB_PASS=secret123\n", "text/plain"))
        self.assertTrue(scanner.matches_signature("git_head", "ref: refs/heads/main\n", "text/plain"))
        self.assertTrue(scanner.matches_signature("aws", "[default]\naws_access_key_id=AKIA...", "text/plain"))

    def test_clean_and_exposed_reports(self):
        clean = scanner.build_report("https://seu-site.com.br", [])
        self.assertEqual(clean["score"], 100)
        self.assertTrue(clean["compliant"])

        exposed = scanner.build_report("https://seu-site.com.br", [
            {"path": "/.env", "severity": "CRITICAL", "weight": 30, "description": "Secrets"}
        ])
        self.assertFalse(exposed["compliant"])
        self.assertEqual(exposed["score"], 70)
        self.assertIn("/.env", scanner.format_markdown(exposed))

    def test_cli_help_exits_zero(self):
        cli_path = Path(__file__).resolve().parent.parent / "scanner.py"
        res = subprocess.run([sys.executable, str(cli_path), "--help"], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0)


if __name__ == "__main__":
    unittest.main()
