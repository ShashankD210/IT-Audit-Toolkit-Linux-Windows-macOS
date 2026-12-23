import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts" / "common" / "report.py"
EXAMPLES = ROOT / "examples"


class SyntheticPlatformReportTests(unittest.TestCase):
    def _generate_and_check(self, platform, fixture_name, expected_host, expected_section):
        with tempfile.TemporaryDirectory() as directory:
            source = EXAMPLES / fixture_name
            html_path = pathlib.Path(directory) / "report.html"
            json_path = pathlib.Path(directory) / "report.json"
            subprocess.run(
                [sys.executable, str(HELPER), str(source), str(html_path), str(json_path), platform],
                check=True,
            )
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["report"], platform + " IT Audit Report")
            self.assertEqual(payload["host"], expected_host)
            self.assertIn(expected_section, payload["sections"])
            self.assertTrue(html_path.read_text(encoding="utf-8").startswith("<!doctype html>"))

    def test_linux_synthetic_report_pipeline(self):
        self._generate_and_check(
            "Linux", "linux_audit_example.txt", "linux-demo.example.invalid", "System Identification"
        )

    def test_macos_synthetic_report_pipeline(self):
        self._generate_and_check(
            "macOS", "macos_audit_example.txt", "mac-demo.example.invalid", "FileVault (Disk Encryption) Status"
        )

    def test_windows_sample_preserves_legacy_sections_array(self):
        payload = json.loads((EXAMPLES / "windows_audit_example.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["host"], "windows-demo.example.invalid")
        self.assertIsInstance(payload["sections"], list)
        self.assertTrue(payload["sections"])
        for section in payload["sections"]:
            self.assertEqual(set(section), {"name", "data"})
            self.assertIsInstance(section["name"], str)
            self.assertIsInstance(section["data"], str)


if __name__ == "__main__":
    unittest.main()
