import json
import os
import pathlib
import shutil
import stat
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


    def test_cis_crosswalk_release_scope_stays_consistent(self):
        crosswalk = (ROOT / "docs" / "CIS_BENCHMARK_MAPPING.md").read_text(encoding="utf-8")
        self.assertIn("| Windows 11 Enterprise | v5.1.0", crosswalk)
        self.assertNotIn("v5.1.1", crosswalk)
        self.assertIn("| WIN-DEF-01 | Microsoft Intune for Defender Anti-Virus v1.0.0", crosswalk)
        self.assertNotIn("| WIN-DEF-01 | Microsoft Defender Antivirus v1.0.1", crosswalk)
        self.assertIn("| Apple macOS 15.0 Sequoia | v3.0.0", crosswalk)

    def test_linux_synthetic_report_pipeline(self):
        self._generate_and_check(
            "Linux", "linux_audit_example.txt", "linux-demo.example.invalid", "System Identification"
        )

    def test_macos_synthetic_report_pipeline(self):
        self._generate_and_check(
            "macOS", "macos_audit_example.txt", "mac-demo.example.invalid", "FileVault (Disk Encryption) Status"
        )


    def _run_shell_collector_with_synthetic_commands(self, platform, script_relative, host):
        if not shutil.which("bash"):
            self.skipTest("Bash is not available on this runner")
        script = ROOT / script_relative
        commands = (
            "date hostname id cat uname uptime lscpu free df awk grep ls systemctl find lsblk "
            "last lastb sysctl ss ip ifconfig netstat apt dnf yum ufw firewall-cmd iptables "
            "sw_vers system_profiler softwareupdate dscl fdesetup spctl csrutil lsof plutil sfltool systemextensionsctl "
            "osascript launchctl crontab log tmutil"
        ).split()
        with tempfile.TemporaryDirectory() as directory:
            bin_dir = pathlib.Path(directory) / "bin"
            bin_dir.mkdir()
            for command in commands:
                path = bin_dir / command
                if command == "date":
                    body = "#!/bin/sh\nprintf '%s\n' '20000101_000000'\n"
                elif command == "hostname":
                    body = "#!/bin/sh\nprintf '%s\n' '" + host + "'\n"
                elif command == "id":
                    body = "#!/bin/sh\nprintf '%s\n' '1000'\n"
                else:
                    body = "#!/bin/sh\nprintf '%s\n' 'SYNTHETIC " + command + " output'\n"
                path.write_text(body, encoding="utf-8")
                path.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = str(bin_dir) + os.pathsep + env["PATH"]
            subprocess.run(
                [shutil.which("bash"), str(script)],
                cwd=directory,
                env=env,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            json_files = list(pathlib.Path(directory).glob("*.json"))
            html_files = list(pathlib.Path(directory).glob("*.html"))
            txt_files = list(pathlib.Path(directory).glob("*.txt"))
            self.assertEqual(len(json_files), 1)
            self.assertEqual(len(html_files), 1)
            self.assertEqual(len(txt_files), 1)
            if os.name == "posix":
                for report_path in (json_files[0], html_files[0], txt_files[0]):
                    self.assertEqual(stat.S_IMODE(report_path.stat().st_mode), 0o600)
            payload = json.loads(json_files[0].read_text(encoding="utf-8"))
            self.assertEqual(payload["host"], host)
            self.assertTrue(payload["sections"])
            self.assertIn("SYNTHETIC", html_files[0].read_text(encoding="utf-8"))
            self.assertIn("SYNTHETIC", txt_files[0].read_text(encoding="utf-8"))

    def test_linux_collector_end_to_end_with_synthetic_commands(self):
        self._run_shell_collector_with_synthetic_commands(
            "Linux", "scripts/linux/linux_audit.sh", "linux-ci.example.invalid"
        )

    def test_macos_collector_end_to_end_with_synthetic_commands(self):
        self._run_shell_collector_with_synthetic_commands(
            "macOS", "scripts/macos/macos_audit.sh", "macos-ci.example.invalid"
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


    def test_cis_aligned_findings_and_dashboard_are_generated(self):
        with tempfile.TemporaryDirectory() as directory:
            source = pathlib.Path(directory) / "input.txt"
            html_path = pathlib.Path(directory) / "report.html"
            json_path = pathlib.Path(directory) / "report.json"
            source.write_text(
                "Host: sample.example.invalid\n"
                "== SSH Configuration\n"
                "permitrootlogin yes\npasswordauthentication yes\npermitemptypasswords yes\n"
                "== Firewall Status\nStatus: inactive\n"
                "== Disk Encryption\n{\"blockdevices\":[{\"name\":\"sda1\",\"type\":\"part\",\"fstype\":\"ext4\",\"mountpoints\":[\"/\"]}]}\n",
                encoding="utf-8",
            )
            subprocess.run([sys.executable, str(HELPER), str(source), str(html_path), str(json_path), "Linux"], check=True)
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["schema_version"], "2.1")
            self.assertEqual(payload["analysis"]["score"], 0)
            ssh_x11 = next(item for item in payload["analysis"]["checks"] if item["id"] == "SSH-04")
            self.assertEqual(ssh_x11["status"], "not_assessed")
            self.assertGreater(payload["analysis"]["not_assessed_checks"], 0)
            self.assertLess(payload["analysis"]["coverage_percent"], 100)
            severities = {item["severity"] for item in payload["analysis"]["findings"]}
            self.assertIn("Critical", severities)
            self.assertIn("High", severities)
            dashboard = html_path.read_text(encoding="utf-8")
            self.assertIn("Actionable findings", dashboard)
            self.assertIn("Assessment coverage", dashboard)
            self.assertIn("Control assessment", dashboard)
            self.assertIn("PermitRootLogin", dashboard)
            self.assertIn("not a CIS certification", dashboard)


    def test_missing_security_evidence_is_not_scored_as_a_failure_or_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            source = pathlib.Path(directory) / "input.txt"
            html_path = pathlib.Path(directory) / "report.html"
            json_path = pathlib.Path(directory) / "report.json"
            source.write_text(
                "Host: unknown-evidence.example.invalid\n"
                "== SSH Configuration\nSSH utility unavailable\n"
                "== Firewall Status\nFirewall command not found\n"
                "== Disk Encryption\nlsblk unavailable\n",
                encoding="utf-8",
            )
            subprocess.run([sys.executable, str(HELPER), str(source), str(html_path), str(json_path), "Linux"], check=True)
            analysis = json.loads(json_path.read_text(encoding="utf-8"))["analysis"]
            self.assertIsNone(analysis["score"])
            self.assertEqual(analysis["assessed_checks"], 0)
            self.assertTrue(all(item["status"] == "not_assessed" for item in analysis["checks"]))

    def test_platform_specific_controls_use_explicit_evidence(self):
        cases = {
            "Linux": (
                "Host: linux-baseline.example.invalid\n"
                "== Kernel Hardening Signals\n"
                "kernel.randomize_va_space = 1\n"
                "net.ipv4.conf.all.rp_filter = 0\n"
                "== SSH Configuration\npermitrootlogin no\npasswordauthentication no\n"
                "permitemptypasswords no\nx11forwarding no\n"
                "== Firewall Status\nStatus: active\n"
                "== Disk Encryption\n{\"blockdevices\":[{\"name\":\"cryptroot\",\"type\":\"crypt\",\"fstype\":\"ext4\",\"mountpoints\":[\"/\"]}]}\n",
                {"LINUX-KRN-01", "LINUX-NET-01"},
            ),
            "macOS": (
                "Host: mac-baseline.example.invalid\n"
                "== SSH Configuration\npermitrootlogin no\npasswordauthentication no\n"
                "permitemptypasswords no\nx11forwarding no\n"
                "== Firewall Status\nFirewall is enabled. (State = 1)\n"
                "== FileVault (Disk Encryption) Status\nFileVault is On.\n"
                "== Gatekeeper & SIP Status\nassessments disabled\nSystem Integrity Protection status: disabled.\n",
                {"MACOS-GK-01", "MACOS-SIP-01"},
            ),
            "Windows": (
                "Host: win-baseline.example.invalid\n"
                "== SSH Configuration\nPermitRootLogin no\nPasswordAuthentication no\n"
                "PermitEmptyPasswords no\nX11Forwarding no\n"
                "== Firewall Status\nDomain Enabled: True; DefaultInboundAction: Allow\nPrivate Enabled: True; DefaultInboundAction: Block\nPublic Enabled: True; DefaultInboundAction: Block\n"
                "== Disk Encryption (BitLocker)\nProtectionStatus : On\n"
                "== Antivirus / Defender Status\nRealTimeProtectionEnabled : False\n"
                "== Local Group Policy — Key Security Settings\nRDP Disabled (1=yes): 0\nNLA Required (1=yes): 0\nUAC Enabled (1=yes): 0\nSMBv1 Feature State: Enabled\n",
                {"WIN-DEF-01", "WIN-UAC-01", "WIN-SMB-01", "WIN-RDP-01", "WIN-RDP-02", "WIN-FW-02"},
            ),
        }
        for platform, (report_text, expected_failures) in cases.items():
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                source = root / "input.txt"
                html_path = root / "report.html"
                json_path = root / "report.json"
                source.write_text(report_text, encoding="utf-8")
                subprocess.run([sys.executable, str(HELPER), str(source), str(html_path), str(json_path), platform], check=True)
                analysis = json.loads(json_path.read_text(encoding="utf-8"))["analysis"]
                failed = {item["id"] for item in analysis["findings"]}
                self.assertTrue(expected_failures.issubset(failed), (platform, failed))
                self.assertEqual(analysis["assessed_checks"], analysis["passed_checks"] + analysis["failed_checks"])
                self.assertEqual(analysis["coverage_percent"], round(analysis["assessed_checks"] / len(analysis["checks"]) * 100))

    def test_linux_encryption_requires_every_mounted_block_volume(self):
        cases = [
            ('{"blockdevices":[{"name":"cryptroot","type":"crypt","fstype":"ext4","mountpoints":["/"]}]}', "pass"),
            ('{"blockdevices":[{"name":"cryptroot","type":"crypt","fstype":"ext4","mountpoints":["/"]},{"name":"sdb1","type":"part","fstype":"xfs","mountpoints":["/data"]}]}', "fail"),
            ('lsblk unavailable', "not_assessed"),
        ]
        for block_json, expected in cases:
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                source, html_path, json_path = root / "input.txt", root / "report.html", root / "report.json"
                source.write_text("Host: storage.example.invalid\n== Disk Encryption\n" + block_json + "\n", encoding="utf-8")
                subprocess.run([sys.executable, str(HELPER), str(source), str(html_path), str(json_path), "Linux"], check=True)
                analysis = json.loads(json_path.read_text(encoding="utf-8"))["analysis"]
                control = next(item for item in analysis["checks"] if item["id"] == "ENC-01")
                self.assertEqual(control["status"], expected)

    def test_windows_nla_is_not_required_when_rdp_is_disabled(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source, html_path, json_path = root / "input.txt", root / "report.html", root / "report.json"
            source.write_text(
                "Host: rdp-disabled.example.invalid\n"
                "== Local Group Policy — Key Security Settings\n"
                "RDP Disabled (1=yes): 1\nNLA Required (1=yes): 0\n",
                encoding="utf-8",
            )
            subprocess.run([sys.executable, str(HELPER), str(source), str(html_path), str(json_path), "Windows"], check=True)
            analysis = json.loads(json_path.read_text(encoding="utf-8"))["analysis"]
            control = next(item for item in analysis["checks"] if item["id"] == "WIN-RDP-02")
            self.assertEqual(control["status"], "pass")

    def test_fleet_aggregator_accepts_legacy_windows_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            legacy = root / "legacy-windows.json"
            legacy.write_text(
                json.dumps({"host": "legacy.example.invalid", "platform": "Windows", "sections": []}),
                encoding="utf-8",
            )
            output = root / "fleet.json"
            aggregator = ROOT / "scripts" / "common" / "aggregate_reports.py"
            subprocess.run([sys.executable, str(aggregator), "--output", str(output), str(legacy)], check=True)
            fleet = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(fleet["endpoint_count"], 1)
            self.assertEqual(fleet["scored_endpoint_count"], 0)
            self.assertIsNone(fleet["average_score"])
            self.assertEqual(fleet["coverage_percent"], 0)

    def test_multi_endpoint_aggregation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            reports = []
            for index, host in enumerate(("one.example.invalid", "two.example.invalid")):
                source = root / f"input{index}.txt"
                html_path = root / f"report{index}.html"
                json_path = root / f"report{index}.json"
                source.write_text(
                    f"Host: {host}\n== SSH Configuration\npermitrootlogin no\n"
                    "passwordauthentication no\npermitemptypasswords no\nx11forwarding no\n"
                    "== Firewall Status\nStatus: active\n"
                    "== Disk Encryption\n{\"blockdevices\":[{\"name\":\"cryptroot\",\"type\":\"crypt\",\"fstype\":\"ext4\",\"mountpoints\":[\"/\"]}]}\n"
                    "== Kernel Hardening Signals\nkernel.randomize_va_space = 2\n"
                    "net.ipv4.conf.all.rp_filter = 1\n",
                    encoding="utf-8",
                )
                subprocess.run([sys.executable, str(HELPER), str(source), str(html_path), str(json_path), "Linux"], check=True)
                reports.append(str(json_path))
            output = root / "fleet.json"
            aggregator = ROOT / "scripts" / "common" / "aggregate_reports.py"
            subprocess.run([sys.executable, str(aggregator), "--output", str(output), *reports], check=True)
            fleet = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(fleet["schema_version"], "1.1")
            self.assertEqual(fleet["endpoint_count"], 2)
            self.assertEqual({item["host"] for item in fleet["endpoints"]}, {"one.example.invalid", "two.example.invalid"})
            self.assertEqual(fleet["average_score"], 100.0)
            self.assertEqual(fleet["coverage_percent"], 100)
            self.assertNotIn(str(root), output.read_text(encoding="utf-8"))
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
