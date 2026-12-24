# IT Audit Toolkit — Linux, Windows & macOS

A practical, open-source-first toolkit for auditing endpoint and server security posture across the three major operating systems. It has two parts:

1. **Recommended open-source tools** — battle-tested projects to install for deep, ongoing auditing.
2. **Included scripts** — lightweight, dependency-free collectors (`scripts/linux/linux_audit.sh`, `scripts/macos/macos_audit.sh`, `scripts/windows/windows_audit.ps1`) you can run immediately on any machine, no installs required, to get a fast baseline report.

Use the scripts for quick point-in-time snapshots and pre-audit triage. Use the recommended tools below for continuous monitoring, compliance scoring, and deeper checks (rootkits, CIS benchmarks, vulnerability data, etc.).

---

## 1. Cross-platform (works on all three)

| Tool | Purpose | Link |
|---|---|---|
| **osquery** | Query OS state (processes, users, network, packages) via SQL. Great for fleet-wide auditing and building your own checks. | osquery.io |
| **OpenSCAP / SCAP Workbench** | Run CIS/DISA STIG benchmark scans and get pass/fail compliance reports. | open-scap.org |
| **Wazuh** | Free, open-source SIEM + host intrusion detection (file integrity monitoring, log analysis, CIS-CAT integration). Good if you want ongoing monitoring, not just one-off audits. | wazuh.com |
| **Nmap** | Network-facing audit: open ports, service/version detection, and NSE scripts for vuln checks. | nmap.org |
| **Lynis** | Actually cross-platform (Linux/macOS/Unix) — see below, but worth noting it also runs on macOS. | cisofy.com/lynis |

## 2. Linux

| Tool | Purpose |
|---|---|
| **Lynis** | The gold standard for Linux/Unix hardening audits — hundreds of checks (SSH, firewall, kernel, file permissions, PAM, etc.) with a hardening index score. `apt install lynis` / `sudo lynis audit system` |
| **rkhunter / chkrootkit** | Rootkit and malware signature scanning. |
| **OpenSCAP `oscap`** | CIS Benchmark / DISA STIG compliance scanning with remediation scripts. |
| **AIDE** | File integrity monitoring (detects unauthorized file changes). |
| **Auditd (audit framework)** | Kernel-level auditing of syscalls, file access, and user actions — built into most distros, just needs configuring rules. |
| **Fail2ban** | Not an auditor per se, but auditing its config/logs tells you brute-force exposure. |

## 3. Windows

| Tool | Purpose |
|---|---|
| **Microsoft Sysinternals Suite** (Autoruns, Process Explorer, TCPView, Sigcheck) | Free from Microsoft — inspect startup persistence, running processes, signed binaries, live network connections. |
| **CIS-CAT Lite** | Free CIS Benchmark compliance scanner for Windows (and other OSes) with a scored report. |
| **OpenSCAP / SCAP Workbench** | Same as above — DISA STIG / CIS scans for Windows too. |
| **PingCastle** | Free Active Directory security audit tool — excellent if the machine is domain-joined or you're auditing an AD environment. |
| **Windows Defender / `Get-MpComputerStatus`** | Built-in; confirm real-time protection, definitions, and last scan are current. |
| **osquery** | Same cross-platform querying, works well on Windows fleets too. |

## 4. macOS

| Tool | Purpose |
|---|---|
| **osquery** | Same as above, first-class macOS support. |
| **Lynis** | Also supports macOS system hardening checks. |
| **Santa** (Google) | Binary allow/deny-listing — audit what's been allowed to execute. |
| **LuLu** (Objective-See) | Free outbound firewall — useful to audit network egress behavior. |
| **BlockBlock / KnockKnock / TaskExplorer** (Objective-See suite) | Free tools specifically built to audit persistence mechanisms (launch agents/daemons, login items) — a common macOS malware vector. |
| **mSCP (macOS Security Compliance Project)** | NIST/CIS-aligned, Apple-endorsed open-source project for generating and auditing against macOS hardening baselines. |

---

## How to use the included scripts

```bash
# Linux
cd scripts/linux
chmod +x linux_audit.sh
sudo ./linux_audit.sh          # sudo recommended for full visibility

# macOS  
cd scripts/macos
chmod +x macos_audit.sh
sudo ./macos_audit.sh
```

```powershell
# Windows (run PowerShell as Administrator)
cd scripts/windows
Set-ExecutionPolicy -Scope Process Bypass
.\windows_audit.ps1
```

Each script:
- Requires no installation — uses only tools built into the OS.
- Generates TXT (plain text), HTML (an actionable findings dashboard), and JSON (machine-readable).
- Adds a limited CIS-aligned starter score and Critical/High/Medium/Low findings where evidence is available; this is heuristic triage, not a certification.
- Is read-only / non-destructive — it only inspects and reports, never changes system state.

### What the scripts check
- OS/kernel version & patch level
- Local user accounts, admin/root-level accounts, password policy signals
- Listening network ports and services
- Firewall status
- Installed software inventory
- Startup/persistence items (cron, launchd, scheduled tasks, services, autoruns)
- Disk usage and encryption status (mounted Linux block-volume ancestry, FileVault / BitLocker where checkable)
- Recent/failed login activity
- Risky configuration flags (e.g., SSH root login, SUID binaries, Defender status, Gatekeeper/SIP, UAC, SMBv1, RDP/NLA exposure, effective Windows Firewall profile policy, and selected kernel hardening signals)

### Suggested audit workflow
1. Run the relevant script on each target machine → securely collect the JSON reports centrally.
2. Combine endpoint JSON files with `python3 scripts/common/aggregate_reports.py --output fleet-summary.json host-a.json host-b.json` for fleet-level severity totals and average available score.
3. Run **Lynis** (Linux/macOS) or **CIS-CAT Lite** (Windows) for a deeper compliance baseline.
4. Run **OpenSCAP** against a CIS or STIG profile if you need a formal compliance report.
5. For fleets, deploy **osquery** (optionally fed into **Wazuh**) for continuous, queryable visibility instead of one-off scans.
6. Run **Nmap** from an external vantage point to confirm the network-facing attack surface matches what the host-level scan reported.

## CIS benchmark mapping

See [docs/CIS_BENCHMARK_MAPPING.md](docs/CIS_BENCHMARK_MAPPING.md) for the versioned benchmark/profile crosswalk. It records exact recommendation IDs only where the benchmark release and profile were verified; other local checks remain explicitly unmapped rather than receiving guessed IDs.

## Security scoring and coverage

The built-in scoring rules are a limited CIS-aligned starter baseline, not a complete CIS Benchmark implementation or certification. Unassessed checks are excluded from the score. Review [docs/SECURITY_SCORING.md](docs/SECURITY_SCORING.md) and the [local control inventory](docs/BASELINE_CONTROL_INVENTORY.md) before using scores for audit or compliance decisions.

## Report handling and privacy

**Important:** TXT, HTML, and JSON reports may expose hostnames, usernames, IP addresses,
installed software, listening services, scheduled tasks, and authentication-event metadata.
Store reports securely, restrict access, and redact them before sharing. Do not commit
reports from real systems to a public repository. Generated report files are excluded by
the repository's `.gitignore`; this does not remove files already tracked by Git.

The included collectors are point-in-time inventory tools, not a certification of
compliance or a substitute for a qualified security assessment. Review each finding in
the context of the host's role and approved security baseline before taking remediation
action.


## Requirements and validation

- Linux and macOS collectors require Bash 4+ and Python 3 to generate the TXT, HTML, and JSON reports. On macOS, install a current Bash if the system Bash is too old.
- Windows collector runs in Windows PowerShell 5.1 or PowerShell 7; run elevated for the fullest inventory.
- The shared report generator uses only Python's standard library; no third-party Python packages are required.
- Pull requests run static validation (Bash parsing, report-format regression tests, and PowerShell parser checks). CI intentionally does not execute full audits against hosted runners, because audit output can contain sensitive machine information.
- Run the collectors only on systems you own or are authorized to assess. Reports should be treated as sensitive operational data.


## Installation and execution guide

See [docs/INSTALLATION.md](docs/INSTALLATION.md) for prerequisites, safe execution examples, output locations, permissions, troubleshooting, and release installation.

## Sample reports

The `examples/` directory contains deliberately synthetic reports for Linux, macOS, and Windows. They use reserved example hostnames and fabricated values; they are format demonstrations, not evidence from real systems.

## Releases

Version tags matching `v*` trigger a GitHub Release containing a ZIP archive of the scripts, documentation, examples, license, and a SHA-256 checksum file. Releases are source bundles; no installer or privileged service is installed.
