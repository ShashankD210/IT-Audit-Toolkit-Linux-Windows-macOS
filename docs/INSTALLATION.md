# Installation and execution

This toolkit is a set of read-only inventory scripts. It does not install an agent, modify security settings, or remediate findings. Run it only on systems you own or are explicitly authorized to assess.

## Get the toolkit

Clone the repository:

```sh
git clone https://github.com/ShashankD210/IT-Audit-Toolkit-Linux-Windows-macOS.git
cd IT-Audit-Toolkit-Linux-Windows-macOS
```

Alternatively, download and extract a versioned ZIP from the repository's **Releases** page. Verify the archive using the accompanying `SHA256SUMS.txt` file (for example, `sha256sum -c SHA256SUMS.txt` on Linux).

## Requirements

| Platform | Requirements | Recommended privileges |
|---|---|---|
| Linux | Bash 4+, Python 3 | Run with sudo for complete visibility |
| macOS | Bash 4+, Python 3; install a current Bash if the system Bash is older | Run with sudo for complete visibility |
| Windows | Windows PowerShell 5.1 or PowerShell 7 | Run PowerShell as Administrator for complete visibility |

Linux and macOS collectors use Python's standard library only. No third-party Python packages are needed. Windows uses built-in PowerShell cmdlets and Windows management interfaces.

## Run on Linux

From the repository root:

```sh
chmod +x scripts/linux/linux_audit.sh
sudo ./scripts/linux/linux_audit.sh
```

## Run on macOS

Ensure Bash 4+ is installed and invoke the script with that Bash executable. For example, when Homebrew Bash is available as `/opt/homebrew/bin/bash`:

```sh
chmod +x scripts/macos/macos_audit.sh
sudo /opt/homebrew/bin/bash ./scripts/macos/macos_audit.sh
```

On Intel Homebrew installations, the Bash path may be `/usr/local/bin/bash`. Confirm with `bash --version`.

## Run on Windows

Open PowerShell in the repository root. For the current process only, allow the script to run and execute it:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\windows\windows_audit.ps1
```

Use an elevated PowerShell window when possible. The execution-policy setting applies only to the current process; follow your organization's script-signing and execution policies.

## Output files

Each collector writes TXT, HTML, and JSON reports to its current working directory. Filenames include the platform, hostname, and timestamp. On Linux and macOS, the collectors set a restrictive `umask 077` before creating reports, so new files are owner-readable and owner-writable only (mode `0600` on typical POSIX filesystems). The JSON output includes a versioned analysis object with a heuristic CIS-aligned starter score, assessment coverage, per-control pass/fail/not-assessed states, severity totals, and Critical/High/Medium/Low findings. The Windows `sections` field remains an array of objects with `name` and `data` properties for backward compatibility.

Treat every generated report as sensitive operational data. Reports can contain hostnames, usernames, IP addresses, installed software, services, scheduled tasks, and authentication-event metadata. Store them with restricted access, redact before sharing, and do not commit reports from real machines to the public repository. Synthetic examples are provided in `examples/`.

## Fleet aggregation

After securely collecting endpoint JSON reports on an authorized management host, combine them into a fleet summary:

```sh
python3 scripts/common/aggregate_reports.py --output fleet-summary.json path/to/host-a.json path/to/host-b.json
```

The aggregator reports endpoint counts, average available score, aggregate check coverage, severity totals, duplicate hostnames, and per-host findings. It accepts legacy Windows JSON without an analysis object as unscored inventory and omits absolute input paths from the summary. The output is created with owner-only permissions on POSIX systems. Store it as sensitive operational data.

## Scoring limitations

The included checks are a small, transparent CIS-aligned starter baseline, not a complete CIS Benchmark implementation or certification. Scores cover only checks for which the collector captured evidence; unassessed checks are excluded rather than treated as passes. Validate each rule against the exact CIS benchmark version, OS release, and organizational policy before using scores for compliance decisions. See [Security scoring and coverage](SECURITY_SCORING.md).

## Troubleshooting

- **Python 3 not found (Linux/macOS):** install Python 3 using your OS package manager and confirm `python3 --version`.
- **Bash version too old (macOS):** install a current Bash and invoke the script with its full path.
- **Incomplete output:** rerun with the recommended administrative privileges after confirming authorization.
- **A command is unavailable:** collectors tolerate many missing platform utilities; the corresponding section may be empty or contain an error message.
- **PowerShell blocks execution:** consult your administrator and organizational policy; do not change machine-wide execution policy just to run this collector.

## Validation and development

Pull requests run Linux and macOS synthetic collector/report tests, Bash syntax checks, ShellCheck, Windows PowerShell parsing and PSScriptAnalyzer checks, Windows synthetic report tests, plus an SPDX SBOM generation and Trivy source/dependency scan. CI does not perform a full audit of the hosted runners. For platform-specific smoke testing, use disposable test machines populated only with non-sensitive test data.
