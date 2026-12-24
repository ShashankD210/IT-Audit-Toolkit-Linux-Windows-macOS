# Security scoring and coverage

## What the score means

See [Baseline control inventory](BASELINE_CONTROL_INVENTORY.md) for each local rule ID, evidence source, severity, and known limitation.

The report generators evaluate a deliberately small set of CIS-aligned starter checks for SSH, host firewall, storage encryption, and selected platform hardening settings. It assigns each failed check a severity (Critical, High, Medium, or Low), includes evidence, and gives a suggested next action. The HTML report presents a posture summary and actionable findings. JSON contains the same analysis for automation.

The score is:

`passed checks / (passed checks + failed checks) × 100`

Checks with missing or ambiguous evidence are marked `not_assessed` and excluded from the denominator. A report with no assessed checks has a null score, not 0% or 100%.

## Important limitations

- This is not a complete CIS Benchmark assessment, CIS-CAT result, certification, or compliance attestation.
- Rule coverage is intentionally limited and heuristic. A successful text match does not prove that every control is correctly configured.
- Linux/macOS SSH evaluation prefers `sshd -T` effective settings when available and falls back to visible configuration directives.
- Linux checks include SSH directives, firewall evidence, mounted block-volume encryption ancestry from `lsblk` JSON, ASLR (`kernel.randomize_va_space`), and reverse-path filtering (`net.ipv4.conf.all.rp_filter`). Encryption is failed if any mounted block-backed filesystem reported by `lsblk` lacks a crypt ancestor; unavailable or incomplete block-device evidence remains unassessed.
- macOS adds Gatekeeper assessment and System Integrity Protection checks; Windows adds Defender real-time protection, UAC, and SMBv1 checks to its firewall, OpenSSH, and BitLocker checks.
- Firewall and encryption checks can be incomplete on hosts where commands are unavailable or privileges are restricted. The report exposes assessment coverage and per-control `not_assessed` statuses; missing evidence is not treated as a pass.
- Windows checks use effective ActiveStore firewall profiles and list enabled inbound allow rules with address/port filters for human review. They assess profile enablement, default inbound Block policy, BitLocker protection, Defender real-time protection, UAC, SMBv1, RDP exposure, and NLA. Firewall allow-rule inventory is not an automated judgement of business necessity; review remote-address and port scope. Registry NLA evidence is not a full evaluation of every Group Policy/MDM source.
- macOS persistence collection includes launchd plist metadata, disabled launchd overrides, background task/login item records where available, system extensions, and privileged helper locations. It is inventory only, not a malware verdict.
- Severity is a triage aid, not a substitute for business impact, exploitability, asset criticality, or compensating controls.

## Benchmark alignment

See [CIS Benchmark mapping](CIS_BENCHMARK_MAPPING.md) for the named benchmark releases, profiles, verified recommendation references, and intentionally unmapped local controls. Do not infer a mapping where the crosswalk shows no verified one-to-one recommendation.

Before using the results for audit evidence, select the exact CIS Benchmark for the OS edition and release, map each local rule to its current recommendation identifier, verify the evidence collection and expected state, and obtain security-owner approval for exceptions. Do not describe the current score as a CIS score in external compliance reporting.

## Multi-endpoint reporting

Use `scripts/common/aggregate_reports.py` to combine endpoint JSON files. The fleet summary includes endpoint inventory, average available score, severity counts, and host-attributed findings. Average scores are descriptive only and should not be used as an organization-wide compliance percentage when endpoint check coverage differs. Keep source reports and aggregate files access-controlled; they may contain hostnames, software inventories, IP addresses, and security configuration details.
