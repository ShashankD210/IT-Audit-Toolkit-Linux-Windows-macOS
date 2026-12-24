# Security scoring and coverage

## What the score means

The report generator evaluates a deliberately small set of CIS-aligned starter checks for SSH, host firewall, and storage encryption. It assigns each failed check a severity (Critical, High, Medium, or Low), includes evidence, and gives a suggested next action. The HTML report presents a posture summary and actionable findings. JSON contains the same analysis for automation.

The score is:

`passed checks / (passed checks + failed checks) × 100`

Checks with missing or ambiguous evidence are marked `not_assessed` and excluded from the denominator. A report with no assessed checks has a null score, not 0% or 100%.

## Important limitations

- This is not a complete CIS Benchmark assessment, CIS-CAT result, certification, or compliance attestation.
- Rule coverage is intentionally limited and heuristic. A successful text match does not prove that every control is correctly configured.
- Linux/macOS SSH evaluation prefers `sshd -T` effective settings when available and falls back to visible configuration directives.
- Linux disk encryption evidence uses block-device filesystem/type output. Validate all relevant physical and logical volumes independently.
- Firewall and encryption checks can be incomplete on hosts where commands are unavailable or privileges are restricted.
- Windows scores explicit OpenSSH server directives when present, Windows Firewall profile enablement, and BitLocker protection. Additional Windows controls and richer policy interpretation remain future work.
- Severity is a triage aid, not a substitute for business impact, exploitability, asset criticality, or compensating controls.

## Benchmark alignment

Before using the results for audit evidence, select the exact CIS Benchmark for the OS edition and release, map each local rule to its current recommendation identifier, verify the evidence collection and expected state, and obtain security-owner approval for exceptions. Do not describe the current score as a CIS score in external compliance reporting.

## Multi-endpoint reporting

Use `scripts/common/aggregate_reports.py` to combine endpoint JSON files. The fleet summary includes endpoint inventory, average available score, severity counts, and host-attributed findings. Keep source reports and aggregate files access-controlled; they may contain hostnames, software inventories, IP addresses, and security configuration details.
