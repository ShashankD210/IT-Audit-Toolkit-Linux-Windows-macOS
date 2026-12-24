# Versioned CIS Benchmark crosswalk

**Crosswalk revision:** 2026-12-24  
**Purpose:** Trace local toolkit checks to a named CIS Benchmark release and profile where an exact recommendation reference has been verified. A local rule ID is never itself a CIS recommendation ID.

## Benchmark scope pinned for this crosswalk

| Platform scope | Benchmark release | Profiles | Official CIS catalog |
|---|---|---|---|
| Ubuntu Linux 24.04 LTS | v2.0.0 | Level 1 Server, Level 2 Server, Level 1 Workstation, Level 2 Workstation | https://www.cisecurity.org/benchmark/ubuntu_linux |
| Windows 11 Enterprise | v5.1.0 (current catalog release) | Level 1, Level 2 | https://www.cisecurity.org/benchmark/microsoft_windows_desktop |
| Microsoft Intune for Defender Anti-Virus | v1.0.0 (separate Intune policy benchmark) | Intune policy profile; not a direct match for this endpoint-local Defender status probe | https://www.cisecurity.org/cybersecurity-tools/cis-cat-pro-assessor/cis-benchmarks-supported-by-cis-cat-pro |
| Apple macOS 15.0 Sequoia | v3.0.0 (December 2026 release) | Level 1, Level 2 | https://www.cisecurity.org/benchmark/apple_os |

The selected OS versions are explicit, versioned targets, not a claim that every Linux distribution, Windows edition, or macOS release is covered. CIS Ubuntu Linux 24.04 LTS v2.0.0 was announced in June 2026; CIS Windows 11 Enterprise v5.1.0 was announced in September 2026; and CIS macOS 15.0 Sequoia v3.0.0 was announced in December 2026. The December 2026 update does not list a newer Windows 11 Enterprise benchmark, so v5.1.0 is retained as the latest release identified in the official release notices as of 2026-12-24. Re-check the official catalog before each audit cycle.

## Local-rule crosswalk

| Local rule | Target benchmark/profile | CIS recommendation ID | Mapping state and interpretation |
|---|---|---|---|
| SSH-01 (Linux) | Ubuntu 24.04 LTS v2.0.0; L1 Server and L1 Workstation | 5.1.20 — Ensure sshd PermitRootLogin is disabled | **Verified reference.** Local check uses effective `sshd -T` when available. This does not cover other distributions or every Match context. |
| SSH-02 (Linux) | Ubuntu 24.04 LTS v2.0.0; L1 Server/Workstation | — | No exact one-to-one ID verified in this crosswalk. Confirm the release's SSH recommendation title and audit procedure before assigning an ID. |
| SSH-03 (Linux) | Ubuntu 24.04 LTS v2.0.0; L1 Server/Workstation | — | No exact one-to-one ID verified. |
| SSH-04 (Linux) | Ubuntu 24.04 LTS v2.0.0; L1 Server/Workstation | — | No exact one-to-one ID verified. |
| SSH-01–04 (macOS) | macOS 15 Sequoia v3.0.0; L1/L2 | — | No exact release-specific recommendation IDs verified. Generic OpenSSH settings must not be assumed to map to a macOS CIS recommendation. |
| WIN-SSH-01–04 | Windows 11 Enterprise v5.1.0; L1/L2 | — | No direct Windows 11 recommendation mapping verified for the OpenSSH optional server configuration. |
| FW-01 (Linux) | Ubuntu 24.04 LTS v2.0.0; L1 Server/Workstation | — | **No direct mapping.** Local rule accepts UFW, firewalld, nftables, or iptables; a UFW-specific recommendation cannot represent all these implementations. |
| FW-01 (macOS) | macOS 15 Sequoia v3.0.0; L1/L2 | — | No exact release-specific recommendation ID verified. |
| WIN-FW-01 | Windows 11 Enterprise v5.1.0; L1 | — | No exact ID verified against v5.1.0. Prior Windows 11 benchmark releases use per-profile firewall-state recommendations; revalidate IDs and profile scope against v5.1.0 before attaching them. |
| WIN-FW-02 | Windows 11 Enterprise v5.1.0; L1 | — | No exact ID verified against v5.1.0. The local control assesses all three effective ActiveStore default inbound actions; do not map one profile's recommendation to all three without checking the benchmark. |
| ENC-01 (Linux) | Ubuntu 24.04 LTS v2.0.0; L1/L2 Server and Workstation | — | No single exact recommendation maps to this local all-mounted-volume LUKS ancestry heuristic. Benchmark storage recommendations are more specific to filesystem layout and implementation. |
| ENC-01 (macOS) | macOS 15 Sequoia v3.0.0; L1/L2 | — | No exact v3.0.0 recommendation ID verified. Prior Sequoia v2.0.0 materials used 2.6.6 for FileVault; that prior-version ID is not asserted for v3.0.0. |
| WIN-ENC-01 | Windows 11 Enterprise v5.1.0; L1/L2 | — | No exact ID verified. BitLocker and recovery-key escrow requirements must be checked against the selected Windows profile and edition. |
| LINUX-KRN-01 | Ubuntu 24.04 LTS v2.0.0; L1 Server/Workstation | — | No exact v2.0.0 recommendation ID verified for this precise `kernel.randomize_va_space=2` check. |
| LINUX-NET-01 | Ubuntu 24.04 LTS v2.0.0; L1 Server/Workstation | — | The benchmark contains reverse-path-filtering guidance, but the exact recommendation number was not validated from the full release document; intentionally left blank. |
| MACOS-GK-01 | macOS 15 Sequoia v3.0.0; L1/L2 | — | No exact v3.0.0 recommendation ID verified. |
| MACOS-SIP-01 | macOS 15 Sequoia v3.0.0; L1/L2 | — | No exact v3.0.0 recommendation ID verified. |
| MACOS-PERSIST-01 | macOS 15 Sequoia v3.0.0; L1/L2 | — | Inventory-only control; no exact CIS recommendation mapping verified. |
| WIN-DEF-01 | Microsoft Intune for Defender Anti-Virus v1.0.0; Intune policy profile (scope reference only) | — | The benchmark covers Intune-managed Defender policy, not the endpoint-local status probe in this toolkit. No direct recommendation mapping is asserted; use the benchmark only when auditing the corresponding Intune policy configuration. |
| WIN-UAC-01 | Windows 11 Enterprise v5.1.0; L1/L2 | — | No exact recommendation ID verified for the single `EnableLUA` registry signal. UAC recommendations can cover additional policy settings. |
| WIN-SMB-01 | Windows 11 Enterprise v5.1.0; L1/L2 | — | No exact recommendation ID verified for the optional-feature state alone. SMB signing, encryption, and protocol policy are outside this local check. |
| WIN-RDP-01 | Windows 11 Enterprise v5.1.0; L2 candidate | 18.10.57.3.2.1 — Allow users to connect remotely by using Remote Desktop Services | **Reference located in v5.1.0:** the ID/title appears in the named benchmark material. The local registry signal is not equivalent to the complete benchmark audit procedure; verify profile applicability and full evidence requirements in the licensed benchmark before reporting compliance. |
| WIN-RDP-02 | Windows 11 Enterprise v5.1.0; L1 candidate | 18.10.57.3.9.4 — Require user authentication for remote connections by using Network Level Authentication | **Reference located in v5.1.0:** the ID/title appears in the named benchmark material. The local registry signal is not equivalent to the complete benchmark audit procedure; verify profile applicability and full evidence requirements in the licensed benchmark before reporting compliance. |

## Interpretation rules

1. **Verified** means the recommendation number, title, benchmark release, and profile were checked against that exact release's benchmark text.
2. **Prior-version reference only** means a prior release was checked, but the current catalog release has not yet been reconciled. Do not present it as a current-version mapping.
3. A dash means no exact one-to-one mapping has been verified. It is safer to leave the mapping unresolved than to guess an ID from a similarly named control.
4. Level 2 extends Level 1 in CIS benchmarks; it is not a standalone profile. Choose the profile based on the system role and approved policy.
5. The local RDP disable signal is stricter than the L1 NLA recommendation: disabling RDP is an L2-oriented choice and may be inappropriate where remote administration is approved. The NLA check is conditional on RDP being enabled.
6. A CIS recommendation may require more evidence than the local check. A matching title or registry value does not make the local check equivalent to the complete CIS audit procedure.

## Source register

- CIS Ubuntu Linux benchmark catalog: https://www.cisecurity.org/benchmark/ubuntu_linux
- CIS Microsoft Windows Desktop benchmark catalog: https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- CIS Apple macOS benchmark catalog: https://www.cisecurity.org/benchmark/apple_os
- CIS Ubuntu Linux 24.04 LTS v2.0.0 release notice (June 2026): https://www.cisecurity.org/insights/blog/cis-benchmarks-june-2026-update
- CIS Windows 11 Enterprise v5.1.0 release notice (September 2026): https://www.cisecurity.org/insights/blog/cis-benchmarks-september-2026-update
- CIS Apple macOS 15.0 Sequoia v3.0.0 release notice (December 2026): https://www.cisecurity.org/insights/blog/cis-benchmarks-december-2026-update
- CIS-CAT supported benchmark catalog (includes Microsoft Intune for Defender Anti-Virus v1.0.0): https://www.cisecurity.org/cybersecurity-tools/cis-cat-pro/cis-benchmarks-supported-by-cis-cat-pro

This document is a conservative crosswalk, not a reproduction of CIS benchmark content. Consult the licensed/current benchmark documents for complete recommendation text, rationale, audit procedures, remediation, and profile applicability.
