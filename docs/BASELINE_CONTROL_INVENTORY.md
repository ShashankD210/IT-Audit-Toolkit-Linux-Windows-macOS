# Local baseline control inventory

This file lists the toolkit's local rule identifiers. These identifiers are **not CIS recommendation IDs**. A versioned crosswalk is maintained in [CIS_BENCHMARK_MAPPING.md](CIS_BENCHMARK_MAPPING.md); it distinguishes verified recommendation references from controls without a defensible one-to-one mapping. The toolkit does not claim CIS certification.

| Local rule ID | Platform | Evidence collected | Severity if failed | Important limitation |
|---|---|---|---|---|
| SSH-01 | Linux, macOS | Effective sshd -T value where available; otherwise first visible directive | High | Fallback config parsing does not fully resolve Include files or Match blocks. |
| SSH-02 | Linux, macOS | PasswordAuthentication directive | Medium | Password authentication may be required by an approved policy. |
| SSH-03 | Linux, macOS | PermitEmptyPasswords directive | Critical | Only assessed when the setting is explicitly present. |
| SSH-04 | Linux, macOS | X11Forwarding directive | Low | Only assessed when the setting is explicitly present. |
| WIN-SSH-01 | Windows | PermitRootLogin directive | High | Does not evaluate all included files or effective server configuration. |
| WIN-SSH-02 | Windows | PasswordAuthentication directive | Medium | Does not evaluate all included files or effective server configuration. |
| WIN-SSH-03 | Windows | PermitEmptyPasswords directive | Critical | Does not evaluate all included files or effective server configuration. |
| WIN-SSH-04 | Windows | X11Forwarding directive | Low | Does not evaluate all included files or effective server configuration. |
| FW-01 | Linux | UFW active status, firewalld running state, nftables evidence | High | Does not fully evaluate rule quality, interface scope, or default policy across firewall engines. |
| FW-01 | macOS | Application Firewall global state | High | Does not assess every per-application exception. |
| WIN-FW-01 | Windows | Effective ActiveStore Domain, Private, and Public profile enabled states | High | Does not assess every rule's business justification or all policy provenance. |
| WIN-FW-02 | Windows | Effective ActiveStore default inbound action for all three profiles | High | Does not determine whether every explicit allow rule is appropriate; review the accompanying allow-rule inventory. |
| ENC-01 | Linux | lsblk JSON block-device ancestry and mountpoints | High | Assesses mounted block-backed filesystems visible to lsblk; does not assess network/pseudo filesystems, unmounted media, key escrow, or encryption quality. |
| ENC-01 | macOS | FileVault status | High | Does not assess escrow, recovery-key custody, or every external volume. |
| WIN-ENC-01 | Windows | BitLocker protection state | High | Does not validate recovery-key escrow or every removable/data volume. |
| LINUX-KRN-01 | Linux | kernel.randomize_va_space | Medium | A single sysctl value does not validate all kernel hardening settings. |
| LINUX-NET-01 | Linux | net.ipv4.conf.all.rp_filter | Medium | Routing appliances and asymmetric routes may require a different approved mode. |
| MACOS-GK-01 | macOS | Gatekeeper assessment status | High | Does not assess notarization policy exceptions or MDM enforcement. |
| MACOS-SIP-01 | macOS | System Integrity Protection status | High | Does not inspect every platform security feature. |
| MACOS-PERSIST-01 | macOS | LaunchAgent/LaunchDaemon plists, launchctl disabled overrides, background task database, system extensions, privileged helper paths | Informational | Inventory only; does not determine maliciousness, verify signatures, or inspect every user-scoped persistence location. |
| WIN-DEF-01 | Windows | Microsoft Defender real-time protection | Critical | Third-party endpoint protection requires separate approved evidence and is not auto-detected as equivalent. |
| WIN-UAC-01 | Windows | EnableLUA registry signal | High | Does not validate every UAC prompt/elevation policy. |
| WIN-SMB-01 | Windows | SMBv1 optional-feature state | High | Does not inspect SMB signing, SMB encryption, or server/client policy in depth. |
| WIN-RDP-01 | Windows | fDenyTSConnections registry value | High | Flags enabled RDP for review; does not evaluate firewall scope, RD Gateway, or compensating controls. |
| WIN-RDP-02 | Windows | NLA UserAuthentication policy value, falling back to listener value | High | If RDP is disabled, NLA is not applicable; does not validate RD Gateway or third-party authentication interactions. |

## Scoring and coverage

The score is the percentage of assessed checks that pass. not_assessed checks are excluded from the score but included in the coverage denominator. A score without a coverage value is incomplete context; compare endpoints only when platform, benchmark scope, and coverage are comparable.

The current checks are triage signals. They are not a complete CIS Benchmark implementation, CIS-CAT result, compliance attestation, or remediation instruction. Do not use the score as an audit certification. For production compliance reporting, map each local rule to the current CIS recommendation ID and verify expected values against the exact benchmark release and organization-approved profile.
