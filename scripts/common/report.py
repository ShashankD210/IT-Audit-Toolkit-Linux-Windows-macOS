#!/usr/bin/env python3
"""Create escaped audit reports, heuristic CIS-aligned findings, and a posture score."""
import datetime
import html
import json
import pathlib
import re
import sys


def _section_text(sections, *names):
    return "\n".join(str(sections.get(name, "")) for name in names).lower()


def _setting_evidence(text, key):
    """Return only the first explicit setting for a directive."""
    match = re.search(r"(?im)^\s*" + re.escape(key) + r"\s+(\S+)", text)
    return match.group(0).strip() if match else ""


def _matching_evidence(text, pattern):
    """Return only lines containing the requested explicit evidence."""
    return "\n".join(line.strip() for line in text.splitlines() if re.search(pattern, line, re.I))


def _linux_mounted_volume_encryption(text):
    """Assess each mounted block filesystem exposed by lsblk JSON."""
    match = re.search(r'(?s)\{\s*"blockdevices"\s*:.*\}', text)
    if not match:
        return ""
    try:
        tree = json.loads(match.group(0)).get("blockdevices", [])
    except (json.JSONDecodeError, AttributeError, TypeError):
        return ""
    mounted = []

    def visit(nodes, ancestors=()):
        for node in nodes or []:
            kind = str(node.get("type", "")).lower()
            chain = ancestors + (kind,)
            mountpoints = node.get("mountpoints")
            if mountpoints is None:
                mountpoints = node.get("mountpoint")
            if isinstance(mountpoints, str):
                mountpoints = [mountpoints]
            for mountpoint in mountpoints or []:
                if mountpoint and str(mountpoint).strip() and str(mountpoint).lower() != "[swap]":
                    encrypted = "crypt" in chain or str(node.get("fstype", "")).lower() == "crypto_luks"
                    mounted.append((str(mountpoint), str(node.get("name", "unknown")), encrypted))
            visit(node.get("children", []), chain)

    visit(tree)
    if not mounted:
        return ""
    unencrypted = [(mount, name) for mount, name, encrypted in mounted if not encrypted]
    details = ", ".join(f"{mount} ({name})" for mount, name in unencrypted[:12])
    return (f"Mounted block filesystems: {len(mounted)}; unencrypted mounted filesystems: "
            f"{len(unencrypted)}" + (f"; unencrypted: {details}" if details else "; all mounted entries have a crypt ancestor"))


def _linux_firewall_evidence(text):
    """Prefer explicit active service state, then an input-chain default policy."""
    if re.search(r"(?im)^status:\s*active\b", text):
        return "UFW status: active"
    if re.search(r"(?im)^running\s*$", text):
        return "firewalld state: running"
    nft = re.search(r"(?is)chain\s+input\s*\{([^}]*)\}", text)
    if nft:
        policy = re.search(r"(?i)policy\s+(accept|drop|reject)\b", nft.group(1))
        if policy:
            return "nftables input chain policy: " + policy.group(1)
    iptables = re.search(r"(?im)^chain input \(policy (accept|drop|reject)\)", text)
    if iptables:
        return "iptables input chain policy: " + iptables.group(1)
    if re.search(r"(?im)^status:\s*inactive\b", text):
        return "UFW status: inactive"
    return ""


def analyze(platform, sections):
    """Evaluate a small, transparent baseline. Unknown evidence is not counted as a pass."""
    findings = []
    checks = []

    def check(rule, title, area, evidence, bad, severity, recommendation, reference):
        if not evidence.strip():
            checks.append({"id": rule, "title": title, "status": "not_assessed", "reference": reference})
            return
        if bad(evidence):
            findings.append({
                "id": rule, "title": title, "area": area, "severity": severity,
                "status": "fail", "evidence": evidence.strip()[:600],
                "recommendation": recommendation, "reference": reference,
            })
            checks.append({"id": rule, "title": title, "status": "fail", "reference": reference})
        else:
            checks.append({"id": rule, "title": title, "status": "pass", "reference": reference})

    ssh_raw = _section_text(sections, "SSH Configuration", "SSH Server Configuration")
    ssh_settings = {
        key: _setting_evidence(ssh_raw, key)
        for key in ("permitrootlogin", "passwordauthentication", "permitemptypasswords", "x11forwarding")
    }
    check("SSH-01", "Disable SSH root login", "SSH", ssh_settings["permitrootlogin"],
          lambda x: bool(re.search(r"\byes\b", x)),
          "High", "Set PermitRootLogin no in the effective sshd configuration, then validate and reload sshd.",
          "CIS-aligned SSH baseline; verify against the applicable CIS benchmark version.")
    check("SSH-02", "Disable SSH password authentication", "SSH", ssh_settings["passwordauthentication"],
          lambda x: bool(re.search(r"\byes\b", x)),
          "Medium", "Prefer key-based authentication and set PasswordAuthentication no where operationally appropriate.",
          "CIS-aligned SSH baseline; verify against the applicable CIS benchmark version.")
    check("SSH-03", "Disallow empty SSH passwords", "SSH", ssh_settings["permitemptypasswords"],
          lambda x: bool(re.search(r"\byes\b", x)),
          "Critical", "Set PermitEmptyPasswords no and review account authentication policy.",
          "CIS-aligned SSH baseline; verify against the applicable CIS benchmark version.")
    check("SSH-04", "Disable SSH X11 forwarding", "SSH", ssh_settings["x11forwarding"],
          lambda x: bool(re.search(r"\byes\b", x)),
          "Low", "Set X11Forwarding no unless an approved use case requires it.",
          "CIS-aligned SSH baseline; verify against the applicable CIS benchmark version.")

    if platform.lower() == "linux":
        firewall_raw = _section_text(sections, "Firewall Status")
        firewall = _linux_firewall_evidence(firewall_raw)
        check("FW-01", "Host firewall is enabled", "Firewall", firewall,
              lambda x: bool(re.search(r"status:\s*inactive|policy:\s*accept", x)),
              "High", "Enable and configure the host firewall (for example, UFW, firewalld, nftables, or iptables) with an approved inbound policy.",
              "CIS-aligned network firewall baseline.")
        encryption_raw = _section_text(sections, "Disk Encryption", "Disk Encryption Status")
        encryption = _linux_mounted_volume_encryption(encryption_raw)
        check("ENC-01", "All mounted block filesystems have encryption evidence", "Encryption", encryption,
              lambda x: bool(re.search(r"unencrypted mounted filesystems:\s*[1-9]", x)),
              "High", "Review each mounted block filesystem. Encrypt sensitive data volumes with an approved mechanism and verify key custody; document approved exceptions.",
              "No single distribution-independent CIS recommendation covers every storage topology. See the versioned crosswalk for supported benchmark scope.")
    elif platform.lower() == "macos":
        firewall_raw = _section_text(sections, "Firewall Status")
        firewall = "\n".join(line for line in firewall_raw.splitlines()
                             if re.search(r"firewall is (enabled|disabled)|state\s*=\s*[01]\b", line))
        check("FW-01", "Application firewall is enabled", "Firewall", firewall,
              lambda x: not (bool(re.search(r"state\s+is\s+enabled|firewall is enabled", x)) or
                             bool(re.search(r"state\s*=\s*1\b", x))),
              "High", "Enable the macOS Application Firewall and review its inbound connection policy.",
              "CIS macOS benchmark family; confirm the benchmark release for the installed macOS version.")
        encryption_raw = _section_text(sections, "FileVault (Disk Encryption) Status")
        encryption = encryption_raw if re.search(r"filevault is (on|off)", encryption_raw) else ""
        check("ENC-01", "FileVault is enabled", "Encryption", encryption,
              lambda x: "filevault is on" not in x and "filevault is enabled" not in x,
              "High", "Enable FileVault and escrow recovery keys using the organization's approved process.",
              "CIS macOS benchmark family; confirm the benchmark release for the installed macOS version.")
    elif platform.lower() == "windows":
        firewall = _section_text(sections, "Firewall Status")
        check("FW-01", "Windows Firewall profiles are enabled", "Firewall", firewall,
              lambda x: bool(re.search(r"enabled\s*[:=]\s*false", x)) or
                        len(re.findall(r"enabled\s*[:=]\s*true", x)) < 3,
              "High", "Enable Domain, Private, and Public Windows Firewall profiles and apply approved inbound rules.",
              "CIS Windows benchmark family; confirm the benchmark release for the installed Windows version.")
        inbound_default = _matching_evidence(firewall, r"defaultinboundaction\s*:\s*(block|allow)")
        check("WIN-FW-02", "Block unsolicited inbound traffic by default", "Firewall", inbound_default,
              lambda x: len(re.findall(r"defaultinboundaction\s*:\s*block", x, re.I)) < 3 or
                        bool(re.search(r"defaultinboundaction\s*:\s*allow", x, re.I)),
              "High", "Set the effective inbound default action to Block for Domain, Private, and Public profiles; retain explicit, least-privilege allow rules.",
              "CIS Windows Firewall profile guidance; see the versioned crosswalk and verify the target edition/profile.")
        encryption = _section_text(sections, "Disk Encryption (BitLocker)")
        check("ENC-01", "BitLocker protection is enabled", "Encryption", encryption,
              lambda x: "protectionstatus" not in x or
                        not bool(re.search(r"protectionstatus\s*[:=]\s*(on|1)", x)),
              "High", "Enable BitLocker on eligible fixed volumes and escrow recovery keys in an approved directory.",
              "CIS Windows benchmark family; confirm the benchmark release for the installed Windows version.")

    if platform.lower() == "linux":
        kernel = _section_text(sections, "Kernel Hardening Signals")
        aslr = _matching_evidence(kernel, r"kernel\.randomize_va_space\s*=\s*[0-9]+")
        check("LINUX-KRN-01", "Enable full address-space layout randomization", "Kernel", aslr,
              lambda x: int(re.search(r"=\s*([0-9]+)", x).group(1)) < 2,
              "Medium", "Set kernel.randomize_va_space = 2 unless a documented compatibility exception applies.",
              "CIS-aligned Linux kernel baseline; validate for the distribution and release.")
        rp_filter = _matching_evidence(kernel, r"net\.ipv4\.conf\.all\.rp_filter\s*=\s*[0-9]+")
        check("LINUX-NET-01", "Enable reverse-path filtering", "Network", rp_filter,
              lambda x: int(re.search(r"=\s*([0-9]+)", x).group(1)) == 0,
              "Medium", "Set net.ipv4.conf.all.rp_filter to an approved non-zero mode; assess routing requirements first.",
              "CIS-aligned Linux network baseline; validate for the distribution and release.")
    elif platform.lower() == "macos":
        security = _section_text(sections, "Gatekeeper & SIP Status")
        gatekeeper = _matching_evidence(security, r"assessments (enabled|disabled)")
        check("MACOS-GK-01", "Keep Gatekeeper assessments enabled", "Application Security", gatekeeper,
              lambda x: bool(re.search(r"assessments disabled", x)),
              "High", "Enable Gatekeeper assessments and investigate any policy exception.",
              "CIS-aligned macOS security baseline; validate for the installed macOS release.")
        sip = _matching_evidence(security, r"system integrity protection status:")
        check("MACOS-SIP-01", "Keep System Integrity Protection enabled", "Platform Integrity", sip,
              lambda x: bool(re.search(r"status:\s*disabled", x)),
              "High", "Enable System Integrity Protection using Apple's supported recovery workflow.",
              "CIS-aligned macOS security baseline; validate for the installed macOS release.")
    elif platform.lower() == "windows":
        defender = _section_text(sections, "Antivirus / Defender Status")
        realtime = _matching_evidence(defender, r"realtimeprotectionenabled\s*:\s*(true|false)")
        check("WIN-DEF-01", "Enable Microsoft Defender real-time protection", "Endpoint Protection", realtime,
              lambda x: bool(re.search(r":\s*false\b", x)),
              "Critical", "Enable Microsoft Defender real-time protection or verify an approved enterprise endpoint protection replacement.",
              "CIS-aligned Windows endpoint protection baseline; validate for the Windows edition.")
        uac_section = _section_text(sections, "Local Group Policy — Key Security Settings")
        uac = _matching_evidence(uac_section, r"uac enabled \(1=yes\):\s*[01]")
        check("WIN-UAC-01", "Enable User Account Control", "Access Control", uac,
              lambda x: bool(re.search(r":\s*0\b", x)),
              "High", "Enable UAC (EnableLUA=1) and enforce approved elevation policies.",
              "CIS-aligned Windows security baseline; validate for the Windows edition.")
        smb = _matching_evidence(uac_section, r"smbv1 feature state:\s*(enabled|disabled)")
        check("WIN-SMB-01", "Disable SMBv1", "Network", smb,
              lambda x: bool(re.search(r"enabled", x)),
              "High", "Disable the SMBv1 optional feature unless a formally approved legacy dependency exists.",
              "CIS-aligned Windows network baseline; validate for the Windows edition.")
        rdp = _matching_evidence(uac_section, r"rdp disabled \(1=yes\):\s*[01]")
        check("WIN-RDP-01", "Review Remote Desktop exposure", "Remote Access", rdp,
              lambda x: bool(re.search(r":\s*0\b", x)),
              "High", "Disable Remote Desktop when it is not required. If required, restrict access to approved networks and enforce Network Level Authentication.",
              "CIS Windows remote-access recommendation; see versioned crosswalk.")
        nla = _matching_evidence(uac_section, r"nla required \(1=yes\):\s*[01]")
        if re.search(r"rdp disabled \(1=yes\):\s*1\b", rdp):
            nla_evidence = "RDP is disabled; Network Level Authentication is not applicable to an inactive listener."
        else:
            nla_evidence = nla
        check("WIN-RDP-02", "Require Network Level Authentication for Remote Desktop", "Remote Access", nla_evidence,
              lambda x: bool(re.search(r":\s*0\b", x)),
              "High", "Require Network Level Authentication for enabled Remote Desktop listeners and verify the effective policy setting.",
              "CIS Windows remote-access recommendation; see versioned crosswalk.")

    assessed = [item for item in checks if item["status"] in ("pass", "fail")]
    passed = sum(item["status"] == "pass" for item in assessed)
    score = round((passed / len(assessed)) * 100) if assessed else None
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    findings.sort(key=lambda item: order[item["severity"]])
    return {
        "framework": "CIS-aligned starter baseline (heuristic; not a CIS certification)",
        "baseline_version": "starter-2026.12",
        "score": score,
        "assessed_checks": len(assessed),
        "passed_checks": passed,
        "failed_checks": len(findings),
        "not_assessed_checks": sum(item["status"] == "not_assessed" for item in checks),
        "coverage_percent": round((len(assessed) / len(checks)) * 100) if checks else 0,
        "severity_counts": {severity: sum(item["severity"] == severity for item in findings) for severity in ("Critical", "High", "Medium", "Low")},
        "checks": checks,
        "findings": findings,
    }


def parse_sections(text):
    sections, current, lines = {}, None, []
    for line in text.splitlines():
        if line.startswith("== "):
            if current is not None:
                sections[current] = "\n".join(lines).strip()
            current, lines = line[3:].strip(), []
        elif current is not None:
            lines.append(line)
    if current is not None:
        sections[current] = "\n".join(lines).strip()
    return sections


def render_html(payload, output_path):
    title = payload["report"]
    analysis = payload["analysis"]
    score = "Not enough evidence" if analysis["score"] is None else str(analysis["score"]) + "%"
    parts = [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
        "<title>" + html.escape(title) + "</title><style>body{font:14px/1.5 system-ui,sans-serif;margin:2rem;background:#f5f6f8;color:#20242a}main{max-width:1100px;margin:auto}.card,.section{background:white;padding:1rem;margin:1rem 0;border-radius:8px}.grid{display:flex;gap:1rem;flex-wrap:wrap}.metric{min-width:130px}.Critical{border-left:5px solid #8b1e1e}.High{border-left:5px solid #c45b25}.Medium{border-left:5px solid #b58a21}.Low{border-left:5px solid #3978b8}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f5f6;padding:.75rem}table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.5rem;border-bottom:1px solid #ddd}small{color:#555}</style></head><body><main>",
        "<h1>" + html.escape(title) + "</h1><p>Host: " + html.escape(payload["host"]) + " · Generated: " + html.escape(payload["generated"]) + "</p>",
        "<div class=\"grid\"><div class=\"card metric\"><small>Baseline score</small><h2>" + html.escape(score) + "</h2></div><div class=\"card metric\"><small>Assessment coverage</small><h2>" + str(analysis["coverage_percent"]) + "%</h2></div><div class=\"card metric\"><small>Assessed checks</small><h2>" + str(analysis["assessed_checks"]) + "</h2></div><div class=\"card metric\"><small>Findings</small><h2>" + str(len(analysis["findings"])) + "</h2></div></div>",
        "<p><small>" + html.escape(analysis["framework"]) + "</small></p><h2>Actionable findings</h2>",
    ]
    if not analysis["findings"]:
        parts.append("<p>No failed checks were identified by the starter rules. Unassessed checks are not counted as passes.</p>")
    for item in analysis["findings"]:
        parts.append("<section class=\"card " + item["severity"] + "\"><h3>" + html.escape(item["severity"] + " · " + item["title"]) + "</h3><p>" + html.escape(item["recommendation"]) + "</p><p><small>" + html.escape(item["id"] + " · " + item["reference"]) + "</small></p><pre>" + html.escape(item["evidence"]) + "</pre></section>")
    parts.append("<h2>Control assessment</h2><table><thead><tr><th>Control</th><th>Check</th><th>Status</th></tr></thead><tbody>")
    for item in analysis["checks"]:
        parts.append("<tr><td>" + html.escape(item["id"]) + "</td><td>" + html.escape(item["title"]) + "</td><td>" + html.escape(item["status"].replace("_", " ")) + "</td></tr>")
    parts.append("</tbody></table>")
    parts.append("<p><small>Severity totals: " + html.escape(", ".join(key + ": " + str(value) for key, value in analysis["severity_counts"].items())) + "</small></p>")
    parts.append("<h2>Collected sections</h2>")
    if isinstance(payload["sections"], dict):
        section_items = payload["sections"].items()
    else:
        section_items = ((item["name"], item["data"]) for item in payload["sections"])
    for name, data in section_items:
        parts.append("<section class=\"section\"><h3>" + html.escape(name) + "</h3><pre>" + html.escape(str(data)) + "</pre></section>")
    parts.append("</main></body></html>")
    pathlib.Path(output_path).write_text("\n".join(parts) + "\n", encoding="utf-8")


def main():
    if len(sys.argv) != 5:
        raise SystemExit("usage: report.py INPUT.txt OUTPUT.html OUTPUT.json PLATFORM")
    source, html_path, json_path = map(pathlib.Path, sys.argv[1:4])
    platform = sys.argv[4]
    text = source.read_text(encoding="utf-8", errors="replace")
    sections = parse_sections(text)
    host = next((line[6:].strip() for line in text.splitlines() if line.startswith("Host: ")), "unknown")
    generated = datetime.datetime.now(datetime.timezone.utc).isoformat()
    title = platform + " IT Audit Report"
    payload = {
        "schema_version": "2.1",
        "report": title,
        "generated": generated,
        "host": host,
        "platform": platform,
        "sections": sections,
        "analysis": analyze(platform, sections),
    }
    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    render_html(payload, html_path)


if __name__ == "__main__":
    main()
