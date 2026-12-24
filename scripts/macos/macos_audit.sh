#!/usr/bin/env bash
#
# macos_audit.sh — Read-only IT security/config audit collector for macOS.
# No installation required. Run with sudo for full visibility.
#
# Usage: sudo ./macos_audit.sh
# Outputs: TXT, HTML, and JSON reports

set -uo pipefail

# Audit output can contain sensitive host and account data; default to owner-only files.
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPORT_HELPER="${SCRIPT_DIR}/../common/report.py"
if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: Python 3 is required to generate safe HTML/JSON reports." >&2
    exit 1
fi

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
HOST=$(hostname)
OUT="macos_audit_${HOST}_${TIMESTAMP}.txt"
HTML="macos_audit_${HOST}_${TIMESTAMP}.html"
JSON="macos_audit_${HOST}_${TIMESTAMP}.json"

echo "========================================"
echo "  ██╗████████╗ █████╗ ██╗     ██╗██╗ ██████╗ "
echo "  ██║╚══██╔══██╗██╔══██╗██║     ██║██║██╔═══██╗"
echo "  ██║   ██║   ██║███████║██║     ██║██║██║   ██║"
echo "  ██║   ██║   ██║██╔══██║██║     ██║██║██║   ██║"
echo "  ██║   ██║   ██║██║  ██║███████╗██║██║╚██████╔╝"
echo "  ╚═╝   ╚═╝   ╚═╝╚═╝  ╚═╝╚══════╝╚═╝╚═╝ ╚═════╝ "
echo "========================================"
echo " macOS IT Security Audit Tool"
echo " Host: ${HOST}"
echo " Time: $(date)"
echo "========================================"

declare -a SECTIONS
declare -A SECTION_DATA
CURRENT_SECTION=""

section() {
    echo -e "\n========================================" >> "$OUT"
    echo "== $1" >> "$OUT"
    echo "========================================" >> "$OUT"
    SECTIONS+=("$1")
    CURRENT_SECTION="$1"
    echo "[*] Running: $1"
}

run() {
    printf "\n$ %s\n" "$1" >> "$OUT"
    local result
    result=$(eval "$1" 2>&1) || true
    printf "%s\n" "$result" >> "$OUT"
    SECTION_DATA["$CURRENT_SECTION"]+="${result}"$'\n'
}

generate_reports() {
    python3 "$REPORT_HELPER" "$OUT" "$HTML" "$JSON" "macOS"
}

echo "macOS IT Audit Report" > "$OUT"
echo "Generated: $(date)" >> "$OUT"
echo "Host: $(hostname)" >> "$OUT"

if [ "$(id -u)" -ne 0 ]; then
    echo -e "\nWARNING: not running as root/sudo — some sections will be incomplete.\n" >> "$OUT"
    echo "[!] WARNING: Running without root privileges - some checks may be incomplete"
fi

section "System Identification"
run "sw_vers"
run "uname -a"
run "system_profiler SPHardwareDataType"

section "Software Update Status"
run "softwareupdate -l"

section "User Accounts"
run "dscl . -list /Users | grep -v '^_'"
echo -e "\nAdmin group members:" >> "$OUT"
run "dscl . -read /Groups/admin GroupMembership"

section "FileVault (Disk Encryption) Status"
run "fdesetup status"

section "SSH Configuration"
if command -v sshd >/dev/null 2>&1; then
    run "sshd -T 2>/dev/null | grep -Ei '^(permitrootlogin|passwordauthentication|permitemptypasswords|protocol|x11forwarding)'"
elif [ -f /etc/ssh/sshd_config ]; then
    run "grep -Ei '^[[:space:]]*(PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords|Protocol|X11Forwarding)' /etc/ssh/sshd_config"
else
    echo "No sshd binary or /etc/ssh/sshd_config found — SSH server may not be installed." >> "$OUT"
fi

section "Firewall Status"
run "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"
run "/usr/libexec/ApplicationFirewall/socketfilterfw --listapps"

section "Gatekeeper & SIP Status"
run "spctl --status"
run "csrutil status"

section "Network — Listening Ports & Interfaces"
if command -v ifconfig >/dev/null 2>&1; then
    run "ifconfig -a"
else
    echo "'ifconfig' not found — skipping interface listing." >> "$OUT"
fi
if command -v lsof >/dev/null 2>&1; then
    run "lsof -iTCP -sTCP:LISTEN -P -n"
else
    echo "'lsof' not found — skipping listening-port scan." >> "$OUT"
fi

section "Installed Applications"
run "system_profiler SPApplicationsDataType | grep -E 'Location|Version' | head -100"

section "Login Items / Persistence (LaunchAgents & LaunchDaemons)"
run "for directory in /Library/LaunchAgents /Library/LaunchDaemons /Users/*/Library/LaunchAgents; do if [ -d \"\$directory\" ]; then find \"\$directory\" -maxdepth 1 -type f -name '*.plist' -print; fi; done"
run "for directory in /Library/LaunchAgents /Library/LaunchDaemons /Users/*/Library/LaunchAgents; do if [ -d \"\$directory\" ]; then find \"\$directory\" -maxdepth 1 -type f -name '*.plist' -print0; fi; done | while IFS= read -r -d '' plist; do plutil -lint \"\$plist\"; plutil -p \"\$plist\" | grep -E 'Label|Program|ProgramArguments|RunAtLoad|KeepAlive|WatchPaths|QueueDirectories|StartInterval' || true; done"
run "launchctl print-disabled system 2>/dev/null"
run "launchctl print-disabled gui/$(id -u) 2>/dev/null"
run "sfltool dumpbtm 2>/dev/null | head -200"
run "systemextensionsctl list 2>/dev/null"
run "ls -la /Library/PrivilegedHelperTools /Library/StartupItems 2>/dev/null"
run "osascript -e 'tell application \"System Events\" to get the name of every login item' 2>/dev/null"

section "Scheduled Tasks (launchd + legacy cron)"
run "launchctl list | head -50"
run "crontab -l 2>/dev/null"

section "Recent / Failed Logins"
run "last -20"
run "log show --predicate 'eventMessage contains \"authentication failure\"' --last 1d 2>/dev/null | tail -30"

section "Time Machine / Backup Status"
run "tmutil status"

echo -e "\n\nDone. Full report saved to: $OUT" | tee -a "$OUT"
echo "Recommended follow-ups: run 'lynis audit system' and inspect with Objective-See's KnockKnock/BlockBlock for deeper persistence analysis."

generate_reports

echo ""
echo "========================================"
echo "Audit Complete! Reports Generated:"
echo "  • TXT  : ${OUT}"
echo "  • HTML : ${HTML}"
echo "  • JSON : ${JSON}"
echo "========================================"