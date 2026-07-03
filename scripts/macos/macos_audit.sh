#!/usr/bin/env bash
#
# macos_audit.sh — Read-only IT security/config audit collector for macOS.
# No installation required. Run with sudo for full visibility.
#
# Usage: sudo ./macos_audit.sh
# Outputs: TXT, HTML, and JSON reports

set -uo pipefail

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
    echo -e "\n\$ $1" >> "$OUT"
    eval "$1" >> "$OUT" 2>&1
    SECTION_DATA["$CURRENT_SECTION"]+="$(eval "$1" 2>&1)"$'\n'
}

generate_html() {
    echo "<!DOCTYPE html><html><head><meta charset='UTF-8'><title>macOS IT Audit Report - ${HOST}</title>" > "$HTML"
    echo "<style>body{font-family:monospace;margin:20px;background:#f5f5f5}h1{color:#2c3e50}" >> "$HTML"
    echo ".section{margin:15px 0;padding:15px;background:#fff;border-left:4px solid #3498db;box-shadow:0 1px 3px rgba(0,0,0,0.1)}" >> "$HTML"
    echo "pre{background:#f0f0f0;padding:10px;overflow-x:auto;border:1px solid #ddd;margin:5px 0}" >> "$HTML"
    echo "</style></head><body>" >> "$HTML"
    echo "<h1>macOS IT Audit Report</h1><p><strong>Generated:</strong> $(date)</p><p><strong>Host:</strong> ${HOST}</p><hr>" >> "$HTML"
    
    while IFS= read -r line; do
        esc="${line//</&lt;}"
        esc="${esc//>/&gt;}"
        if [[ "$line" =~ ^==[[:space:]] ]]; then
            echo "<div class=\"section\"><h2>${esc}</h2><pre>" >> "$HTML"
        else
            echo "$esc" >> "$HTML"
        fi
    done < "$OUT"
    echo "</pre></div></body></html>" >> "$HTML"
}

generate_json() {
    {
        echo "{"
        echo "  \"report\": \"macOS IT Audit Report\","
        echo "  \"generated\": \"$(date)\","
        echo "  \"host\": \"${HOST}\","
        echo "  \"sections\": {"
        
        local first=true
        for sec in "${SECTIONS[@]}"; do
            if [ "$first" = true ]; then
                first=false
            else
                echo ","
            fi
            local data="${SECTION_DATA[$sec]:-}"
            data=$(echo "$data" | sed 's/\\/\\\\/g; s/"/\\"/g; s/\t/\\t/g' | tr '\n' '|' | sed 's/|$//')
            printf "    \"%s\": \"%s\"" "$sec" "$data"
        done
        
        echo ""
        echo "  }"
        echo "}"
    } > "$JSON"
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
run "ls -la /Library/LaunchAgents /Library/LaunchDaemons 2>/dev/null"
run "ls -la ~/Library/LaunchAgents 2>/dev/null"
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

generate_html
generate_json

echo ""
echo "========================================"
echo "Audit Complete! Reports Generated:"
echo "  • TXT  : ${OUT}"
echo "  • HTML : ${HTML}"
echo "  • JSON : ${JSON}"
echo "========================================"