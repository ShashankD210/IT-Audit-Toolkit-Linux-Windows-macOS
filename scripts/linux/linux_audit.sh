#!/usr/bin/env bash
#
# linux_audit.sh — Read-only IT security/config audit collector for Linux.
# No installation required. Run with sudo for full visibility.
#
# Usage: sudo ./linux_audit.sh
# Outputs: TXT, HTML, and JSON reports

set -uo pipefail

TIMESTAMP=$(date +%Y%m%d_%H%M%S)
HOST=$(hostname)
OUT="linux_audit_${HOST}_${TIMESTAMP}.txt"
HTML="linux_audit_${HOST}_${TIMESTAMP}.html"
JSON="linux_audit_${HOST}_${TIMESTAMP}.json"

echo "========================================"
echo "  ██╗████████╗ █████╗ ██╗     ██╗██╗ ██████╗ "
echo "  ██║╚══██╔══██╗██╔══██╗██║     ██║██║██╔═══██╗"
echo "  ██║   ██║   ██║███████║██║     ██║██║██║   ██║"
echo "  ██║   ██║   ██║██╔══██║██║     ██║██║██║   ██║"
echo "  ██║   ██║   ██║██║  ██║███████╗██║██║╚██████╔╝"
echo "  ╚═╝   ╚═╝   ╚═╝╚═╝  ╚═╝╚══════╝╚═╝╚═╝ ╚═════╝ "
echo "========================================"
echo " Linux IT Security Audit Tool"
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
    local result
    result=$(eval "$1" 2>&1)
    echo "$result" >> "$OUT"
    SECTION_DATA["$CURRENT_SECTION"]+="${result}"$'\n'
}

generate_html() {
    echo "<!DOCTYPE html><html><head><meta charset='UTF-8'><title>Linux IT Audit Report - ${HOST}</title>" > "$HTML"
    echo "<style>body{font-family:monospace;margin:20px;background:#f5f5f5}h1{color:#2c3e50}" >> "$HTML"
    echo ".section{margin:15px 0;padding:15px;background:#fff;border-left:4px solid #3498db;box-shadow:0 1px 3px rgba(0,0,0,0.1)}" >> "$HTML"
    echo "pre{background:#f0f0f0;padding:10px;overflow-x:auto;border:1px solid #ddd;margin:5px 0}" >> "$HTML"
    echo "</style></head><body>" >> "$HTML"
    echo "<h1>Linux IT Audit Report</h1><p><strong>Generated:</strong> $(date)</p><p><strong>Host:</strong> ${HOST}</p><hr>" >> "$HTML"
    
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
        echo "  \"report\": \"Linux IT Audit Report\","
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

echo "Linux IT Audit Report" > "$OUT"
echo "Generated: $(date)" >> "$OUT"
echo "Host: $(hostname)" >> "$OUT"

if [ "$(id -u)" -ne 0 ]; then
    echo -e "\nWARNING: not running as root — some sections will be incomplete.\n" >> "$OUT"
    echo "[!] WARNING: Running without root privileges - some checks may be incomplete"
fi

section "System Identification"
run "cat /etc/os-release"
run "uname -a"
run "uptime"

section "Patch / Update Status"
if command -v apt >/dev/null 2>&1; then
    run "apt list --upgradable 2>/dev/null"
elif command -v dnf >/dev/null 2>&1; then
    run "dnf check-update"
elif command -v yum >/dev/null 2>&1; then
    run "yum check-update"
fi

section "CPU / Memory / Disk"
run "lscpu | head -20"
run "free -h"
run "df -hT"

section "User Accounts"
run "cat /etc/passwd"
echo -e "\nAccounts with UID 0 (root-equivalent):" >> "$OUT"
run "awk -F: '(\$3 == 0) {print}' /etc/passwd"
echo -e "\nUsers with a login shell:" >> "$OUT"
run "awk -F: '\$7 !~ /(nologin|false)$/ {print \$1, \$7}' /etc/passwd"
echo -e "\nSudoers:" >> "$OUT"
run "cat /etc/sudoers 2>/dev/null; ls /etc/sudoers.d/ 2>/dev/null"
echo -e "\nAccounts with empty passwords:" >> "$OUT"
run "awk -F: '(\$2 == \"\") {print}' /etc/shadow 2>/dev/null"

section "Password / Login Policy"
run "cat /etc/login.defs | grep -E 'PASS_(MAX|MIN)_DAYS|PASS_MIN_LEN'"
run "cat /etc/security/pwquality.conf 2>/dev/null"

section "Network — Listening Ports & Interfaces"
if command -v ip >/dev/null 2>&1; then
    run "ip a"
elif command -v ifconfig >/dev/null 2>&1; then
    run "ifconfig -a"
else
    echo "No 'ip' or 'ifconfig' found on this system — skipping interface listing." >> "$OUT"
fi

if command -v ss >/dev/null 2>&1; then
    run "ss -tulnp"
elif command -v netstat >/dev/null 2>&1; then
    run "netstat -tulnp"
else
    echo "No 'ss' or 'netstat' found on this system — skipping listening-port scan." >> "$OUT"
fi

section "Firewall Status"
run "ufw status verbose 2>/dev/null"
run "firewall-cmd --state 2>/dev/null; firewall-cmd --list-all 2>/dev/null"
run "iptables -L -n -v 2>/dev/null"

section "SSH Configuration"
if [ -f /etc/ssh/sshd_config ]; then
    run "grep -Ei '^(PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords|Protocol|X11Forwarding)' /etc/ssh/sshd_config"
else
    echo "No /etc/ssh/sshd_config found — SSH server not installed on this host." >> "$OUT"
fi

section "Installed Packages (count)"
if command -v dpkg >/dev/null 2>&1; then
    run "dpkg -l | grep '^ii' | wc -l"
elif command -v rpm >/dev/null 2>&1; then
    run "rpm -qa | wc -l"
fi

section "Running Services"
run "systemctl list-units --type=service --state=running --no-pager"

section "Scheduled Tasks (cron / systemd timers)"
run "for u in /var/spool/cron/crontabs/*; do echo \$u; cat \$u 2>/dev/null; done"
run "cat /etc/crontab 2>/dev/null"
run "ls /etc/cron.d/ /etc/cron.daily/ 2>/dev/null"
run "systemctl list-timers --no-pager"

section "SUID / SGID Binaries"
run "find / -xdev -perm -4000 -o -perm -2000 -type f 2>/dev/null | head -50"

section "World-Writable Files (top-level scan, excludes /proc /sys)"
run "find / -xdev -type f -perm -0002 2>/dev/null | grep -v -E '^/(proc|sys)' | head -50"

section "Recent / Failed Logins"
run "last -a | head -30"
run "lastb -a 2>/dev/null | head -30"

section "Kernel Hardening Signals"
run "sysctl kernel.randomize_va_space net.ipv4.conf.all.rp_filter net.ipv4.ip_forward 2>/dev/null"

echo -e "\n\nDone. Full report saved to: $OUT" | tee -a "$OUT"
echo "Recommended follow-ups: run 'lynis audit system' and 'rkhunter --check' for deeper analysis."

generate_html
generate_json

echo ""
echo "========================================"
echo "Audit Complete! Reports Generated:"
echo "  • TXT  : ${OUT}"
echo "  • HTML : ${HTML}"
echo "  • JSON : ${JSON}"
echo "========================================"