#!/usr/bin/env bash
# Read-only native macOS smoke test, including a complete unprivileged audit run.
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
    echo "This smoke test must run on macOS." >&2
    exit 1
fi

for command_name in sw_vers fdesetup spctl csrutil launchctl python3; do
    command -v "$command_name" >/dev/null 2>&1 || {
        echo "Required macOS command unavailable: $command_name" >&2
        exit 1
    }
done

sw_vers -productVersion >/dev/null
fdesetup status >/dev/null
spctl --status >/dev/null
csrutil status >/dev/null
/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate >/dev/null
launchctl print-disabled system >/dev/null

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
(
    cd "$tmpdir"
    # The collector is read-only; running without sudo also validates graceful
    # handling of permission-limited inventory commands on a hosted runner.
    /bin/bash "$repo_root/scripts/macos/macos_audit.sh" >/dev/null
)

json_file="$(find "$tmpdir" -maxdepth 1 -type f -name 'macos_audit_*.json' -print -quit)"
html_file="${json_file%.json}.html"
txt_file="${json_file%.json}.txt"
if [ -z "$json_file" ] || [ ! -s "$html_file" ] || [ ! -s "$txt_file" ]; then
    echo "The native macOS audit did not produce all three non-empty reports." >&2
    exit 1
fi

python3 - "$json_file" "$html_file" "$txt_file" <<'PY'
import json
import pathlib
import sys

json_path, html_path, text_path = map(pathlib.Path, sys.argv[1:])
payload = json.loads(json_path.read_text(encoding="utf-8"))
assert payload.get("platform") == "macOS", "platform metadata missing"
assert payload.get("schema_version") == "2.1", "unexpected report schema"
sections = payload.get("sections")
assert isinstance(sections, dict), "report sections must be an object"
required = {
    "System Identification",
    "FileVault (Disk Encryption) Status",
    "Firewall Status",
    "Gatekeeper & SIP Status",
    "Login Items / Persistence (LaunchAgents & LaunchDaemons)",
}
missing = required.difference(sections)
assert not missing, f"missing macOS audit sections: {sorted(missing)}"
assert "launchctl" in sections["Login Items / Persistence (LaunchAgents & LaunchDaemons)"], (
    "launchd persistence evidence was not recorded"
)
for path in (json_path, html_path, text_path):
    assert path.stat().st_mode & 0o077 == 0, f"report permissions too broad: {path.name}"
print("Native macOS audit execution and private report output passed.")
PY

echo "Native macOS read-only security probes completed."
