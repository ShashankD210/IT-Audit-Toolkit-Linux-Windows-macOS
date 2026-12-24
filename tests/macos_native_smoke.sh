#!/usr/bin/env bash
# Read-only native macOS smoke probes. Does not run the full audit or alter settings.
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
    echo "This smoke test must run on macOS." >&2
    exit 1
fi

for command_name in sw_vers fdesetup spctl csrutil launchctl; do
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

echo "Native macOS read-only security probes completed."
