<#
.SYNOPSIS
    windows_audit.ps1 - Read-only IT security/config audit collector for Windows.
    No installation required. Run PowerShell as Administrator for full visibility.
    Outputs: TXT, HTML, and JSON reports

.USAGE
    Set-ExecutionPolicy -Scope Process Bypass
    .\windows_audit.ps1
#>

param(
    [switch]$SelfTest
)

$ErrorActionPreference = "Stop"
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$hostname = $env:COMPUTERNAME
$txtFile = "windows_audit_${hostname}_${timestamp}.txt"
$htmlFile = "windows_audit_${hostname}_${timestamp}.html"
$jsonFile = "windows_audit_${hostname}_${timestamp}.json"

Write-Host "========================================"
Write-Host "  ██╗████████╗ █████╗ ██╗     ██╗██╗ ██████╗ "
Write-Host "  ██║╚══██╔══██╗██╔══██╗██║     ██║██║██╔═══██╗"
Write-Host "  ██║   ██║   ██║███████║██║     ██║██║██║   ██║"
Write-Host "  ██║   ██║   ██║██╔══██║██║     ██║██║██║   ██║"
Write-Host "  ██║   ██║   ██║██║  ██║███████╗██║██║╚██████╔╝"
Write-Host "  ╚═╝   ╚═╝   ╚═╝╚═╝  ╚═╝╚══════╝╚═╝╚═╝ ╚═════╝ "
Write-Host "========================================"
Write-Host " Windows IT Security Audit Tool"
Write-Host " Host: $($env:COMPUTERNAME)"
Write-Host " Time: $(Get-Date)"
Write-Host "========================================"

$sections = @()
$sectionData = [ordered]@{}
$currentSection = $null

function Write-Section($title) {
    $null = Add-Content $txtFile "`n========================================"
    $null = Add-Content $txtFile "== $title"
    $null = Add-Content $txtFile "========================================"
    $script:sections += $title
    $script:sectionData[$title] = [System.Collections.Generic.List[string]]::new()
    $script:currentSection = $title
    Write-Host "[*] Running: $title"
}

function Write-Run($label, [ScriptBlock]$block) {
    $null = Add-Content $txtFile "`n-- $label --"
    try {
        $result = (& $block 2>&1 | Out-String).TrimEnd()
        if ([string]::IsNullOrWhiteSpace($result)) { $result = "(No output)" }
    } catch {
        $result = "Error: $($_.Exception.Message)"
    }
    $null = Add-Content $txtFile $result
    if ($null -ne $script:currentSection) {
        $script:sectionData[$script:currentSection].Add("-- $label --`n$result")
    }
}

function Get-PostureAnalysis() {
    $findings = @()
    $checks = @()
    $passed = 0
    $ssh = ($script:sectionData["SSH Configuration"] -join "`n")
    $sshRules = @(
        @{ id = 'WIN-SSH-01'; pattern = '(?im)^\s*PermitRootLogin\s+'; bad = '(?im)^\s*PermitRootLogin\s+yes\b'; title = 'Disable SSH root login'; severity = 'High'; recommendation = 'Set PermitRootLogin no in the OpenSSH server configuration.' },
        @{ id = 'WIN-SSH-02'; pattern = '(?im)^\s*PasswordAuthentication\s+'; bad = '(?im)^\s*PasswordAuthentication\s+yes\b'; title = 'Disable SSH password authentication'; severity = 'Medium'; recommendation = 'Prefer key-based authentication and set PasswordAuthentication no where operationally appropriate.' },
        @{ id = 'WIN-SSH-03'; pattern = '(?im)^\s*PermitEmptyPasswords\s+'; bad = '(?im)^\s*PermitEmptyPasswords\s+yes\b'; title = 'Disallow empty SSH passwords'; severity = 'Critical'; recommendation = 'Set PermitEmptyPasswords no.' },
        @{ id = 'WIN-SSH-04'; pattern = '(?im)^\s*X11Forwarding\s+'; bad = '(?im)^\s*X11Forwarding\s+yes\b'; title = 'Disable SSH X11 forwarding'; severity = 'Low'; recommendation = 'Set X11Forwarding no unless an approved use case requires it.' }
    )
    foreach ($rule in $sshRules) {
        $setting = [regex]::Match($ssh, ($rule.pattern + '\S+'))
        if ($setting.Success) {
            if ([regex]::IsMatch($setting.Value, $rule.bad)) {
                $findings += [ordered]@{ id = $rule.id; title = $rule.title; area = 'SSH'; severity = $rule.severity; status = 'fail'; evidence = $ssh; recommendation = $rule.recommendation; reference = 'CIS-aligned SSH baseline; verify the applicable benchmark release.' }
                $checks += [ordered]@{ id = $rule.id; status = 'fail' }
            } else {
                $passed++; $checks += [ordered]@{ id = $rule.id; status = 'pass' }
            }
        } else {
            $checks += [ordered]@{ id = $rule.id; status = 'not_assessed' }
        }
    }
    $firewall = ($script:sectionData["Firewall Status"] -join "`n")
    if ($firewall -match 'Enabled\s*:\s*(True|False)') {
        $enabledProfiles = ([regex]::Matches($firewall, 'Enabled\s*:\s*True')).Count
        if ($enabledProfiles -lt 3) {
            $findings += [ordered]@{ id = 'WIN-FW-01'; title = 'Enable all Windows Firewall profiles'; area = 'Firewall'; severity = 'High'; status = 'fail'; evidence = $firewall; recommendation = 'Enable Domain, Private, and Public firewall profiles and review inbound rules.'; reference = 'CIS Windows benchmark family; verify the applicable release.' }
            $checks += [ordered]@{ id = 'WIN-FW-01'; status = 'fail' }
        } else {
            $passed++; $checks += [ordered]@{ id = 'WIN-FW-01'; status = 'pass' }
        }
    } else {
        $checks += [ordered]@{ id = 'WIN-FW-01'; status = 'not_assessed' }
    }
    $inboundActions = [regex]::Matches($firewall, 'DefaultInboundAction:\s*(Block|Allow)')
    if ($inboundActions.Count -gt 0) {
        $blockProfiles = [regex]::Matches($firewall, 'DefaultInboundAction:\s*Block').Count
        if ($blockProfiles -lt 3 -or $firewall -match 'DefaultInboundAction:\s*Allow') {
            $findings += [ordered]@{ id = 'WIN-FW-02'; title = 'Block unsolicited inbound traffic by default'; area = 'Firewall'; severity = 'High'; status = 'fail'; evidence = $firewall; recommendation = 'Set the effective inbound default action to Block for Domain, Private, and Public profiles; retain explicit, least-privilege allow rules.'; reference = 'CIS Windows Firewall profile guidance.' }
            $checks += [ordered]@{ id = 'WIN-FW-02'; status = 'fail' }
        } else { $passed++; $checks += [ordered]@{ id = 'WIN-FW-02'; status = 'pass' } }
    } else { $checks += [ordered]@{ id = 'WIN-FW-02'; status = 'not_assessed' } }
    $bitlocker = ($script:sectionData["Disk Encryption (BitLocker)"] -join "`n")
    if ($bitlocker -match 'ProtectionStatus\s*:\s*(On|Off)') {
        if ($bitlocker -notmatch 'ProtectionStatus\s*:\s*On' -or $bitlocker -match 'ProtectionStatus\s*:\s*Off') {
            $findings += [ordered]@{ id = 'WIN-ENC-01'; title = 'Enable BitLocker protection'; area = 'Encryption'; severity = 'High'; status = 'fail'; evidence = $bitlocker; recommendation = 'Enable BitLocker on eligible fixed volumes and escrow recovery keys using the approved process.'; reference = 'CIS Windows benchmark family; verify the applicable release.' }
            $checks += [ordered]@{ id = 'WIN-ENC-01'; status = 'fail' }
        } else {
            $passed++; $checks += [ordered]@{ id = 'WIN-ENC-01'; status = 'pass' }
        }
    } else {
        $checks += [ordered]@{ id = 'WIN-ENC-01'; status = 'not_assessed' }
    }
    $defender = ($script:sectionData["Antivirus / Defender Status"] -join "`n")
    if ($defender -match 'RealTimeProtectionEnabled\s*:\s*(True|False)') {
        if ($defender -match 'RealTimeProtectionEnabled\s*:\s*False') {
            $findings += [ordered]@{ id = 'WIN-DEF-01'; title = 'Enable Microsoft Defender real-time protection'; area = 'Endpoint Protection'; severity = 'Critical'; status = 'fail'; evidence = $defender; recommendation = 'Enable Microsoft Defender real-time protection or verify an approved enterprise endpoint protection replacement.'; reference = 'CIS-aligned Windows endpoint protection baseline.' }
            $checks += [ordered]@{ id = 'WIN-DEF-01'; status = 'fail' }
        } else {
            $passed++; $checks += [ordered]@{ id = 'WIN-DEF-01'; status = 'pass' }
        }
    } else { $checks += [ordered]@{ id = 'WIN-DEF-01'; status = 'not_assessed' } }
    $policy = ($script:sectionData["Local Group Policy — Key Security Settings"] -join "`n")
    if ($policy -match 'UAC Enabled \(1=yes\):\s*[01]') {
        if ($policy -match 'UAC Enabled \(1=yes\):\s*0') {
            $findings += [ordered]@{ id = 'WIN-UAC-01'; title = 'Enable User Account Control'; area = 'Access Control'; severity = 'High'; status = 'fail'; evidence = $policy; recommendation = 'Enable UAC (EnableLUA=1) and enforce approved elevation policies.'; reference = 'CIS-aligned Windows security baseline.' }
            $checks += [ordered]@{ id = 'WIN-UAC-01'; status = 'fail' }
        } else {
            $passed++; $checks += [ordered]@{ id = 'WIN-UAC-01'; status = 'pass' }
        }
    } else { $checks += [ordered]@{ id = 'WIN-UAC-01'; status = 'not_assessed' } }
    if ($policy -match 'SMBv1 Feature State:\s*(Enabled|Disabled)') {
        if ($policy -match 'SMBv1 Feature State:\s*Enabled') {
            $findings += [ordered]@{ id = 'WIN-SMB-01'; title = 'Disable SMBv1'; area = 'Network'; severity = 'High'; status = 'fail'; evidence = $policy; recommendation = 'Disable the SMBv1 optional feature unless a formally approved legacy dependency exists.'; reference = 'CIS-aligned Windows network baseline.' }
            $checks += [ordered]@{ id = 'WIN-SMB-01'; status = 'fail' }
        } else {
            $passed++; $checks += [ordered]@{ id = 'WIN-SMB-01'; status = 'pass' }
        }
    } else { $checks += [ordered]@{ id = 'WIN-SMB-01'; status = 'not_assessed' } }
    if ($policy -match 'RDP Disabled \(1=yes\):\s*[01]') {
        if ($policy -match 'RDP Disabled \(1=yes\):\s*0') {
            $findings += [ordered]@{ id = 'WIN-RDP-01'; title = 'Review Remote Desktop exposure'; area = 'Remote Access'; severity = 'High'; status = 'fail'; evidence = $policy; recommendation = 'Disable Remote Desktop when it is not required. If required, restrict access to approved networks and enforce Network Level Authentication.'; reference = 'CIS-aligned Windows remote access baseline.' }
            $checks += [ordered]@{ id = 'WIN-RDP-01'; status = 'fail' }
        } else {
            $passed++; $checks += [ordered]@{ id = 'WIN-RDP-01'; status = 'pass' }
        }
    } else { $checks += [ordered]@{ id = 'WIN-RDP-01'; status = 'not_assessed' } }
    $nla = [regex]::Match($policy, 'NLA Required \(1=yes\):\s*([01])')
    if ($policy -match 'RDP Disabled \(1=yes\):\s*1') {
        $passed++; $checks += [ordered]@{ id = 'WIN-RDP-02'; status = 'pass' }
    } elseif ($nla.Success) {
        if ($nla.Groups[1].Value -eq '0') {
            $findings += [ordered]@{ id = 'WIN-RDP-02'; title = 'Require Network Level Authentication for Remote Desktop'; area = 'Remote Access'; severity = 'High'; status = 'fail'; evidence = $nla.Value; recommendation = 'Require Network Level Authentication for enabled Remote Desktop listeners and verify the effective policy setting.'; reference = 'CIS Windows remote-access recommendation.' }
            $checks += [ordered]@{ id = 'WIN-RDP-02'; status = 'fail' }
        } else { $passed++; $checks += [ordered]@{ id = 'WIN-RDP-02'; status = 'pass' } }
    } else { $checks += [ordered]@{ id = 'WIN-RDP-02'; status = 'not_assessed' } }
    $assessed = @($checks | Where-Object { $_.status -in @('pass','fail') }).Count
    $score = if ($assessed -gt 0) { [math]::Round(($passed / $assessed) * 100) } else { $null }
    return [ordered]@{
        framework = 'CIS-aligned starter baseline (heuristic; not a CIS certification)'
        baseline_version = 'starter-2026.12'
        score = $score
        assessed_checks = $assessed
        passed_checks = $passed
        failed_checks = $findings.Count
        not_assessed_checks = @($checks | Where-Object { $_.status -eq 'not_assessed' }).Count
        coverage_percent = if ($checks.Count -gt 0) { [math]::Round(($assessed / $checks.Count) * 100) } else { 0 }
        severity_counts = [ordered]@{
            Critical = @($findings | Where-Object { $_.severity -eq 'Critical' }).Count
            High = @($findings | Where-Object { $_.severity -eq 'High' }).Count
            Medium = @($findings | Where-Object { $_.severity -eq 'Medium' }).Count
            Low = @($findings | Where-Object { $_.severity -eq 'Low' }).Count
        }
        checks = @($checks)
        findings = @($findings)
    }
}

function Protect-ReportFiles() {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    foreach ($path in @($txtFile, $htmlFile, $jsonFile)) {
        if (Test-Path -LiteralPath $path) {
            try {
                & icacls.exe $path /inheritance:r /grant:r "${identity}:(F)" | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "icacls returned exit code $LASTEXITCODE" }
            } catch {
                Write-Warning "Could not restrict permissions on $path : $($_.Exception.Message)"
            }
        }
    }
}

function Convert-ToHtml() {
    $encode = { param($value) [System.Net.WebUtility]::HtmlEncode([string]$value) }
    $template = @"
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Windows IT Audit Report - $(& $encode $hostname)</title>
<style>
body{font:14px/1.5 system-ui,sans-serif;margin:2rem;background:#f5f6f8;color:#20242a}
.section{background:white;padding:1rem;margin:1rem 0;border-left:4px solid #3978b8}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f5f6;padding:.75rem}
</style></head><body><main><h1>Windows IT Audit Report</h1>
<p>Generated: $(& $encode (Get-Date -Format o))</p><p>Host: $(& $encode $hostname)</p>
"@
    $analysis = Get-PostureAnalysis
    $scoreText = if ($null -eq $analysis.score) { 'Not enough evidence' } else { "$($analysis.score)%" }
    $findingHtml = "<h2>Baseline score: $scoreText</h2><p>Assessment coverage: $($analysis.coverage_percent)% · Assessed checks: $($analysis.assessed_checks) · Not assessed: $($analysis.not_assessed_checks)</p><p>Critical: $($analysis.severity_counts.Critical) · High: $($analysis.severity_counts.High) · Medium: $($analysis.severity_counts.Medium) · Low: $($analysis.severity_counts.Low)</p><h2>Control assessment</h2><ul>"
    foreach ($check in $analysis.checks) { $findingHtml += "<li>$(& $encode $check.id) — $(& $encode $check.status)</li>" }
    $findingHtml += "</ul>"
    foreach ($finding in $analysis.findings) { $findingHtml += "<section class='section'><h3>$(& $encode $finding.severity) - $(& $encode $finding.title)</h3><p>$(& $encode $finding.recommendation)</p><pre>$(& $encode $finding.evidence)</pre></section>" }
    $template += $findingHtml
    $content = Get-Content -LiteralPath $txtFile | ForEach-Object {
        $escaped = & $encode $_
        if ($_ -match "^== ") {
            "</section><section class='section'><h2>$escaped</h2><pre>"
        } else { $escaped }
    }
    ($template + ($content -join "`n") + "</pre></section></main></body></html>") |
        Set-Content -LiteralPath $htmlFile -Encoding utf8
}

function Convert-ToJson() {
    $sectionEntries = foreach ($name in $script:sections) {
        [ordered]@{
            name = $name
            data = ($script:sectionData[$name] -join "`n")
        }
    }
    $json = [ordered]@{
        schema_version = "2.1"
        report = "Windows IT Audit Report"
        platform = "Windows"
        generated = [DateTime]::UtcNow.ToString("o")
        host = $hostname
        analysis = (Get-PostureAnalysis)
        sections = @($sectionEntries)
    }
    $json | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $jsonFile -Encoding utf8
}


if ($SelfTest) {
    $hostname = 'synthetic-host.example.invalid'
    $timestamp = '20000101_000000'
    $txtFile = "windows_audit_${hostname}_${timestamp}.txt"
    $htmlFile = "windows_audit_${hostname}_${timestamp}.html"
    $jsonFile = "windows_audit_${hostname}_${timestamp}.json"
    foreach ($path in @($txtFile, $htmlFile, $jsonFile)) { New-Item -ItemType File -Path $path -Force | Out-Null }
    Protect-ReportFiles
    Set-Content -LiteralPath $txtFile -Value @(
        'Windows IT Audit Report',
        'Generated: 2000-01-01T00:00:00Z',
        "Host: $hostname",
        '== System Identification',
        'Synthetic OS: Windows Example Edition <synthetic>',
        '== Firewall Status',
        'Synthetic firewall: enabled'
    )
    $script:sections = @('System Identification', 'SSH Configuration', 'Firewall Status', 'Disk Encryption (BitLocker)', 'Antivirus / Defender Status', 'Local Group Policy — Key Security Settings')
    $script:sectionData = [ordered]@{}
    foreach ($name in $script:sections) { $script:sectionData[$name] = [System.Collections.Generic.List[string]]::new() }
    $script:sectionData['System Identification'].Add('Synthetic OS: Windows Example Edition <synthetic>')
    $script:sectionData['SSH Configuration'].Add("PermitRootLogin no`nPasswordAuthentication no`nPermitEmptyPasswords no`nX11Forwarding no")
    $script:sectionData['Firewall Status'].Add("Domain Enabled: True; DefaultInboundAction: Allow`nPrivate Enabled: True; DefaultInboundAction: Block`nPublic Enabled: True; DefaultInboundAction: Block")
    $script:sectionData['Disk Encryption (BitLocker)'].Add('C: ProtectionStatus: On')
    $script:sectionData['Antivirus / Defender Status'].Add('RealTimeProtectionEnabled: False')
    $script:sectionData['Local Group Policy — Key Security Settings'].Add("RDP Disabled (1=yes): 0`nNLA Required (1=yes): 0`nUAC Enabled (1=yes): 0`nSMBv1 Feature State: Enabled")
    Convert-ToHtml
    Convert-ToJson
    Protect-ReportFiles
    Write-Host "Synthetic test reports generated: $txtFile, $htmlFile, $jsonFile"
    return
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

foreach ($path in @($txtFile, $htmlFile, $jsonFile)) { New-Item -ItemType File -Path $path -Force | Out-Null }
Protect-ReportFiles
Set-Content $txtFile "Windows IT Audit Report"
Add-Content $txtFile "Generated: $(Get-Date)"
Add-Content $txtFile "Host: $($env:COMPUTERNAME)"
if (-not $isAdmin) {
    Add-Content $txtFile "`nWARNING: not running as Administrator - some sections will be incomplete.`n"
    Write-Host "[!] WARNING: Running without Administrator privileges - some checks may be incomplete"
}

Write-Section "System Identification"
Write-Run "OS Info" { Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, OSArchitecture, BuildNumber, InstallDate, LastBootUpTime }
Write-Run "Computer System" { Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model, Domain, PartOfDomain }

Write-Section "Patch / Update Status"
Write-Run "Installed Hotfixes (most recent 20)" { Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 20 HotFixID, Description, InstalledOn }

Write-Section "User Accounts"
Write-Run "Local Users" { Get-LocalUser | Select-Object Name, Enabled, LastLogon, PasswordRequired, PasswordExpires }
Write-Run "Local Administrators Group Members" { Get-LocalGroupMember -Group "Administrators" | Select-Object Name, PrincipalSource }

Write-Section "Password / Account Policy"
Write-Run "net accounts" { net accounts }

Write-Section "SSH Configuration"
Write-Run "OpenSSH Server Settings" {
    $configPath = Join-Path $env:ProgramData 'ssh\sshd_config'
    if (Test-Path -LiteralPath $configPath) {
        Select-String -Path $configPath -Pattern '^\s*(PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords|X11Forwarding)\s+' |
            ForEach-Object { $_.Line }
    } else {
        'OpenSSH server configuration not found; SSH server may not be installed.'
    }
}

Write-Section "Firewall Status"
Write-Run "Firewall Profiles (effective ActiveStore policy)" {
    Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
        "$($_.Name) Enabled: $($_.Enabled); DefaultInboundAction: $($_.DefaultInboundAction); DefaultOutboundAction: $($_.DefaultOutboundAction)"
    }
}
Write-Run "Effective enabled inbound allow rules (review scope and ports)" {
    Get-NetFirewallRule -PolicyStore ActiveStore -Enabled True -Direction Inbound -Action Allow | ForEach-Object {
        $address = $_ | Get-NetFirewallAddressFilter
        $port = $_ | Get-NetFirewallPortFilter
        [pscustomobject]@{ DisplayName = $_.DisplayName; Profile = $_.Profile; RemoteAddress = ($address.RemoteAddress -join ','); Protocol = $port.Protocol; LocalPort = ($port.LocalPort -join ',') }
    } | Format-Table -AutoSize
}

Write-Section "Antivirus / Defender Status"
Write-Run "Defender Status" {
    $status = Get-MpComputerStatus
    "AMServiceEnabled: $($status.AMServiceEnabled)`nAntivirusEnabled: $($status.AntivirusEnabled)`nRealTimeProtectionEnabled: $($status.RealTimeProtectionEnabled)`nAntivirusSignatureLastUpdated: $($status.AntivirusSignatureLastUpdated)"
}

Write-Section "Disk Encryption (BitLocker)"
Write-Run "BitLocker Volumes" {
    Get-BitLockerVolume | ForEach-Object {
        "$($_.MountPoint) VolumeStatus: $($_.VolumeStatus); EncryptionPercentage: $($_.EncryptionPercentage); ProtectionStatus: $($_.ProtectionStatus)"
    }
}

Write-Section "Network — Listening Ports"
Write-Run "TCP Listeners" { Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess | Sort-Object LocalPort }
Write-Run "Network Adapters" { Get-NetIPAddress | Where-Object { $_.AddressFamily -eq "IPv4" } | Select-Object InterfaceAlias, IPAddress, PrefixLength }

Write-Section "Installed Software"
Write-Run "Installed Programs (registry-based)" {
    Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* |
    Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher | Sort-Object DisplayName
}

Write-Section "Running Services"
Write-Run "Running Services" { Get-Service | Where-Object { $_.Status -eq "Running" } | Select-Object Name, DisplayName, StartType | Sort-Object Name }

Write-Section "Scheduled Tasks"
Write-Run "Enabled Scheduled Tasks" { Get-ScheduledTask | Where-Object { $_.State -ne "Disabled" } | Select-Object TaskName, TaskPath, State }

Write-Section "Startup Items / Persistence"
Write-Run "Startup Commands" { Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User }

Write-Section "Recent / Failed Logins"
Write-Run "Failed Logon Events (Event ID 4625, last 30)" {
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 30 |
    Select-Object TimeCreated, Message
}

Write-Section "Local Group Policy — Key Security Settings"
Write-Run "RDP disabled signal" {
    $rdp = (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections).fDenyTSConnections
    "RDP Disabled (1=yes): $rdp"
}
Write-Run "RDP Network Level Authentication requirement" {
    $policyPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
    $listenerPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
    $nla = Get-ItemPropertyValue -Path $policyPath -Name UserAuthentication -ErrorAction SilentlyContinue
    if ($null -eq $nla) { $nla = Get-ItemPropertyValue -Path $listenerPath -Name UserAuthentication -ErrorAction SilentlyContinue }
    if ($null -eq $nla) { "NLA Required (1=yes): NotConfigured" } else { "NLA Required (1=yes): $nla" }
}
Write-Run "UAC enabled signal" {
    $uac = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name EnableLUA).EnableLUA
    "UAC Enabled (1=yes): $uac"
}
Write-Run "SMBv1 feature state" {
    $smb1 = (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State
    "SMBv1 Feature State: $smb1"
}

Add-Content $txtFile "`n`nDone. Full report saved to: $txtFile"
Convert-ToHtml
Convert-ToJson
Protect-ReportFiles

Write-Host ""
Write-Host "========================================"
Write-Host "Audit Complete! Reports Generated:"
Write-Host "  * TXT  : $txtFile"
Write-Host "  * HTML : $htmlFile"
Write-Host "  * JSON : $jsonFile"
Write-Host "========================================"
Write-Host "Recommended follow-ups: run CIS-CAT Lite or OpenSCAP against a CIS Windows benchmark, and Sysinternals Autoruns for a deeper persistence review."