<#
.SYNOPSIS
    windows_audit.ps1 - Read-only IT security/config audit collector for Windows.
    No installation required. Run PowerShell as Administrator for full visibility.
    Outputs: TXT, HTML, and JSON reports

.USAGE
    Set-ExecutionPolicy -Scope Process Bypass
    .\windows_audit.ps1
#>

$ErrorActionPreference = "SilentlyContinue"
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

function Write-Section($title) {
    $null = Add-Content $txtFile "`n========================================"
    $null = Add-Content $txtFile "== $title"
    $null = Add-Content $txtFile "========================================"
    $script:sections += $title
    Write-Host "[*] Running: $title"
}

function Write-Run($label, [ScriptBlock]$block) {
    $null = Add-Content $txtFile "`n-- $label --"
    try {
        $result = & $block | Out-String
        $null = Add-Content $txtFile $result
    } catch {
        $null = Add-Content $txtFile "Error: $_"
    }
}

function Convert-ToHtml() {
    $template = @"
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>Windows IT Audit Report - $($hostname)</title>
<style>
body{font-family:monospace;margin:20px;background:#f5f5f5}h1{color:#2c3e50}
.section{margin:15px 0;padding:15px;background:#fff;border-left:4px solid #3498db;box-shadow:0 1px 3px rgba(0,0,0,0.1)}
pre{background:#f0f0f0;padding:10px;overflow-x:auto;border:1px solid #ddd;margin:5px 0}
</style>
</head>
<body>
<div style="background:#3498db;color:white;padding:15px;margin:-20px -20px 20px">
<h1>Windows IT Audit Report</h1>
<p>Generated: $([System.DateTime]::Now)</p>
<p>Host: $($hostname)</p>
</div>
"@
    
    $content = Get-Content $txtFile | ForEach-Object { 
        $escaped = ($_ -replace "<","&lt;" -replace ">","&gt;")
        if ($_ -match "^\=\= ") { 
            "</pre></div><div class='section'><h2>$($escaped -replace '===','' -replace '^=','')</h2><pre>"
        } else {
            $escaped
        }
    }
    
    ($template + ($content -join "`n") + "</pre></div></body></html>") | Set-Content $htmlFile
}

function Convert-ToJson() {
    $json = @{
        report = "Windows IT Audit Report"
        generated = [System.DateTime]::Now.ToString()
        host = $hostname
        sections = $sections | ForEach-Object { @{ name = $_; data = "" } }
    }
    $json | ConvertTo-Json -Depth 3 | Set-Content $jsonFile
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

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

Write-Section "Firewall Status"
Write-Run "Firewall Profiles" { Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction }

Write-Section "Antivirus / Defender Status"
Write-Run "Defender Status" { Get-MpComputerStatus | Select-Object AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated }

Write-Section "Disk Encryption (BitLocker)"
Write-Run "BitLocker Volumes" { Get-BitLockerVolume | Select-Object MountPoint, VolumeStatus, EncryptionPercentage, ProtectionStatus }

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
Write-Run "RDP / UAC / SMBv1 signals" {
    $rdp = (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections).fDenyTSConnections
    $uac = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name EnableLUA).EnableLUA
    $smb1 = (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State
    "RDP Disabled (1=yes): $rdp`nUAC Enabled (1=yes): $uac`nSMBv1 Feature State: $smb1"
}

Add-Content $txtFile "`n`nDone. Full report saved to: $txtFile"
Convert-ToHtml
Convert-ToJson

Write-Host ""
Write-Host "========================================"
Write-Host "Audit Complete! Reports Generated:"
Write-Host "  * TXT  : $txtFile"
Write-Host "  * HTML : $htmlFile"
Write-Host "  * JSON : $jsonFile"
Write-Host "========================================"
Write-Host "Recommended follow-ups: run CIS-CAT Lite or OpenSCAP against a CIS Windows benchmark, and Sysinternals Autoruns for a deeper persistence review."