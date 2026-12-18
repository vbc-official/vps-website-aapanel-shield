<#
.SYNOPSIS
Unified Windows PowerShell runner for VPS Website aaPanel Shield.

.DESCRIPTION
Dispatches Audit, Scan, Waf, and Logs modes across Python 3.12+ and Node.js v26+ scripts
with zero external dependencies.

.PARAMETER Mode
Execution mode: Audit, Scan, Waf, or Logs.

.PARAMETER InputPath
Target snapshot JSON (Audit), webroot directory (Scan), or access log (Logs).

.PARAMETER Stack
Target application stack for Waf mode: nodejs, php, wordpress, or static.

.PARAMETER Domain
Target domain name for Waf mode (default: example.vn).

.PARAMETER CloudflareLock
Enable Cloudflare Origin IP lock in Waf mode.

.PARAMETER Json
Emit JSON output where supported.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Audit", "Scan", "Waf", "Logs")]
    [string]$Mode,

    [string]$InputPath = "",

    [ValidateSet("nodejs", "php", "wordpress", "static")]
    [string]$Stack = "nodejs",

    [string]$Domain = "example.vn",

    [switch]$CloudflareLock,

    [switch]$Json
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Split-Path -Parent $ScriptDir

$PythonExe = "C:\Users\DELL\AppData\Local\Programs\Python\Python312\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonExe = "python"
}

switch ($Mode) {
    "Audit" {
        $target = if ($InputPath) { $InputPath } else { Join-Path $RootDir "templates\sample-aapanel-snapshot.json" }
        $argsList = @((Join-Path $ScriptDir "aapanel_vps_auditor.py"), "--input", $target)
        if ($Json) { $argsList += "--json" }
        & $PythonExe @argsList
    }
    "Scan" {
        if (-not $InputPath) { throw "InputPath (webroot directory) is required for Scan mode." }
        $argsList = @((Join-Path $ScriptDir "webshell_malware_scanner.py"), "--scan", $InputPath)
        if ($Json) { $argsList += "--json" }
        & $PythonExe @argsList
    }
    "Waf" {
        $argsList = @((Join-Path $ScriptDir "nginx_waf_config_builder.ts"), "--stack", $Stack, "--domain", $Domain)
        if ($CloudflareLock) { $argsList += "--cloudflare-lock" }
        if ($Json) { $argsList += "--json" }
        & node @argsList
    }
    "Logs" {
        $target = if ($InputPath) { $InputPath } else { Join-Path $RootDir "templates\sample-attack-access.log" }
        $argsList = @((Join-Path $ScriptDir "access_log_threat_analyzer.js"), "--input", $target)
        if ($Json) { $argsList += "--json" }
        & node @argsList
    }
}
