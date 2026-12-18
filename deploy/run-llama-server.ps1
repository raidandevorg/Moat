<#
Category: deployment script (layer 3, native llama.cpp on Windows).

Purpose: Starts llama-server the hardened way when you do not want Docker: bound to
127.0.0.1 on a non-default port, with --api-key so even the runner port needs a token,
with the model directory locked to read-only for the user that runs it (icacls), and with
a Windows Firewall rule that blocks every outbound connection from llama-server.exe. By
default it only PRINTS what it would do (-DryRun is implied). Pass -Apply and type YES at
the prompt to make the ACL and firewall changes; the server start itself never needs
elevation, the firewall rule does.

Where it fits: the runner behind llmguard/authproxy.py. Run the proxy as
  python -m llmguard proxy serve --upstream http://127.0.0.1:8081 --upstream-token <key>
(or set LLMGUARD_UPSTREAM_TOKEN) so the proxy presents the key to llama-server for you.
See deploy/README.md.

Main entry points:
  .\deploy\run-llama-server.ps1 -ModelPath C:\models\x.gguf                 # dry run
  .\deploy\run-llama-server.ps1 -ModelPath C:\models\x.gguf -Apply          # prompts YES
  Parameters: -ModelPath (required), -Port 8081, -LlamaServer (auto from PATH),
  -ApiKeyFile ~\.llmguard\llama-server.key, -NoAcl, -NoFirewall, -NoPreflight, -Apply, -ExtraArgs.
  Runs deploy/preflight.ps1 first (read-only host inspection) and refuses to start on an
  escape-prone container host; -NoPreflight skips that gate.

Reads/writes: reads the model file; creates the API key file (private, owner-only ACL) if
missing; with -Apply changes the ACL of the model DIRECTORY (read+execute only, inheritance
off) and adds an outbound-block firewall rule named "llmguard block llama-server egress".
Nothing else on the machine is touched.

Rules and invariants: no change without -Apply AND an interactive "YES". Every change is
printed as the exact command first. Never binds to anything but 127.0.0.1. The key is
never echoed; only its path is.

Tests: none automated (llmguard's tests never touch ACLs or firewalls). Manual check:
`netsh advfirewall firewall show rule name="llmguard block llama-server egress"`, and
`icacls <modeldir>` shows only (RX) for your account and SYSTEM.

Gotchas:
- Revert the ACL with: icacls <modeldir> /reset /T  (restores inheritance). You need that
  before adding new model files, or add them from an elevated prompt.
- The firewall rule is per executable path; a rebuilt llama-server in a new folder is not
  covered until you re-run with -Apply.
- llama-server's default port is 8080, shared with many apps; this script uses 8081.
- --api-key makes llama-server return 401 to anything without the key, including the
  llmguard auditor's probes: the auditor will then report that port as not an LLM API,
  which is the intended outcome. Audit the proxy port instead (README step 5).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $ModelPath,
    [int]    $Port = 8081,
    [string] $LlamaServer = "",
    [string] $ApiKeyFile = (Join-Path $env:USERPROFILE ".llmguard\llama-server.key"),
    [switch] $Apply,
    [switch] $NoAcl,
    [switch] $NoFirewall,
    [switch] $NoPreflight,
    [string[]] $ExtraArgs = @()
)

$ErrorActionPreference = "Stop"
$RuleName = "llmguard block llama-server egress"

function Say($m) { Write-Host $m }
function Plan($m) { Write-Host ("  [plan] " + $m) -ForegroundColor Yellow }

# ---- host preflight (read-only): refuse to start on an escape-prone container host.
# Runs even in dry-run mode so you see the refusal before planning anything. -NoPreflight skips it.
if (-not $NoPreflight) {
    & (Join-Path $PSScriptRoot "preflight.ps1") -Quiet
    if ($LASTEXITCODE -ne 0) { throw "host preflight failed (see above); not starting. Override with -NoPreflight only if you understand the risk." }
}

# ---- resolve inputs
if (-not (Test-Path -LiteralPath $ModelPath -PathType Leaf)) { throw "model file not found: $ModelPath" }
$ModelPath = (Resolve-Path -LiteralPath $ModelPath).Path
$ModelDir  = Split-Path -Parent $ModelPath

if ($LlamaServer -eq "") {
    $cmd = Get-Command "llama-server.exe" -ErrorAction SilentlyContinue
    if ($null -eq $cmd) { $cmd = Get-Command "llama-server" -ErrorAction SilentlyContinue }
    if ($null -eq $cmd) { throw "llama-server not on PATH; pass -LlamaServer <path>" }
    $LlamaServer = $cmd.Source
}
$LlamaServer = (Resolve-Path -LiteralPath $LlamaServer).Path

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$me = "$env:USERDOMAIN\$env:USERNAME"

# ---- API key (created privately; never printed)
$keyExists = Test-Path -LiteralPath $ApiKeyFile
if (-not $keyExists) {
    Plan "create API key file $ApiKeyFile (owner-only ACL)"
}

# ---- the plan
Say ""
Say "llmguard: hardened llama-server launch"
Say "  binary : $LlamaServer"
Say "  model  : $ModelPath"
Say "  bind   : 127.0.0.1:$Port  (api key required; file: $ApiKeyFile)"
Say ""
if (-not $NoAcl) {
    Plan "icacls `"$ModelDir`" /inheritance:r /grant:r `"${me}:(OI)(CI)RX`" /grant:r `"SYSTEM:(OI)(CI)RX`" /grant:r `"Administrators:(OI)(CI)F`""
    Plan "   (model dir becomes read-only for $me; revert: icacls `"$ModelDir`" /reset /T)"
}
if (-not $NoFirewall) {
    Plan "netsh advfirewall firewall add rule name=`"$RuleName`" dir=out action=block program=`"$LlamaServer`" enable=yes profile=any"
    if (-not $isAdmin) { Plan "   (needs an elevated PowerShell; this one is not elevated)" }
}
$serverArgs = @("--host", "127.0.0.1", "--port", "$Port", "-m", "$ModelPath", "--api-key-file", "$ApiKeyFile",
                "--no-webui", "--log-disable") + $ExtraArgs
Plan ("& `"$LlamaServer`" " + ($serverArgs -join " "))
Say ""

if (-not $Apply) {
    Say "Dry run only. Re-run with -Apply to make the changes above (you will be asked to confirm)."
    exit 0
}

$answer = Read-Host "Type YES to apply the ACL/firewall changes and start the server"
if ($answer -ne "YES") { Say "Aborted; nothing changed."; exit 1 }

# ---- apply
if (-not $keyExists) {
    $dir = Split-Path -Parent $ApiKeyFile
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $bytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $key = [Convert]::ToBase64String($bytes).TrimEnd("=").Replace("+", "-").Replace("/", "_")
    [IO.File]::WriteAllText($ApiKeyFile, $key, (New-Object System.Text.UTF8Encoding $false))
    & icacls $ApiKeyFile /inheritance:r /grant:r "${me}:F" | Out-Null
    Say "created $ApiKeyFile"
}

if (-not $NoAcl) {
    & icacls "$ModelDir" /inheritance:r /grant:r "${me}:(OI)(CI)RX" /grant:r "SYSTEM:(OI)(CI)RX" /grant:r "Administrators:(OI)(CI)F"
    if ($LASTEXITCODE -ne 0) { throw "icacls failed ($LASTEXITCODE)" }
    Say "model directory is now read-only for $me"
}

if (-not $NoFirewall) {
    if (-not $isAdmin) {
        Say "WARNING: not elevated; skipping the firewall rule. Run this in an elevated PowerShell to add it:"
        Say "  netsh advfirewall firewall add rule name=`"$RuleName`" dir=out action=block program=`"$LlamaServer`" enable=yes profile=any"
    } else {
        & netsh advfirewall firewall delete rule name="$RuleName" program="$LlamaServer" | Out-Null
        & netsh advfirewall firewall add rule name="$RuleName" dir=out action=block program="$LlamaServer" enable=yes profile=any
        if ($LASTEXITCODE -ne 0) { throw "netsh failed ($LASTEXITCODE)" }
        Say "outbound traffic from llama-server is now blocked"
    }
}

Say ""
Say "Starting llama-server. Point the proxy at it:"
Say "  `$env:LLMGUARD_UPSTREAM_TOKEN = (Get-Content `"$ApiKeyFile`" -Raw).Trim()"
Say "  python -m llmguard proxy serve --upstream http://127.0.0.1:$Port"
Say ""
& "$LlamaServer" @serverArgs
exit $LASTEXITCODE
