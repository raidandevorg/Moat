<#
Category: deployment script (layer 3 preflight, Windows).

Purpose: Start-time host inspection that the other deploy steps call before they start a runner.
It runs `python -m llmguard audit` and refuses (exit 1) if the host has any escape-prone
container setting: the Docker socket mounted into a container, a runner container running
--privileged or with SYS_ADMIN/SYS_PTRACE/SYS_MODULE, seccomp unconfined, or host network mode
(config_audit's container.* high findings). It is READ-ONLY: it inspects, it never starts,
stops or changes a container, VM or firewall rule.

Where it fits: called at the top of run-llama-server.ps1, and documented as the thing to run
before `docker compose -f deploy/docker-compose.yml up`. Pairs with preflight.sh on Linux/macOS.

Main entry points:
  .\deploy\preflight.ps1            # exits 0 if safe, 1 if an escape-prone setting is present
  .\deploy\preflight.ps1 -Quiet     # same, only prints on refusal
  Parameters: -Python (python exe, default "python"), -Quiet.

Reads/writes: runs `python -m llmguard audit --json`; writes nothing. Exit code only.

Rules and invariants: never changes anything; a non-zero exit must stop the caller. If llmguard
or python is missing it exits 1 (fail closed) with an explanation.

Tests: none automated (it shells out to the audited machine). config_audit's container checks are
unit-tested in tests/test_keep.py; this script only maps their severities to an exit code.

Gotchas: it keys off the `check` field starting "container." with severity "high"; keep that in
sync with config_audit. gpu.*/host.wsl findings are advisory and do NOT block startup.
#>
[CmdletBinding()]
param(
    [string] $Python = "python",
    [switch] $Quiet
)
$ErrorActionPreference = "Stop"

function Fail($msg) { Write-Host "[preflight] REFUSING TO START: $msg" -ForegroundColor Red; exit 1 }

try {
    $json = & $Python -m llmguard audit --json 2>$null
} catch {
    Fail "could not run 'python -m llmguard audit' ($($_.Exception.Message)). Fix llmguard first."
}
if ($LASTEXITCODE -gt 2 -or $null -eq $json) {
    Fail "'python -m llmguard audit' did not produce output. Fix llmguard first."
}

try {
    $findings = $json | ConvertFrom-Json
} catch {
    Fail "could not parse audit output as JSON."
}

$blockers = @($findings | Where-Object { $_.severity -eq "high" -and $_.check -like "container.*" })
if ($blockers.Count -gt 0) {
    Write-Host "[preflight] host has escape-prone container settings:" -ForegroundColor Red
    foreach ($b in $blockers) { Write-Host ("  - [{0}] {1}: {2}" -f $b.check, $b.target, $b.message) -ForegroundColor Red }
    Fail "$($blockers.Count) blocker(s) above. Remove them (see deploy/README.md) and re-run."
}

if (-not $Quiet) { Write-Host "[preflight] OK: no escape-prone container settings found." -ForegroundColor Green }
exit 0
