$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $repoRoot

$launchFile = Join-Path $repoRoot "data\dashboard_v2\runner-launch.json"
if (Test-Path $launchFile) {
    $launch = Get-Content -Path $launchFile -Raw | ConvertFrom-Json
    $runnerPid = 0
    if ([int]::TryParse([string]$launch.pid, [ref]$runnerPid)) {
        $processInfo = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $runnerPid"
        if ($processInfo -and $processInfo.CommandLine -and
            $processInfo.CommandLine.IndexOf([string]$launch.script, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            Stop-Process -Id $runnerPid -ErrorAction Stop
            Write-Host "Stopped the scan runner (PID $runnerPid)."
        } else {
            Write-Host "The recorded scan runner is no longer running."
        }
    }
    Remove-Item -LiteralPath $launchFile -Force
}

& docker compose -f docker-compose.yml -f docker-compose.dashboard-v2.yml down
if ($LASTEXITCODE -ne 0) {
    throw "Docker Compose failed to stop the project (exit code $LASTEXITCODE)."
}
Write-Host "Project containers stopped. Generated files and data were preserved."
