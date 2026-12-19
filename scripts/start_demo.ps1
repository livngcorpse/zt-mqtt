$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $repoRoot

$requiredFiles = @(
    "generated\certs\ca.crt",
    "generated\secrets\sensor_A.env"
)
foreach ($file in $requiredFiles) {
    if (-not (Test-Path (Join-Path $repoRoot $file))) {
        throw "Missing $file. Run 'python scripts\setup.py' first."
    }
}

$composeArgs = @(
    "-f", "docker-compose.yml",
    "-f", "docker-compose.dashboard-v2.yml",
    "up", "--build", "-d"
)
& docker compose @composeArgs
if ($LASTEXITCODE -ne 0) {
    throw "Docker Compose failed to start the project (exit code $LASTEXITCODE)."
}

$python = Get-Command python -CommandType Application -ErrorAction Stop | Select-Object -First 1
$runnerScript = [System.IO.Path]::GetFullPath((Join-Path $repoRoot "scripts\reachability_runner.py"))
$dataDirectory = Join-Path $repoRoot "data\dashboard_v2"
New-Item -ItemType Directory -Path $dataDirectory -Force | Out-Null

$launchFile = Join-Path $dataDirectory "runner-launch.json"
$stdoutLog = Join-Path $dataDirectory "runner.stdout.log"
$stderrLog = Join-Path $dataDirectory "runner.stderr.log"

if (Test-Path $launchFile) {
    $launch = Get-Content -Path $launchFile -Raw | ConvertFrom-Json
    $existingPid = 0
    if ([int]::TryParse([string]$launch.pid, [ref]$existingPid)) {
        $existingProcess = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $existingPid"
        if ($existingProcess -and $existingProcess.CommandLine -and
            $existingProcess.CommandLine.IndexOf($runnerScript, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            Write-Host "The project and dashboard are running; the scan runner is already active (PID $existingPid)."
            Write-Host "Dashboard: http://localhost:8502"
            return
        }
    }
    Remove-Item -LiteralPath $launchFile -Force
}

$runnerArgument = '"' + $runnerScript + '"'
$runnerStartedAt = [double]([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) / 1000.0
$runnerProcess = Start-Process `
    -FilePath $python.Source `
    -ArgumentList @("-u", $runnerArgument) `
    -WorkingDirectory $repoRoot `
    -WindowStyle Hidden `
    -RedirectStandardOutput $stdoutLog `
    -RedirectStandardError $stderrLog `
    -PassThru

[ordered]@{
    pid = $runnerProcess.Id
    script = $runnerScript
} | ConvertTo-Json | Set-Content -Path $launchFile -Encoding ASCII

$heartbeatFile = Join-Path $dataDirectory "runner-status.json"
$runnerReady = $false
$deadline = (Get-Date).AddSeconds(30)
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 1
    $process = Get-Process -Id $runnerProcess.Id -ErrorAction SilentlyContinue
    if (-not $process) {
        Remove-Item -LiteralPath $launchFile -Force -ErrorAction SilentlyContinue
        throw "The scan runner exited during startup. Check $stderrLog."
    }
    if (Test-Path $heartbeatFile) {
        $heartbeat = Get-Content -Path $heartbeatFile -Raw | ConvertFrom-Json
        if ([double]$heartbeat.last_seen -ge $runnerStartedAt) {
            $runnerReady = $true
            break
        }
    }
}

if (-not $runnerReady) {
    $process = Get-Process -Id $runnerProcess.Id -ErrorAction SilentlyContinue
    if ($process) {
        Stop-Process -Id $runnerProcess.Id -ErrorAction Stop
    }
    Remove-Item -LiteralPath $launchFile -Force -ErrorAction SilentlyContinue
    throw "The scan runner did not report a fresh heartbeat within 30 seconds. Check $stderrLog."
}
Write-Host "The scan runner is active in the background (PID $($runnerProcess.Id))."
Write-Host "Enhanced dashboard: http://localhost:8502"
Write-Host "Original dashboard: http://localhost:8501"
Write-Host "Use scripts\stop_demo.ps1 to stop the runner and project containers."
