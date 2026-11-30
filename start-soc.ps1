# Launch the local Wazuh SOC lab with a fresh, verified case server.
# Run from the repository root: .\start-soc.ps1
# Stop only the case server: .\start-soc.ps1 -Stop
[CmdletBinding()]
param(
    [switch]$Stop,
    [switch]$NoBrowser
)
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$app = Join-Path $root "wazuh-detection-lab"
$serverFile = Join-Path $app "tools\case_server.py"
$labFile = Join-Path $app "tools\lab.py"
$base = "http://127.0.0.1:8765"

function Find-Listener {
    @(Get-NetTCPConnection -State Listen -LocalPort 8765 -ErrorAction SilentlyContinue |
       Select-Object -ExpandProperty OwningProcess -Unique)
}

function Stop-CaseServer {
    $pids = @(Find-Listener)
    foreach ($id in $pids) {
        $p = Get-CimInstance Win32_Process -Filter "ProcessId = $id" -ErrorAction Stop
        if ($null -eq $p) { continue }
        if ($p.Name -notin @("python.exe", "pythonw.exe") -or
            $p.CommandLine -notmatch '(?i)case_server[.]py') {
            throw "Port 8765 belongs to another program (PID $id, $($p.Name)). It will not be stopped."
        }
        Write-Host "Stopping previous SOC case server (PID $id)..."
        Stop-Process -Id $id -ErrorAction Stop
    }
    for ($i=0; $i -lt 25; $i++) {
        if (@(Find-Listener).Count -eq 0) { return }
        Start-Sleep -Milliseconds 200
    }
    throw "Port 8765 is still busy. Check the server window and try again."
}

try {
    Stop-CaseServer
    if ($Stop) {
        Write-Host "Local SOC case server is stopped. Saved SQLite cases remain unchanged." -ForegroundColor Green
        exit 0
    }

    if (-not (Test-Path -LiteralPath $serverFile)) {
        throw "Missing $serverFile. Update the repository first."
    }
    if (-not (Test-Path -LiteralPath $labFile)) {
        throw "Missing $labFile."
    }
    $source = Get-Content -LiteralPath $serverFile -Raw -Encoding UTF8
    if ($source -notmatch '"/api/activity"' -or $source -notmatch '"/dashboard"') {
        throw "Your local case_server.py is outdated. Run git pull from the repository root before launching."
    }

    $python = (Get-Command python -ErrorAction Stop).Source
    Write-Host "Generating the latest dashboard with $python..."
    & $python -X utf8 $labFile
    if ($LASTEXITCODE -ne 0) {
        throw "Simulation generation failed (exit $LASTEXITCODE). Server was not launched."
    }

    Write-Host "Starting the current case server..."
    $args = '-u -X utf8 "' + $serverFile + '"'
    $process = Start-Process -FilePath $python -ArgumentList $args -WorkingDirectory $app -WindowStyle Minimized -PassThru

    $ok = $false
    $errorDetail = ""
    for ($i=0; $i -lt 35; $i++) {
        Start-Sleep -Milliseconds 300
        try {
            $data = Invoke-RestMethod -Uri "$base/api/activity" -TimeoutSec 2 -ErrorAction Stop
            $dashboard = Invoke-WebRequest -Uri "$base/dashboard" -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
            if ($null -ne $data.entries -and $dashboard.StatusCode -eq 200 -and
                $dashboard.Content -match '<html') {
                $ok = $true
                break
            }
            $errorDetail = "Server responded, but activity data or dashboard HTML was invalid."
        }
        catch {
            $errorDetail = $_.Exception.Message
        }
        if ($process.HasExited) { break }
    }
    if (-not $ok) {
        if (-not $process.HasExited) {
            Stop-Process -Id $process.Id -ErrorAction SilentlyContinue
        }
        throw "Server startup validation failed: $errorDetail. Check the Python server window."
    }

    Write-Host ""
    Write-Host "SOC SYSTEM READY" -ForegroundColor Green
    Write-Host "Verified dashboard: $base/dashboard"
    Write-Host "Verified Activity History API: $base/api/activity"
    Write-Host "Saved case manager: $base/"
    Write-Host "New server PID: $($process.Id)"
    Write-Host "To stop later: .\start-soc.ps1 -Stop"
    if (-not $NoBrowser) { Start-Process "$base/dashboard" }
}
catch {
    Write-Error ("SOC launch failed: " + $_.Exception.Message)
    exit 1
}
