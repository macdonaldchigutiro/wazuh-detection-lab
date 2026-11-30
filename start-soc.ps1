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
    # A listener may briefly outlive a killed process in Windows' TCP table.
    # Return actual connection objects so their owner can be rechecked.
    @(Get-NetTCPConnection -State Listen -LocalPort 8765 -ErrorAction SilentlyContinue)
}

function Stop-CaseServer {
    # Retry until port is free. Do not terminate any unrelated process.
    # Handles stale TCP entries and a second old SOC process taking the port.
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        $listeners = @(Find-Listener)
        if ($listeners.Count -eq 0) {
            Write-Host "Port 8765 is available."
            return
        }
        $activeOwners = @($listeners | Select-Object -ExpandProperty OwningProcess -Unique)
        $staleOnly = $true
        foreach ($ownerPid in $activeOwners) {
            if (-not $ownerPid -or $ownerPid -le 0) { continue }
            $proc = Get-CimInstance Win32_Process -Filter "ProcessId = $ownerPid" -ErrorAction SilentlyContinue
            if ($null -eq $proc) { continue }
            $staleOnly = $false
            if ($proc.Name -notin @("python.exe", "pythonw.exe") -or
                $proc.CommandLine -notmatch '(?i)case_server[.]py') {
                throw "Port 8765 is held by $($proc.Name) PID $ownerPid. Refusing to stop unrelated software."
            }
            Write-Host "Stopping previous SOC case server (PID $ownerPid)..."
            Stop-Process -Id $ownerPid -Force -ErrorAction SilentlyContinue
        }
        if ($staleOnly -and ($attempt % 10 -eq 0)) {
            Write-Host "Waiting for Windows to release a stale port entry..."
        }
        Start-Sleep -Milliseconds 300
    }
    $details = @(Find-Listener | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) owner PID $($_.OwningProcess)" })
    throw "Port 8765 did not become available. Listeners: $($details -join '; '). Close extra SOC terminals and retry."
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
