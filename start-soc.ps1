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
$templateFile = Join-Path $app "dashboard\template.html"
$generatedFile = Join-Path $app "dashboard\index.html"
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
    if ($source -notmatch '"/api/activity"' -or $source -notmatch '"/dashboard"' -or $source -notmatch 'TRANSITIONS' -or $source -notmatch 'ALTER TABLE incidents') {
        throw "Your local case_server.py is outdated. Run git pull from the repository root before launching."
    }

    if (-not (Test-Path -LiteralPath $templateFile)) { throw "Dashboard template missing: $templateFile" }
    $template = Get-Content -LiteralPath $templateFile -Raw -Encoding UTF8
    $requiredFeatures = @('formatAuditTime(', 'audit-expander', 'Print / Save PDF report', 'incidentPriority', 'incidentResolution', 'incidentClosure', 'evidenceRecords', 'evidenceAdd', 'Verify SHA-256', 'investigationPanel', 'investigationData', 'findingSave', 'wazuhImportPanel', 'wazuhImportButton', 'wazuhAlertDetail', 'wazuhLinkedCaseRecords', 'ingestionPhase8c', 'ingestionCorrelation', 'detectionPhase9', 'detectionPhase9Summary', 'analystPhase10', 'analystPhase10Queue', 'mail-centre', 'mailItems', 'mailReader')
    foreach ($feature in $requiredFeatures) {
        if (-not $template.Contains($feature)) {
            throw "Your dashboard template is outdated (missing $feature). Run git pull --ff-only origin main from the outer project folder."
        }
    }
    $reportFile = Join-Path $app "tools\report_view.py"
    if (-not (Test-Path -LiteralPath $reportFile)) {
        throw "PDF report module is missing. Run git pull --ff-only origin main from the outer project folder."
    }
    $evidenceModule = Join-Path $app "tools\evidence_store.py"
    if (-not (Test-Path -LiteralPath $evidenceModule)) { throw "Phase 6 evidence storage module missing. Pull the latest GitHub changes." }
    $investigationModule = Join-Path $app "tools\investigation.py"
    if (-not (Test-Path -LiteralPath $investigationModule)) { throw "Phase 7 investigation module missing. Pull latest GitHub changes." }
    $importModule = Join-Path $app "tools\alert_import.py"
    if (-not (Test-Path -LiteralPath $importModule)) { throw "Phase 8 import module missing. Pull the latest GitHub changes." }
    $monitorModule = Join-Path $app "tools\ingestion_monitor.py"
    $readinessModule = Join-Path $app "tools\manager_readiness.py"
    if (-not (Test-Path -LiteralPath $monitorModule) -or -not (Test-Path -LiteralPath $readinessModule)) { throw "Phase 8C monitoring modules are missing. Pull the latest GitHub changes." }
    $detectionEngine = Join-Path $app "tools\detection_engineering.py"
    if (-not (Test-Path -LiteralPath $detectionEngine)) { throw "Phase 9 detection module missing. Pull the latest GitHub changes." }
    $analystWorkflowModule = Join-Path $app "tools\analyst_workflow.py"
    if (-not (Test-Path -LiteralPath $analystWorkflowModule)) { throw "Phase 10 analyst workflow module is missing. Pull the latest changes." }
    $notificationModule = Join-Path $app "tools\notification_centre.py"
    $networkArt = Join-Path $app "dashboard\soc-network.svg"
    if (-not (Test-Path -LiteralPath $notificationModule) -or -not (Test-Path -LiteralPath $networkArt)) { throw "The Mail & Notifications module or network artwork is missing. Pull the latest changes." }
    $python = (Get-Command python -ErrorAction Stop).Source
    Write-Host "Generating the latest dashboard with $python..."
    & $python -X utf8 $labFile
    if ($LASTEXITCODE -ne 0) {
        throw "Simulation generation failed (exit $LASTEXITCODE). Server was not launched."
    }

    $generated = Get-Content -LiteralPath $generatedFile -Raw -Encoding UTF8
    foreach ($feature in $requiredFeatures) {
        if (-not $generated.Contains($feature)) {
            throw "Generated dashboard is outdated (missing $feature). Check whether lab.py uses the expected template."
        }
    }

    Write-Host "Starting the current case server..."
    $logDir = Join-Path $app "data"
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    $stdoutLog = Join-Path $logDir "case-server.stdout.log"
    $stderrLog = Join-Path $logDir "case-server.stderr.log"
    $args = '-u -X utf8 "' + $serverFile + '"'
    $process = Start-Process -FilePath $python -ArgumentList $args -WorkingDirectory $app -WindowStyle Minimized -PassThru -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog

    $ok = $false
    $errorDetail = ""
    # Probe the small health endpoint before fetching the full dashboard.
    for ($i=0; $i -lt 50; $i++) {
        Start-Sleep -Milliseconds 300
        $process.Refresh()
        if ($process.HasExited) {
            $errorDetail = "Python server exited with code $($process.ExitCode)."
            break
        }
        try {
            $health = Invoke-RestMethod -Uri "$base/api/health" -TimeoutSec 3 -ErrorAction Stop
            if ($health.status -eq "ok") {
                $ok = $true
                break
            }
            $errorDetail = "Server health endpoint did not return ok."
        }
        catch {
            $errorDetail = $_.Exception.Message
        }
    }
    if ($ok) {
        try {
            $dashboard = Invoke-WebRequest -Uri "$base/dashboard" -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop
            if ($dashboard.StatusCode -ne 200 -or
                $dashboard.Content -notmatch '<html' -or
                -not $dashboard.Content.Contains('formatAuditTime(') -or
                -not $dashboard.Content.Contains('Print / Save PDF report') -or
                -not $dashboard.Content.Contains('evidenceRecords') -or
                -not $dashboard.Content.Contains('investigationPanel') -or
                -not $dashboard.Content.Contains('wazuhImportPanel') -or
                -not $dashboard.Content.Contains('wazuhAlertDetail') -or
                -not $dashboard.Content.Contains('ingestionPhase8c') -or
                -not $dashboard.Content.Contains('detectionPhase9') -or
                -not $dashboard.Content.Contains('analystPhase10') -or
                -not $dashboard.Content.Contains('mail-centre') -or
                -not $dashboard.Content.Contains('mailReader')) {
                $ok = $false
                $errorDetail = "Dashboard HTML is missing required current features."
            }
        }
        catch {
            $ok = $false
            $errorDetail = "Dashboard check failed: " + $_.Exception.Message
        }
    }
    if (-not $ok) {
        if (-not $process.HasExited) {
            Stop-Process -Id $process.Id -ErrorAction SilentlyContinue
        }
        $pythonError = ""
        if (Test-Path -LiteralPath $stderrLog) {
            $pythonError = ((Get-Content -LiteralPath $stderrLog -Tail 25 -ErrorAction SilentlyContinue) -join [Environment]::NewLine)
        }
        if ($pythonError) {
            Write-Host "Python server error log:" -ForegroundColor Red
            Write-Host $pythonError -ForegroundColor Red
        }
        throw "Server startup failed: $errorDetail. Python stderr log: $stderrLog"
    }
    Write-Host ""
    Write-Host "SOC SYSTEM READY" -ForegroundColor Green
    Write-Host "Verified dashboard: $base/dashboard"
    $evidenceHealth = Invoke-RestMethod -Uri "$base/api/cases/INC-0C03/evidence" -TimeoutSec 3 -ErrorAction Stop
    if ($null -eq $evidenceHealth.evidence) { throw "Phase 6 evidence API returned an unexpected response." }
    Write-Host "Verified Activity History API: $base/api/activity"
    Write-Host "Verified Evidence API: $base/api/cases/INC-0C03/evidence"
    $investigationHealth = Invoke-RestMethod -Uri "$base/api/cases/INC-0C03/investigation" -TimeoutSec 3 -ErrorAction Stop
    if ($investigationHealth.case_id -ne "C03") { throw "Phase 7 investigation API returned invalid case data." }
    Write-Host "Verified Investigation API: $base/api/cases/INC-0C03/investigation"
    $offlineAlerts = Invoke-RestMethod -Uri "$base/api/alerts/imported" -TimeoutSec 3 -ErrorAction Stop
    if ($null -eq $offlineAlerts.total) { throw "Phase 8 offline import API returned an invalid response." }
    Write-Host "Verified offline Wazuh Import API: $base/api/alerts/imported"
    $existingAlertApi = Invoke-RestMethod -Uri "$base/api/cases/INC-0C03/imported-alerts" -TimeoutSec 3 -ErrorAction Stop
    if ($null -eq $existingAlertApi.alerts) { throw "Imported alert-to-incident link API is not available." }
    Write-Host "Verified Imported Alert Linking API: $base/api/cases/INC-0C03/imported-alerts"
    $ingestionHealth = Invoke-RestMethod -Uri "$base/api/ingestion/history" -TimeoutSec 3 -ErrorAction Stop
    if ($null -eq $ingestionHealth.run_count) { throw "Phase 8C history API response is invalid." }
    $managerHealth = Invoke-RestMethod -Uri "$base/api/ingestion/manager-readiness" -TimeoutSec 3 -ErrorAction Stop
    if ($managerHealth.connection_enabled -ne $false) { throw "Manager connection must stay disabled until a secure connector is implemented." }
    Write-Host "Verified Phase 8C Import History API and offline-only manager readiness"
    $detectionHealth = Invoke-RestMethod -Uri "$base/api/detection-engineering/overview" -TimeoutSec 5 -ErrorAction Stop
    if ($null -eq $detectionHealth.summary -or $null -eq $detectionHealth.rules) { throw "Phase 9 detection API returned an invalid response." }
    $fixtureHealth = Invoke-RestMethod -Uri "$base/api/detection-engineering/benchmark" -TimeoutSec 5 -ErrorAction Stop
    if ($fixtureHealth.total -ne 6) { throw "Phase 9 labelled test fixture did not load." }
    Write-Host "Verified Phase 9 Detection Rules and Fixture Benchmark APIs"
    $analystHealth = Invoke-RestMethod -Uri "$base/api/analyst-workflow" -TimeoutSec 5 -ErrorAction Stop
    if ($null -eq $analystHealth.summary -or $null -eq $analystHealth.findings) { throw "Phase 10 analyst workflow API returned invalid data." }
    Write-Host "Verified Phase 10 Analyst Queue and Review API"
    $mailHealth = Invoke-RestMethod -Uri "$base/api/notifications" -TimeoutSec 5 -ErrorAction Stop
    if ($null -eq $mailHealth.items -or $mailHealth.mode -ne "local-notifications") { throw "Mail & Notifications API is unavailable." }
    $artHealth = Invoke-WebRequest -Uri "$base/assets/soc-network.svg" -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop
    if ($artHealth.StatusCode -ne 200 -or $artHealth.Content -notmatch '<svg') { throw "Blue network artwork was not served correctly." }
    Write-Host "Verified local Mail & Notifications API and blue-network artwork"
    Write-Host "Verified dashboard features: UTC dates, expandable notes, PDF reports, Phase 5 response controls"
    Write-Host "Saved case manager: $base/"
    Write-Host "New server PID: $($process.Id)"
    Write-Host "To stop later: .\start-soc.ps1 -Stop"
    if (-not $NoBrowser) { Start-Process "$base/dashboard" }
}
catch {
    Write-Error ("SOC launch failed: " + $_.Exception.Message)
    exit 1
}
