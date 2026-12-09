# Local SOC verification (does not require Wazuh manager or a running dashboard).
# Run from repository root: powershell -NoProfile -ExecutionPolicy Bypass -File ".\verify-soc.ps1"
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$app = Join-Path $root 'wazuh-detection-lab'
if (-not (Test-Path (Join-Path $app 'tools\lab.py'))) { throw "Cannot find the inner SOC app" }
Push-Location $app
try {
    Write-Host "[1/3] Regenerating labelled simulation..." -ForegroundColor Cyan
    & python -X utf8 tools/lab.py
    if ($LASTEXITCODE -ne 0) { throw "Simulation generation failed" }

    Write-Host "[2/3] Confirming v2 benchmark 8/8 and 5/5..." -ForegroundColor Cyan
    & python -X utf8 -c "import json; m=json.load(open('data/results.json',encoding='utf-8'))['versions']['v2']['metrics']; print('Synthetic v2:',m); assert m['passed']==8 and m['total']==8 and m['detected']==5 and m['malicious']==5 and m['false_positives']==0, 'Detection benchmark changed'"
    if ($LASTEXITCODE -ne 0) { throw "Synthetic 8/8 benchmark failed" }

    Write-Host "[3/3] Running all unit and integration tests..." -ForegroundColor Cyan
    & python -X utf8 -m unittest discover -s tests -v
    if ($LASTEXITCODE -ne 0) { throw "SOC unit/integration tests failed" }
    Write-Host "SOC automated verification PASSED." -ForegroundColor Green
    Write-Host "Manual browser check still required: Overview, Detections, Incidents, Case Management, Activity History, Rules, Reports, Mail & Notifications (and About Lab)." -ForegroundColor Yellow
    Write-Host "Check saved triage notes after a restart; run python -X utf8 tools/backup_soc.py to export a ZIP." -ForegroundColor Yellow
} finally {
    Pop-Location
}
