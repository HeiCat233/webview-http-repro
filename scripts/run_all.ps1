<#
End-to-end run: env -> build -> server -> matrix -> corpus -> scan -> aggregate.

  pwsh scripts\run_all.ps1 -Tier core -Limit 120
#>
param(
    [ValidateSet("core", "ext", "all")][string]$Tier = "core",
    [int]$Limit = 120,
    [double]$Wait = 6.0,
    [switch]$SkipEmulator,
    [switch]$SkipCorpus
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
$py = "D:\develop\pycharm\py\python.exe"
Push-Location $root
try {
    if (-not $SkipEmulator) { & pwsh -NoProfile -File scripts\setup_env.ps1 }

    Write-Host "== build APKs =="
    & pwsh -NoProfile -File scripts\build_apk.ps1 -Project testbed\app
    & pwsh -NoProfile -File scripts\build_apk.ps1 -Project victim
    & (Join-Path $env:ANDROID_HOME "platform-tools\adb.exe") install -r -g build\app\app.apk | Out-Null
    & (Join-Path $env:ANDROID_HOME "platform-tools\adb.exe") install -r -g build\victim\victim.apk | Out-Null

    Write-Host "== test bed server =="
    $srv = Start-Process -FilePath $py -ArgumentList "testbed\server\app.py" `
        -WorkingDirectory $root -WindowStyle Hidden -PassThru
    try {
        for ($i = 0; $i -lt 30; $i++) {
            try { Invoke-WebRequest http://127.0.0.1:8080/health -UseBasicParsing -TimeoutSec 2 | Out-Null; break }
            catch { Start-Sleep -Seconds 1 }
        }
        Write-Host "== behaviour matrix ($Tier) =="
        & $py dyn\run_matrix.py --tier $Tier --wait $Wait
    } finally {
        if ($srv -and -not $srv.HasExited) { Stop-Process -Id $srv.Id -Force }
    }

    if (-not $SkipCorpus) {
        Write-Host "== corpus =="
        if (-not (Test-Path corpus\apks)) { New-Item -ItemType Directory -Force corpus\apks | Out-Null }
        if ((Get-ChildItem corpus\apks -Filter *.apk -ErrorAction SilentlyContinue).Count -lt $Limit) {
            & $py analysis\fetch_apks.py --limit $Limit
        }
        Write-Host "== static scan =="
        & $py analysis\static_scan.py
        Write-Host "== aggregate =="
        & $py analysis\aggregate.py
    }
    Write-Host "[+] results in results\ ; report in docs\report.md"
}
finally {
    Pop-Location
}
