<#
End-to-end run: env -> build -> server -> matrix -> corpus -> scan -> aggregate.

Every step calls the implementation that the review accepted. The earlier
versions of this script invoked `fetch_apks.py` (requests backend, TLS aborted
by the mirror on this host) and `aggregate.py` (superseded decision logic), so a
one-shot run produced numbers that did not match any published figure. Those
files now live under legacy/ and are never called from here.

  pwsh scripts\run_all.ps1 -Limit 120
  pwsh scripts\run_all.ps1 -SkipEmulator -SkipCorpus
#>
param(
    [int]$Limit = 120,
    [double]$Wait = 6.0,
    [string]$Variant = "clean",
    [switch]$SkipEmulator,
    [switch]$SkipCorpus,
    [switch]$SkipMatrix
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..")

# Resolve the interpreter instead of hard-coding one machine's path.
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { throw "python not found on PATH" }

if (-not $env:ANDROID_HOME) {
    throw "ANDROID_HOME is not set; point it at your Android SDK"
}

Push-Location $root
try {
    if (-not $SkipEmulator) { & pwsh -NoProfile -File scripts\setup_env.ps1 }

    if (-not $SkipMatrix) {
        Write-Host "== build APKs =="
        & pwsh -NoProfile -File scripts\build_apk.ps1 -Project testbed\app
        & pwsh -NoProfile -File scripts\build_apk.ps1 -Project victim
        $adb = Join-Path $env:ANDROID_HOME "platform-tools\adb.exe"
        & $adb install -r -g build\app\app.apk | Out-Null
        & $adb install -r -g build\victim\victim.apk | Out-Null

        Write-Host "== test bed server =="
        $srv = Start-Process -FilePath $py -ArgumentList "testbed\server\app.py" `
            -WorkingDirectory $root -WindowStyle Hidden -PassThru
        try {
            $ready = $false
            for ($i = 0; $i -lt 30; $i++) {
                try {
                    Invoke-WebRequest http://127.0.0.1:8080/health -UseBasicParsing -TimeoutSec 2 | Out-Null
                    $ready = $true
                    break
                } catch { Start-Sleep -Seconds 1 }
            }
            if (-not $ready) { throw "test bed server did not come up on :8080" }

            Write-Host "== load-path matrix (6 paths x 3 modes, variant=$Variant) =="
            & $py dyn\top_level_matrix.py --wait $Wait --variant $Variant
        } finally {
            if ($srv -and -not $srv.HasExited) { Stop-Process -Id $srv.Id -Force }
        }
    }

    if (-not $SkipCorpus) {
        Write-Host "== corpus =="
        if (-not (Test-Path corpus\apks)) { New-Item -ItemType Directory -Force corpus\apks | Out-Null }
        $have = (Get-ChildItem corpus\apks -Filter *.apk -ErrorAction SilentlyContinue).Count
        if ($have -lt $Limit) {
            & $py analysis\fetch_apks_curl.py --limit $Limit --workers 10
        }

        Write-Host "== static scan =="
        & $py analysis\static_scan.py

        Write-Host "== aggregate =="
        & $py analysis\aggregate_paper.py

        Write-Host "== figures =="
        & $py analysis\plot_policy_mcp_cross.py
    }

    Write-Host "== tests =="
    & $py -m unittest discover -s tests -q

    Write-Host "[+] results in results\ ; reports in docs\"
}
finally {
    Pop-Location
}
