<#
Create and boot the webview_lab emulator, install the lab CA, install both APKs.

  pwsh scripts\setup_env.ps1
  pwsh scripts\setup_env.ps1 -SkipBoot      # only install CA / APKs on a running device
#>
param(
    [string]$AvdName = "webview_lab",
    [switch]$SkipBoot,
    [switch]$Recreate
)

$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
$sdk = $env:ANDROID_HOME
if (-not $sdk) { throw "ANDROID_HOME is not set" }
$adb = Join-Path $sdk "platform-tools\adb.exe"
$emulator = Join-Path $sdk "emulator\emulator.exe"
$avdmanager = Join-Path $sdk "cmdline-tools\latest\bin\avdmanager.bat"

function Wait-Boot {
    Write-Host "[*] waiting for device"
    & $adb wait-for-device
    for ($i = 0; $i -lt 120; $i++) {
        $done = (& $adb shell getprop sys.boot_completed 2>$null) -join ""
        if ($done.Trim() -eq "1") { Write-Host "[+] boot completed"; return }
        Start-Sleep -Seconds 3
    }
    throw "emulator did not finish booting"
}

if (-not $SkipBoot) {
    $avds = (& $avdmanager list avd 2>$null) -join "`n"
    if ($Recreate -or $avds -notmatch [regex]::Escape($AvdName)) {
        Write-Host "[*] creating AVD $AvdName"
        "no" | & $avdmanager create avd -n $AvdName `
            -k "system-images;android-35;google_apis;x86_64" -d pixel_6 --force
    }
    $running = (& $adb devices) -join "`n"
    if ($running -notmatch "emulator-\d+\s+device") {
        Write-Host "[*] starting emulator (hidden window)"
        Start-Process -FilePath $emulator -WindowStyle Hidden -ArgumentList @(
            "-avd", $AvdName, "-writable-system", "-no-snapshot",
            "-no-audio", "-gpu", "auto", "-no-boot-anim"
        )
    }
    Wait-Boot
}

Write-Host "[*] root + remount"
& $adb root | Out-Null
Start-Sleep -Seconds 2
& $adb wait-for-device
$remount = (& $adb remount 2>&1) -join "`n"
Write-Host $remount
if ($remount -match "Not running as root|remount failed") {
    Write-Host "[!] remount failed; trying disable-verity + reboot"
    & $adb disable-verity
    & $adb reboot
    Wait-Boot
    & $adb root | Out-Null
    & $adb remount
}

Write-Host "[*] installing lab CA into system store"
$crt = Join-Path $root "testbed\server\certs\ca.crt"
if (-not (Test-Path $crt)) { throw "missing $crt (run testbed\server\make_cert.py)" }
$openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source
if ($openssl) {
    $hash = (& $openssl x509 -inform PEM -subject_hash_old -in $crt -noout).Trim()
} else {
    $hash = & python -c "import hashlib,sys;from cryptography import x509;c=x509.load_pem_x509_certificate(open(r'$crt','rb').read());print(hashlib.md5(c.subject.public_bytes()).hexdigest()[:8])"
    $hash = $hash.Trim()
}
Write-Host "[*] CA hash: $hash"
& $adb shell "mkdir -p /system/etc/security/cacerts"
& $adb push $crt "/system/etc/security/cacerts/$hash.0"
& $adb shell "chmod 644 /system/etc/security/cacerts/$hash.0"

Write-Host "[*] installing APKs"
foreach ($apk in @("build\app\app.apk", "build\victim\victim.apk")) {
    $p = Join-Path $root $apk
    if (Test-Path $p) { & $adb install -r -g $p }
}

Write-Host "[*] webview provider:"
& $adb shell dumpsys webviewupdate | Select-String "Current WebView package|versionName"

Write-Host "[+] done"
