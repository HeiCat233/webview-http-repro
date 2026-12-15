<#
用 build-tools 直接打包一个 APK（aapt2 + javac + d8 + zipalign + apksigner）。
不需要 Gradle、不需要 Android Studio、不联网。

流程分六步：
  1. aapt2 link   把资源编成基础 APK
  2. javac        编译 Java 源码
  3. d8           dex 转换
  4. add_to_apk   把 dex 和 assets 注入基础 APK
  5. zipalign     对齐
  6. apksigner    签名

  pwsh scripts\build_apk.ps1 -Project testbed\app
  pwsh scripts\build_apk.ps1 -Project victim
#>
param(
    [Parameter(Mandatory = $true)][string]$Project,
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"

$root = Resolve-Path (Join-Path $PSScriptRoot "..")
$sdk = $env:ANDROID_HOME
if (-not $sdk) { throw "ANDROID_HOME is not set" }
$bt = Join-Path $sdk "build-tools\35.0.0"
$androidJar = Join-Path $sdk "platforms\android-35\android.jar"
$javaHome = $env:JAVA_HOME
if (-not $javaHome) { throw "JAVA_HOME is not set" }
$javac = Join-Path $javaHome "bin\javac.exe"
$jar = Join-Path $javaHome "bin\jar.exe"
$keytool = Join-Path $javaHome "bin\keytool.exe"

$proj = Resolve-Path (Join-Path $root $Project)
if (-not $OutDir) { $OutDir = Join-Path $root "build" }
$name = Split-Path $proj -Leaf
$work = Join-Path $OutDir $name
if (Test-Path $work) { Remove-Item -Recurse -Force $work }
New-Item -ItemType Directory -Force -Path $work | Out-Null

Write-Host "[1/6] aapt2 link"
$resDir = Join-Path $proj "res"
$extra = @()
if (Test-Path $resDir) {
    # aapt2 compile 在 Windows 上遇到非 ASCII 目录名会报错，先拷贝到临时目录。
    $stage = Join-Path $env:TEMP ("wvres_" + $name)
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
    Copy-Item -Recurse -Force $resDir $stage
    & (Join-Path $bt "aapt2.exe") compile --dir $stage -o (Join-Path $work "res.zip")
    if ($LASTEXITCODE -ne 0) { throw "aapt2 compile failed" }
    $extra = @((Join-Path $work "res.zip"))
}
& (Join-Path $bt "aapt2.exe") link `
    -o (Join-Path $work "base.apk") `
    --manifest (Join-Path $proj "AndroidManifest.xml") `
    -I $androidJar `
    --min-sdk-version 24 --target-sdk-version 35 `
    --version-code 1 --version-name 1.0 @extra
if ($LASTEXITCODE -ne 0) { throw "aapt2 link failed" }

Write-Host "[2/6] javac"
$sources = Get-ChildItem (Join-Path $proj "src") -Recurse -Filter *.java |
    ForEach-Object { $_.FullName }
$classes = Join-Path $work "classes"
New-Item -ItemType Directory -Force -Path $classes | Out-Null
if (-not $sources) { throw "no java sources under $proj\src" }
& $javac --release 11 -encoding UTF-8 -classpath $androidJar -d $classes $sources
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

Write-Host "[3/6] d8"
& $jar cf (Join-Path $work "classes.jar") -C $classes .
& (Join-Path $bt "d8.bat") --lib $androidJar --min-api 24 `
    --output $work (Join-Path $work "classes.jar")
if ($LASTEXITCODE -ne 0) { throw "d8 failed" }

Write-Host "[4/6] inject dex + assets"
$assets = Join-Path $proj "assets"
$assetsArg = if (Test-Path $assets) { $assets } else { "" }
& python (Join-Path $PSScriptRoot "add_to_apk.py") (Join-Path $work "base.apk") (Join-Path $work "classes.dex") $assetsArg
if ($LASTEXITCODE -ne 0) { throw "add_to_apk failed" }

Write-Host "[5/6] zipalign"
& (Join-Path $bt "zipalign.exe") -f 4 (Join-Path $work "base.apk") (Join-Path $work "aligned.apk")
if ($LASTEXITCODE -ne 0) { throw "zipalign failed" }

Write-Host "[6/6] sign"
$ks = Join-Path $root "build\debug.keystore"
if (-not (Test-Path $ks)) {
    New-Item -ItemType Directory -Force -Path (Split-Path $ks) | Out-Null
    & $keytool -genkeypair -keystore $ks -alias androiddebugkey `
        -storepass android -keypass android -keyalg RSA -keysize 2048 `
        -validity 10000 -dname "CN=Android Debug,O=Android,C=US" | Out-Null
}
$final = Join-Path $work "$name.apk"
& (Join-Path $bt "apksigner.bat") sign --ks $ks --ks-pass pass:android `
    --key-pass pass:android --out $final (Join-Path $work "aligned.apk")
if ($LASTEXITCODE -ne 0) { throw "apksigner failed" }

Write-Host "OK -> $final"
& (Join-Path $bt "aapt2.exe") dump badging $final | Select-String "package:|sdkVersion|targetSdkVersion"
