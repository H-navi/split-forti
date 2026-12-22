# Bangun aset rilis SplitForti untuk pembaruan otomatis (Tauri updater).
#
# Menghasilkan di src-tauri/target/release/release-assets:
#   - SplitForti_<versi>_x64-setup.exe (+ .sig)  -> target windows-x86_64 (installer NSIS)
#   - splitforti.exe (+ .sig)                     -> target windows-x86_64-portable
#   - latest.json                                 -> manifest yang dibaca aplikasi
#
# Prasyarat:
#   - cargo tauri (Tauri CLI v2) terpasang
#   - kunci privat updater di ~/.tauri/splitforti.key (atau -KeyPath / env
#     TAURI_SIGNING_PRIVATE_KEY_PATH / TAURI_SIGNING_PRIVATE_KEY)
#   - env TAURI_SIGNING_PRIVATE_KEY_PASSWORD atau -KeyPassword bila berkunci
#
# Contoh:
#   powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1 -Notes "Perbaikan..."
#   powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1 -SkipBuild -Version 0.2.0
#
# Setelah selesai, unggah SEMUA berkas di release-assets ke rilis GitHub dengan tag
# v<versi>. Aplikasi memeriksa:
#   https://github.com/<Repo>/releases/latest/download/latest.json

[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$Notes = "",
    [string]$NotesFile = "",
    [string]$KeyPath = "",
    [string]$KeyPassword = $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD,
    [string]$Repo = "H-navi/split-forti",
    [switch]$SkipBuild,
    [switch]$SkipManifest
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root

$configPath = Join-Path $root "src-tauri\tauri.conf.json"
if (-not (Test-Path -LiteralPath $configPath)) {
    throw "Konfigurasi Tauri tidak ditemukan: $configPath"
}
$config = Get-Content -Raw -LiteralPath $configPath | ConvertFrom-Json
if (-not $Version) { $Version = [string]$config.version }
if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?$') {
    throw "Versi harus semver tanpa awalan v, mis. 0.2.0. Diterima: '$Version'"
}
if (-not $SkipBuild -and $Version -ne [string]$config.version) {
    throw "Versi parameter ($Version) berbeda dari src-tauri/tauri.conf.json ($($config.version)). Samakan keduanya sebelum membangun."
}

if (-not $KeyPath) {
    if ($env:TAURI_SIGNING_PRIVATE_KEY_PATH) {
        $KeyPath = $env:TAURI_SIGNING_PRIVATE_KEY_PATH
    } elseif ($env:TAURI_SIGNING_PRIVATE_KEY -and (Test-Path -LiteralPath $env:TAURI_SIGNING_PRIVATE_KEY)) {
        $KeyPath = $env:TAURI_SIGNING_PRIVATE_KEY
    } else {
        $KeyPath = Join-Path $HOME ".tauri\splitforti.key"
    }
}
if (-not (Test-Path -LiteralPath $KeyPath)) {
    throw "Kunci privat updater tidak ditemukan: $KeyPath. Buat dengan: cargo tauri signer generate -w `"$KeyPath`""
}

if ($NotesFile) {
    if (-not (Test-Path -LiteralPath $NotesFile)) {
        throw "Berkas catatan rilis tidak ditemukan: $NotesFile"
    }
    $Notes = Get-Content -Raw -LiteralPath $NotesFile
}
if (-not $Notes) { $Notes = "Rilis SplitForti v$Version." }

$releaseDir = Join-Path $root "src-tauri\target\release"
$portableExe = Join-Path $releaseDir "splitforti.exe"
$nsisDir = Join-Path $releaseDir "bundle\nsis"

if (-not $SkipBuild) {
    Write-Host "==> Membangun SplitForti v$Version (NSIS + executable portabel)..." -ForegroundColor Cyan
    $env:TAURI_SIGNING_PRIVATE_KEY = $KeyPath
    $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $KeyPassword
    & cargo tauri build
    if ($LASTEXITCODE -ne 0) { throw "cargo tauri build gagal (kode $LASTEXITCODE)" }
}

if (-not (Test-Path -LiteralPath $portableExe)) {
    throw "Executable portabel tidak ditemukan: $portableExe. Jalankan tanpa -SkipBuild."
}
$installer = Join-Path $nsisDir "SplitForti_${Version}_x64-setup.exe"
if (-not (Test-Path -LiteralPath $installer)) {
    throw "Installer NSIS untuk v$Version tidak ditemukan: $installer. Samakan versi di src-tauri/tauri.conf.json lalu jalankan tanpa -SkipBuild."
}

$portableSig = "$portableExe.sig"
$installerSig = "$installer.sig"

# Hapus TAURI_SIGNING_PRIVATE_KEY yang berisi path dari langkah build di atas;
# jika tidak, cargo tauri signer sign menolaknya karena bentrok dengan -f.
Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY -ErrorAction SilentlyContinue

$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $KeyPassword
$signBase = @('tauri', 'signer', 'sign', '-f', $KeyPath, '--app-version', $Version)
if ($KeyPassword) {
    $signBase += @('-p', $KeyPassword)
}

Write-Host "==> Menandatangani executable portabel..." -ForegroundColor Cyan
if (Test-Path -LiteralPath $portableSig) { Remove-Item -LiteralPath $portableSig -Force }
$portableArgs = $signBase + @($portableExe)
& cargo @portableArgs
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $portableSig)) {
    throw "Gagal menandatangani executable portabel."
}

Write-Host "==> Menandatangani installer NSIS..." -ForegroundColor Cyan
if (Test-Path -LiteralPath $installerSig) { Remove-Item -LiteralPath $installerSig -Force }
$installerArgs = $signBase + @($installer)
& cargo @installerArgs
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $installerSig)) {
    throw "Gagal menandatangani installer NSIS."
}

$assetsDir = Join-Path $releaseDir "release-assets"
if (Test-Path -LiteralPath $assetsDir) {
    Remove-Item -LiteralPath $assetsDir -Recurse -Force
}
New-Item -ItemType Directory -Path $assetsDir | Out-Null

$installerName = Split-Path -Leaf $installer
Copy-Item -LiteralPath $portableExe -Destination (Join-Path $assetsDir "splitforti.exe") -Force
Copy-Item -LiteralPath $portableSig -Destination (Join-Path $assetsDir "splitforti.exe.sig") -Force
Copy-Item -LiteralPath $installer -Destination (Join-Path $assetsDir $installerName) -Force
Copy-Item -LiteralPath $installerSig -Destination (Join-Path $assetsDir "$installerName.sig") -Force

if (-not $SkipManifest) {
    Write-Host "==> Menulis latest.json..." -ForegroundColor Cyan
    $baseUrl = "https://github.com/$($Repo.Trim('/'))/releases/download/v$Version"
    $manifest = [ordered]@{
        version = $Version
        notes = [string]$Notes
        pub_date = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        platforms = [ordered]@{
            "windows-x86_64" = [ordered]@{
                signature = (Get-Content -Raw -LiteralPath $installerSig).Trim()
                url = "$baseUrl/$installerName"
            }
            "windows-x86_64-portable" = [ordered]@{
                signature = (Get-Content -Raw -LiteralPath $portableSig).Trim()
                url = "$baseUrl/splitforti.exe"
            }
        }
    }
    $json = $manifest | ConvertTo-Json -Depth 6
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText((Join-Path $assetsDir "latest.json"), $json + "`n", $utf8NoBom)
}

Write-Host ""
Write-Host "Aset rilis v$Version siap di: $assetsDir" -ForegroundColor Green
Get-ChildItem -LiteralPath $assetsDir | Sort-Object Name | ForEach-Object {
    Write-Host ("  {0} ({1:N0} byte)" -f $_.Name, $_.Length)
}
Write-Host ""
Write-Host "Unggah semua berkas di atas ke rilis GitHub tag v$Version."
Write-Host "Pastikan rilis tersebut bukan prarilis agar endpoint releases/latest/download/latest.json menemukannya."
Write-Host "Untuk rilis GitHub via CLI: gh release create v$Version <berkas...> --title `"SplitForti v$Version`" --notes-file <catatan>"
