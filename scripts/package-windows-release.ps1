# Package Windows release artifacts from the Cargo workspace target directory.
# Root Cargo.toml is a workspace, so binaries and the NSIS bundle land in ./target/release.

$ErrorActionPreference = 'Stop'
$utf8 = [System.Text.UTF8Encoding]::new($false)
[Console]::InputEncoding = $utf8
[Console]::OutputEncoding = $utf8
$OutputEncoding = $utf8

function Assert-File {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Required $Label missing: $Path. Cargo workspace builds write binaries to the repo-root target/release directory."
    }
}

function Copy-RequiredFile {
    param(
        [Parameter(Mandatory = $true)][string]$Source,
        [Parameter(Mandatory = $true)][string]$DestinationDir,
        [Parameter(Mandatory = $true)][string]$Label
    )
    Assert-File -Path $Source -Label $Label
    Copy-Item -LiteralPath $Source -Destination $DestinationDir -Force
}

function Find-DesktopExe {
    $candidates = @(
        'target/release/hangxian-desktop.exe',
        'target/release/航道.exe'
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }
    throw "Desktop executable not found. Looked for: $($candidates -join ', '). Expected the Cargo workspace output under target/release/."
}

$repoRoot = (Get-Location).Path
$releaseDir = Join-Path $repoRoot 'target/release'
$nsisDir = Join-Path $releaseDir 'bundle/nsis'
$portableDir = Join-Path $repoRoot 'dist-portable'
$artifactsDir = Join-Path $repoRoot 'artifacts'
$portableZip = Join-Path $repoRoot 'hangxian-desktop-portable.zip'

$desktop = Find-DesktopExe
$service = 'target/release/hangxian-service.exe'
$singBox = 'src-tauri/resources/cores/sing-box.exe'
$manifest = 'src-tauri/resources/cores-manifest.json'

Assert-File -Path $service -Label 'hangxian-service.exe'
Assert-File -Path $singBox -Label 'sing-box.exe'
Assert-File -Path $manifest -Label 'cores-manifest.json'

if (-not (Test-Path -LiteralPath $nsisDir -PathType Container)) {
    throw "NSIS bundle directory missing: $nsisDir. Expected the Tauri installer under the Cargo workspace target/release/bundle/nsis directory."
}

$installers = @(Get-ChildItem -LiteralPath $nsisDir -File | Where-Object { $_.Extension -eq '.exe' })
if ($installers.Count -eq 0) {
    throw "No NSIS installer (*.exe) found in $nsisDir."
}

if (Test-Path -LiteralPath $portableDir) {
    Remove-Item -LiteralPath $portableDir -Recurse -Force
}
if (Test-Path -LiteralPath $artifactsDir) {
    Remove-Item -LiteralPath $artifactsDir -Recurse -Force
}
if (Test-Path -LiteralPath $portableZip) {
    Remove-Item -LiteralPath $portableZip -Force
}

$portableCoresDir = Join-Path $portableDir 'cores'
New-Item -ItemType Directory -Force -Path $portableCoresDir | Out-Null
New-Item -ItemType Directory -Force -Path $artifactsDir | Out-Null

Copy-RequiredFile -Source $desktop -DestinationDir $portableDir -Label 'desktop executable'
Copy-RequiredFile -Source $service -DestinationDir $portableDir -Label 'hangxian-service.exe'
Copy-RequiredFile -Source $singBox -DestinationDir $portableCoresDir -Label 'sing-box.exe'
Copy-RequiredFile -Source $manifest -DestinationDir $portableDir -Label 'cores-manifest.json'

$expectedPortable = @(
    [System.IO.Path]::GetFileName($desktop),
    'hangxian-service.exe',
    'cores/sing-box.exe',
    'cores-manifest.json'
)
foreach ($name in $expectedPortable) {
    $copied = Join-Path $portableDir $name
    Assert-File -Path $copied -Label "portable file $name"
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($portableDir, $portableZip)
Assert-File -Path $portableZip -Label 'portable zip'

$zip = [System.IO.Compression.ZipFile]::OpenRead($portableZip)
try {
    $zipNames = @($zip.Entries | ForEach-Object { $_.FullName.Replace('\', '/') })
    foreach ($name in $expectedPortable) {
        if ($zipNames -notcontains $name) {
            throw "Portable zip is missing $name. Contents: $($zipNames -join ', ')"
        }
    }
}
finally {
    $zip.Dispose()
}

Copy-RequiredFile -Source $portableZip -DestinationDir $artifactsDir -Label 'portable zip'
Copy-RequiredFile -Source $service -DestinationDir $artifactsDir -Label 'hangxian-service.exe'
foreach ($installer in $installers) {
    Copy-Item -LiteralPath $installer.FullName -Destination $artifactsDir -Force
    $copiedInstaller = Join-Path $artifactsDir $installer.Name
    Assert-File -Path $copiedInstaller -Label "NSIS installer $($installer.Name)"
}

# Keep the original Tauri filename (for example 航道_0.1.0_x64-setup.exe) and also
# publish an ASCII alias so artifact/release globs stay reliable on Windows.
$primaryInstaller = $installers[0]
$asciiInstaller = Join-Path $artifactsDir 'hangdao-x64-setup.exe'
Copy-Item -LiteralPath $primaryInstaller.FullName -Destination $asciiInstaller -Force
Assert-File -Path $asciiInstaller -Label 'ASCII NSIS installer alias hangdao-x64-setup.exe'

$sumLines = New-Object System.Collections.Generic.List[string]
Get-ChildItem -LiteralPath $artifactsDir -File |
    Where-Object { $_.Name -ne 'SHA256SUMS' } |
    Sort-Object -Property Name |
    ForEach-Object {
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $sumLines.Add("$hash  $($_.Name)")
    }

if ($sumLines.Count -lt 3) {
    throw "Expected at least the portable zip, hangxian-service.exe, and an NSIS installer before writing SHA256SUMS."
}

$sumsPath = Join-Path $artifactsDir 'SHA256SUMS'
[System.IO.File]::WriteAllLines($sumsPath, $sumLines, $utf8)
Assert-File -Path $sumsPath -Label 'SHA256SUMS'

Write-Host 'Packaged Windows release artifacts:'
Get-ChildItem -LiteralPath $artifactsDir -File | Sort-Object -Property Name | ForEach-Object {
    Write-Host ("  {0} ({1} bytes)" -f $_.Name, $_.Length)
}
Write-Host 'SHA256SUMS:'
Get-Content -LiteralPath $sumsPath -Encoding utf8 | ForEach-Object { Write-Host "  $_" }
