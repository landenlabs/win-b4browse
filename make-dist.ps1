# Copyright (c) 2026 LanDen Labs - Dennis Lang
#
# Build unsigned Microsoft Store MSIX packages (x64 + arm64) locally for Partner Center upload.
# Mirrors the "Create MSIX packages" step of .github/workflows/publish.yml, using the same
# manifest template (.github/packaging/AppxManifest.xml) and logos (.github/packaging/Assets).
#
#   pwsh ./make-dist.ps1                       # version read from B4Browse.csproj <Version>
#   pwsh ./make-dist.ps1 -Version 6.11.20      # override the version
#   pwsh ./make-dist.ps1 -Arch x64             # one architecture only
#
# Identity values MUST match Partner Center > Product management > Product identity,
# or the upload is rejected.
#
# Output: dist-store\B4Browse-<version>-<arch>-store.msix
# Staging (deleted and rebuilt each run): msix-layout\<arch>\

param(
    [string]   $Version = '',
    [string[]] $Arch = @('x64', 'arm64'),
    [string]   $IdentityName = 'LanDenLabs.B4-Browse',
    [string]   $Publisher = 'CN=6814ED37-752E-4806-BC75-6CDF85ABDA72',
    [string]   $PublisherDisplayName = 'LanDen Labs',
    [string]   $OutDir = 'dist-store'
)

$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    # Version: csproj <Version> is the single source of truth.
    if (-not $Version) {
        $Version = (Select-Xml -Path .\B4Browse.csproj -XPath '//Project/PropertyGroup/Version').Node.InnerText
        if (-not $Version) { throw 'No -Version given and no <Version> found in B4Browse.csproj.' }
    }
    $Version = $Version.TrimStart('v')

    # MSIX needs a 4-part numeric version (each part 0..65535); "6.11.15" -> "6.11.15.0".
    # Pre-release / build suffixes are dropped: "6.11.15-beta" -> "6.11.15.0".
    $numeric = ($Version -split '[-+]', 2)[0]
    $parts = @($numeric.Split('.') | ForEach-Object { [int]$_ })
    while ($parts.Count -lt 4) { $parts += 0 }
    $msixVersion = ($parts[0..3]) -join '.'
    Write-Host "Building Store packages for B4Browse $Version (MSIX $msixVersion)"

    # Locate Windows SDK makeappx.exe (newest SDK first).
    $sdkBin = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*" -Directory -ErrorAction SilentlyContinue |
        Sort-Object { [version]$_.Name } -Descending |
        Where-Object { Test-Path (Join-Path $_.FullName 'x64\makeappx.exe') } |
        Select-Object -First 1
    if (-not $sdkBin) { throw 'Windows SDK makeappx.exe not found (install the Windows 10/11 SDK).' }
    $makeappx = Join-Path $sdkBin.FullName 'x64\makeappx.exe'

    $template = Get-Content .\.github\packaging\AppxManifest.xml -Raw
    New-Item -ItemType Directory -Force $OutDir | Out-Null
    $outFull = (Resolve-Path $OutDir).Path

    foreach ($a in $Arch) {
        if ($a -notin 'x64', 'arm64') { throw "Unsupported -Arch '$a' (use x64 and/or arm64)." }
        Write-Host "`n=== $a ==="

        # 1. Publish self-contained single file (same flags as publish.yml).
        $layout = Join-Path $PSScriptRoot "msix-layout\$a"
        if (Test-Path $layout) { Remove-Item $layout -Recurse -Force }
        dotnet publish .\B4Browse.csproj -c Release -r "win-$a" --self-contained true `
            -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=false `
            -p:DebugType=none -p:DebugSymbols=false -o $layout
        if ($LASTEXITCODE) { throw "dotnet publish failed for $a ($LASTEXITCODE)" }

        # 2. Logos + manifest.
        Copy-Item .\.github\packaging\Assets -Destination $layout -Recurse -Force
        $manifest = $template.Replace('{VERSION}', $msixVersion).
            Replace('{ARCH}', $a).
            Replace('{IDENTITY_NAME}', [Security.SecurityElement]::Escape($IdentityName)).
            Replace('{PUBLISHER}', [Security.SecurityElement]::Escape($Publisher)).
            Replace('{PUBLISHER_DISPLAY_NAME}', [Security.SecurityElement]::Escape($PublisherDisplayName))
        Set-Content (Join-Path $layout 'AppxManifest.xml') $manifest -Encoding utf8

        # 3. Pack (unsigned - the Store re-signs it).
        $msix = Join-Path $outFull "B4Browse-$Version-$a-store.msix"
        & $makeappx pack /o /d $layout /p $msix
        if ($LASTEXITCODE) { throw "makeappx failed for $a ($LASTEXITCODE)" }
        Write-Host "Built $msix"
    }

    Write-Host "`nDone. Upload these to Partner Center:"
    Get-ChildItem $OutDir -Filter "B4Browse-$Version-*-store.msix" | ForEach-Object { Write-Host "  $($_.FullName)" }
}
finally { Pop-Location }
