[CmdletBinding()]
param(
    [string]$Version = "v0.3.0",
    [string]$InstallDir = "$env:LOCALAPPDATA\Programs\ancalagon",
    [string]$Alias = ""
)

$ErrorActionPreference = "Stop"

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    "ARM64" { "arm64" }
    "AMD64" { "amd64" }
    default { throw "Unsupported architecture: $env:PROCESSOR_ARCHITECTURE" }
}

$repo = "luminariadev/ancalagon"
$pkg = "ancalagon-$Version-windows-$arch"
$zipName = "$pkg.zip"
$baseUrl = "https://github.com/$repo/releases/download/$Version"

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ancalagon-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
    $zipPath = Join-Path $tmpDir $zipName
    $sumsPath = Join-Path $tmpDir "SHA256SUMS.txt"

    Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/$zipName" -OutFile $zipPath
    Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath

    $expectedLine = Get-Content $sumsPath | Where-Object { $_ -match "\s+$zipName$" } | Select-Object -First 1
    if (-not $expectedLine) {
        throw "Checksum entry for $zipName not found in SHA256SUMS.txt"
    }
    $expectedHash = ($expectedLine -split '\s+')[0].Trim().ToLowerInvariant()
    $actualHash = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
    if ($expectedHash -ne $actualHash) {
        throw "SHA-256 verification failed for $zipName (expected $expectedHash, got $actualHash)"
    }

    Expand-Archive -Path $zipPath -DestinationPath $tmpDir -Force
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

    $targetExe = Join-Path $InstallDir "ancalagon.exe"
    Copy-Item -Force -Path (Join-Path $tmpDir "$pkg\ancalagon.exe") -Destination $targetExe
    Write-Host "Installed ancalagon -> $targetExe"

    if (-not [string]::IsNullOrWhiteSpace($Alias)) {
        $aliasExe = Join-Path $InstallDir ("$Alias.exe")
        Copy-Item -Force -Path $targetExe -Destination $aliasExe
        Write-Host "Created short CLI alias -> $aliasExe"
    }

    & $targetExe version
}
finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir
}
