$ErrorActionPreference = 'Stop'

$Binary     = 'dynatrace-account-mcp'
$Module     = 'dynatrace-account-mcp'
$VersionPkg = "$Module/internal/version"
$OutputDir  = '.\bin'
$ScriptDir  = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir | Out-Null
}

$Version = $null
try { $Version = & git describe --tags --always --dirty 2>$null; if ($LASTEXITCODE -ne 0) { $Version = $null } } catch {}
if (-not $Version) { $Version = (Get-Content (Join-Path $ScriptDir 'VERSION') -ErrorAction SilentlyContinue | Select-Object -First 1).Trim() }
if (-not $Version) { $Version = 'dev' }

$GitCommit = $null
try { $GitCommit = & git rev-parse --short HEAD 2>$null; if ($LASTEXITCODE -ne 0) { $GitCommit = $null } } catch {}
if (-not $GitCommit) { $GitCommit = 'unknown' }

$BuildDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

$LdFlags = "-s -w -X '${VersionPkg}.Version=${Version}' -X '${VersionPkg}.GitCommit=${GitCommit}' -X '${VersionPkg}.BuildDate=${BuildDate}'"

$env:CGO_ENABLED = '0'
go build -trimpath -ldflags $LdFlags -o "$OutputDir\$Binary.exe" .\cmd\server
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "Built: $OutputDir\$Binary.exe  (version $Version)"
