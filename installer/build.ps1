# Build the HFS beta installer: release programs first, then Inno Setup.
#   powershell -File installer\build.ps1
# Needs: Rust (cargo), Inno Setup 6 (winget install JRSoftware.InnoSetup).
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$env:Path += ";$env:USERPROFILE\.cargo\bin"

Push-Location $root
try {
    cargo build --release -p hfs-cli -p hfs-gui
    if ($LASTEXITCODE -ne 0) { throw 'cargo build failed' }
} finally { Pop-Location }

# Optional Scripting (Python) component: needs the hfs extension built first (maturin develop --release in crates\hfs-py).
& (Join-Path $here 'stage-python.ps1')
if ($LASTEXITCODE -ne 0) { throw 'staging the Python component failed' }

# Optional Antivirus (ClamAV) component: official Windows build, hash-checked (downloads about 215 MB once into installer\cache).
& (Join-Path $here 'stage-clamav.ps1')
if (-not (Test-Path (Join-Path $here 'stage\av\clamd.exe'))) { throw 'staging the ClamAV component failed' }

$version = (Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
$candidates = @(
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
)
$iscc = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 (ISCC.exe) was not found' }

& $iscc "/DAppVersion=$version" (Join-Path $here 'hfs.iss')
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup failed' }

$out = Get-ChildItem (Join-Path $here 'Output') -Filter 'HFS-Setup-*.exe' | Sort-Object LastWriteTime | Select-Object -Last 1
$hash = (Get-FileHash $out.FullName -Algorithm SHA256).Hash
Write-Output "Built $($out.FullName) ($([math]::Round($out.Length/1MB,1)) MB)"
Write-Output "SHA-256 $hash"
