# Stage the optional "Antivirus (ClamAV)" component from the official ClamAV Windows zip (Cisco-Talos/clamav release).
# Output: installer\stage\av  (picked up by hfs.iss). The zip is cached in installer\cache and checked against the SHA-256 below.
# ClamAV is GPL-2.0: the licence texts (COPYING) are shipped and the engine runs only as separate processes.
# Debug symbols, import libraries, the user manual, clambc and sigtool are left out (most of the 215 MB). Definitions are not bundled.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

$ver = '1.5.4'
$sha = '0D9E0228B2674137EA1A2853566C98A0278AD52AB2582C3D6DBD75373848C395'
$zip = Join-Path $here "cache\clamav-$ver.win.x64.zip"
if (-not (Test-Path $zip)) {
    New-Item -ItemType Directory -Force (Split-Path $zip) | Out-Null
    Invoke-WebRequest "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$ver/clamav-$ver.win.x64.zip" -OutFile $zip -UseBasicParsing
}
$got = (Get-FileHash $zip -Algorithm SHA256).Hash
if ($got -ne $sha) { throw "ClamAV zip hash mismatch ($got)" }

$tmp = Join-Path $here 'cache\clamav-unpacked'
if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
Expand-Archive $zip -DestinationPath $tmp -Force
$src = Join-Path $tmp "clamav-$ver.win.x64"

$stage = Join-Path $here 'stage\av'
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force $stage | Out-Null
Get-ChildItem $src -File | Where-Object { $_.Extension -in '.exe', '.dll' -and $_.Name -notin 'clambc.exe', 'sigtool.exe', 'clamdtop.exe', 'clamsubmit.exe', 'clamconf.exe', 'clamdscan.exe', 'libfreshclam.dll' -or $_.Name -eq 'libfreshclam.dll' } |
    ForEach-Object { Copy-Item $_.FullName $stage }
foreach ($d in 'COPYING', 'certs') { if (Test-Path (Join-Path $src $d)) { Copy-Item (Join-Path $src $d) (Join-Path $stage $d) -Recurse } }
foreach ($f in 'README.md', 'NEWS.md') { if (Test-Path (Join-Path $src $f)) { Copy-Item (Join-Path $src $f) $stage } }
@"
ClamAV $ver (https://www.clamav.net) is free software under the GNU GPL v2 (see the COPYING folder).
HFS starts clamd.exe as a separate program and talks to it over a local socket; HFS itself is not a derived work.
Source code: https://github.com/Cisco-Talos/clamav/releases/tag/clamav-$ver
Virus definitions are NOT included: HFS downloads them with freshclam.exe (File > Antivirus definitions) into %APPDATA%\hfs\av\db.
"@ | Set-Content (Join-Path $stage 'ABOUT-CLAMAV.txt') -Encoding UTF8

Remove-Item $tmp -Recurse -Force
# Prove the staged engine runs on its own.
# (clamd and freshclam refuse to start without a config file, so clamscan stands in; they load the same DLLs.)
$out = & (Join-Path $stage 'clamscan.exe') --version
if ($LASTEXITCODE -ne 0) { throw 'staged clamscan.exe does not run' }
$ErrorActionPreference = 'Continue'   # their complaint about the missing config goes to stderr, which is expected
foreach ($e in 'clamd.exe', 'freshclam.exe') {
    $msg = (& (Join-Path $stage $e) --version 2>&1 | ForEach-Object { "$_" }) -join ' '
    if ($msg -notmatch 'config file') { throw "staged $e did not start normally: $msg" }
}
Write-Output "Staged ClamAV component: $out ($([math]::Round((Get-ChildItem $stage -Recurse -File | Measure-Object Length -Sum).Sum/1MB,1)) MB)"
