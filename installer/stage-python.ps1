# Stage the optional "Scripting (Python)" component: the official Python embeddable package plus the hfs package.
# Output: installer\stage\python  (picked up by hfs.iss). The embeddable zip is cached in installer\cache and checked
# against the SHA-256 below (python.org, Python 3.14.7, amd64) before use.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here

$ver = '3.14.7'
$sha = 'D297E5FF019966817AD8502465176139F2D3D840FA4ED84B13BED399A6AB1F15'
$zip = Join-Path $here "cache\python-$ver-embed-amd64.zip"
if (-not (Test-Path $zip)) {
    New-Item -ItemType Directory -Force (Split-Path $zip) | Out-Null
    Invoke-WebRequest "https://www.python.org/ftp/python/$ver/python-$ver-embed-amd64.zip" -OutFile $zip -UseBasicParsing
}
$got = (Get-FileHash $zip -Algorithm SHA256).Hash
if ($got -ne $sha) { throw "Python embeddable package hash mismatch ($got)" }

$stage = Join-Path $here 'stage\python'
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force $stage | Out-Null
Expand-Archive $zip -DestinationPath $stage -Force

# The package sits beside python.exe: the ._pth file of the embeddable build already lists "." on sys.path.
$src = Join-Path $root 'crates\hfs-py\python\hfs'
$dst = Join-Path $stage 'hfs'
New-Item -ItemType Directory -Force $dst | Out-Null
Get-ChildItem $src -Recurse -File |
    Where-Object { $_.FullName -notmatch '\\__pycache__\\' -and $_.Extension -notin '.pdb', '.pyc' } |
    ForEach-Object {
        $rel = $_.FullName.Substring($src.Length).TrimStart('\')
        $to = Join-Path $dst $rel
        New-Item -ItemType Directory -Force (Split-Path $to) | Out-Null
        Copy-Item $_.FullName $to
    }

# Prove it works from the staged copy only (no venv, no site-packages).
$py = Join-Path $stage 'python.exe'
$out = & $py -I -c "import sys, hfs; print(hfs.__version__, sys.version.split()[0])"
if ($LASTEXITCODE -ne 0) { throw 'staged Python cannot import hfs' }
Get-ChildItem $stage -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force
Write-Output "Staged Python component: $out ($([math]::Round((Get-ChildItem $stage -Recurse -File | Measure-Object Length -Sum).Sum/1MB,1)) MB)"
