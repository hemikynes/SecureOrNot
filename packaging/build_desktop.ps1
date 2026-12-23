param(
    [string]$Root = (Split-Path -Parent $PSScriptRoot)
)
$ErrorActionPreference = 'Stop'
$python = Join-Path $Root 'runtime\python314\python.exe'
$spec = Join-Path $PSScriptRoot 'SecureOrNot.spec'
$dist = Join-Path $Root 'dist\desktop'
$work = Join-Path $Root 'state\pyinstaller'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
if (Test-Path -LiteralPath $dist) { Remove-Item -LiteralPath $dist -Recurse -Force }
if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
Push-Location $Root
try {
    $ErrorActionPreference = 'Continue'
    & $python -m PyInstaller --noconfirm --clean --distpath $dist --workpath $work $spec
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($code -ne 0) { throw "PyInstaller failed with exit code $code" }
} finally {
    Pop-Location
}
$exe = Join-Path $dist 'SecureOrNot\SecureOrNot.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "SecureOrNot.exe not produced at $exe" }
$item = Get-Item -LiteralPath $exe
Write-Output ("BUILT {0} bytes={1}" -f $item.FullName, $item.Length)
