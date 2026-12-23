param(
    [string]$Root = (Split-Path -Parent $PSScriptRoot),
    [switch]$SkipDesktopBuild,
    [switch]$SkipStaging
)
$ErrorActionPreference = 'Stop'
$evidence = Join-Path $Root 'dist\evidence'
New-Item -ItemType Directory -Force -Path $evidence | Out-Null
$python = Join-Path $Root 'runtime\python314\python.exe'
$iscc = Join-Path $Root 'tools\inno\ISCC.exe'
$iss = Join-Path $PSScriptRoot 'SecureOrNot.iss'
$staging = Join-Path $Root 'dist\staging\SecureOrNot'
$outDir = Join-Path $Root 'dist\installer'
$log = Join-Path $evidence 'iscc_build.log'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
if (-not (Test-Path -LiteralPath $iscc)) { throw "Inno Setup compiler not found: $iscc" }

if (-not $SkipDesktopBuild) {
    & (Join-Path $PSScriptRoot 'build_desktop.ps1') -Root $Root
    if ($LASTEXITCODE -ne 0) { throw "Desktop build failed" }
}
if (-not $SkipStaging) {
    $env:PYTHONUTF8 = '1'
    & $python (Join-Path $Root 'scripts\build_staging.py') 2>&1 | Tee-Object -FilePath (Join-Path $evidence 'staging_stdout.txt')
    if ($LASTEXITCODE -ne 0) { throw "Staging failed" }
}
if (-not (Test-Path -LiteralPath (Join-Path $staging 'SecureOrNot.exe'))) { throw "Staging missing SecureOrNot.exe" }

Get-ChildItem -LiteralPath $outDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'SecureOrNot-Setup*' -or $_.Name -eq 'SHA256SUMS.txt' } | Remove-Item -Force
if (Test-Path -LiteralPath $log) { Remove-Item -LiteralPath $log -Force }

function Invoke-Iscc([string[]]$ExtraArgs, [string]$LogPath) {
    $ErrorActionPreference = 'Continue'
    $all = @("/dRoot=$Root", "/dStaging=$staging") + $ExtraArgs + @($iss)
    $text = & $iscc @all 2>&1 | Tee-Object -FilePath $LogPath | Out-String
    $exit = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    return [pscustomobject]@{ ExitCode = $exit; Output = $text }
}

$splitUsed = $false
$res = Invoke-Iscc @() $log
if ($res.ExitCode -ne 0) {
    Add-Content -LiteralPath $log -Value "`n=== SINGLE-FILE COMPILE FAILED (exit $($res.ExitCode)); retrying with DiskSpanning=yes ===" -Encoding UTF8
    Get-ChildItem -LiteralPath $outDir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'SecureOrNot-Setup*' } | Remove-Item -Force
    $splitUsed = $true
    $res = Invoke-Iscc @('/dSplit=1') $log
    if ($res.ExitCode -ne 0) {
        $tail = Get-Content -LiteralPath $log -Tail 40 -ErrorAction SilentlyContinue
        throw "ISCC failed (exit $($res.ExitCode)):`n$($tail -join "`n")"
    }
}
$exe = Join-Path $outDir 'SecureOrNot-Setup.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "Installer output missing: $exe" }
$files = @(Get-ChildItem -LiteralPath $outDir -File | Where-Object { $_.Name -like 'SecureOrNot-Setup*' } | Sort-Object Name)
$lines = foreach ($f in $files) { "{0}  {1}" -f (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLower(), $f.Name }
$lines | Set-Content -LiteralPath (Join-Path $outDir 'SHA256SUMS.txt') -Encoding ASCII
$exeHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLower()
"$exeHash  SecureOrNot-Setup.exe" | Set-Content -LiteralPath (Join-Path $outDir 'SecureOrNot-Setup.exe.sha256') -Encoding ASCII
$report = [ordered]@{
    built_at = (Get-Date).ToString('o')
    split_mode = $splitUsed
    output_dir = $outDir
    installer_exe = $exe
    installer_bytes = (Get-Item -LiteralPath $exe).Length
    installer_sha256 = $exeHash
    outputs = @($files | ForEach-Object { [ordered]@{ name = $_.Name; bytes = $_.Length; sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower() } })
    inno_setup = "Inno Setup 7.1.1"
}
$report | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidence 'installer_build.json') -Encoding UTF8
Write-Output ("INSTALLER {0} bytes={1} sha256={2} split={3}" -f $exe, $report.installer_bytes, $exeHash, $splitUsed)
