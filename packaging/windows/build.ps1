<#
Build the Windows ALA binary and (if Inno Setup is present) the installer.

    powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1

Outputs:
    dist\ala\ala.exe                  one-folder application
    dist\ALA-Setup-<version>.exe      installer (only if Inno Setup is installed)

Prerequisites: Python 3.11+ on PATH. The script makes its own throwaway build venv so it never
touches your project .venv. Set $env:ALA_PYI_EXTRAS="cloud,postgres" to fold in optional features.
Code-signing is intentionally left to you: pass your cert to signtool after the build (see README).
Inno Setup is looked for on PATH and in its usual folders; $env:ALA_ISCC names another iscc.exe.
#>
$ErrorActionPreference = "Stop"
function Assert-Success($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)" } }
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
Set-Location $root
Write-Host "ALA Windows build - project root: $root"

# version from pyproject.toml
$version = (Select-String -Path "pyproject.toml" -Pattern '^version\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
Write-Host "version: $version"

$bdir = Join-Path $env:TEMP "ala-build-venv"
if (Test-Path $bdir) { Remove-Item -Recurse -Force $bdir }
Write-Host "creating build venv at $bdir"
python -m venv $bdir
Assert-Success "creating the build venv"
# before pip builds the wheel: it would pack files of an older version that are still in build
foreach ($old in "$root\build", "$root\dist") { if (Test-Path $old) { Remove-Item -Recurse -Force $old } }
$py = Join-Path $bdir "Scripts\python.exe"

& $py -m pip install --upgrade pip wheel | Out-Null
$extras = $env:ALA_PYI_EXTRAS
if ($extras) { & $py -m pip install ".[$extras]" } else { & $py -m pip install "." }
Assert-Success "installing ALA into the build venv"
& $py -m pip install "pyinstaller>=6.6"
Assert-Success "installing PyInstaller"

Write-Host "running PyInstaller..."
& $py -m PyInstaller "packaging\pyi\ala.spec" --noconfirm --distpath "$root\dist" --workpath "$root\build"
Assert-Success "PyInstaller"
if (-not (Test-Path "$root\dist\ala\ala.exe")) { throw "PyInstaller did not produce dist\ala\ala.exe" }

# place the release config next to the binary so a fresh install enforces licensing
Copy-Item "packaging\common\ala.release.yaml" "$root\dist\ala\ala.example.yaml" -Force

Write-Host "smoke-testing the frozen binary..."
& "$root\dist\ala\ala.exe" --version
Assert-Success "ala --version"
& "$root\dist\ala\ala.exe" --data-dir "$env:TEMP\ala-smoke" license fingerprint | Out-Null
Assert-Success "ala license fingerprint"
Remove-Item -Recurse -Force "$env:TEMP\ala-smoke" -ErrorAction SilentlyContinue
Write-Host "  CLI runs."

# start the server from the frozen binary and confirm it answers - this exercises the whole import
# graph (api, store, dialects, ml), which --version does not, so a missing hidden import is caught here.
Write-Host "smoke-testing the server..."
$sdir = Join-Path $env:TEMP "ala-serve-smoke"
if (Test-Path $sdir) { Remove-Item -Recurse -Force $sdir }
New-Item -ItemType Directory -Force $sdir | Out-Null
$proc = Start-Process -FilePath "$root\dist\ala\ala.exe" -PassThru -WindowStyle Hidden `
    -ArgumentList @("--dev", "--data-dir", $sdir, "serve", "--host", "127.0.0.1", "--port", "18443") `
    -RedirectStandardError "$sdir\err.log" -RedirectStandardOutput "$sdir\out.log"
try {
    $ok = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Seconds 1
        if ($proc.HasExited) { throw "server exited early (rc=$($proc.ExitCode)); see $sdir\err.log" }
        try {
            $r = Invoke-WebRequest -Uri "http://127.0.0.1:18443/api/v1/health" -TimeoutSec 4 -UseBasicParsing
            if ($r.StatusCode -eq 200) { $ok = $true; break }
        } catch {}
    }
    if (-not $ok) { throw "server did not become healthy on /api/v1/health (see $sdir\err.log)" }
    Write-Host "  server answered 200 on /api/v1/health."
} finally {
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue; $proc.WaitForExit(5000) | Out-Null }
}
Remove-Item -Recurse -Force $sdir -ErrorAction SilentlyContinue      # after a failure it stays, with the log

$iscc = @($env:ALA_ISCC, (Get-Command iscc.exe -ErrorAction SilentlyContinue).Source, "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe", "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") |
    Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if ($iscc) {
    Write-Host "building installer with Inno Setup..."
    & $iscc /Q "/DMyAppVersion=$version" "packaging\windows\ala.iss"
    Assert-Success "Inno Setup"
    Write-Host "  dist\ALA-Setup-$version.exe"
} else {
    Write-Host "Inno Setup not found - skipping the installer. Get it from jrsoftware.org to produce ALA-Setup-$version.exe."
}
Remove-Item -Recurse -Force "$root\build", $bdir -ErrorAction SilentlyContinue      # only needed during the build
Write-Host "done."
