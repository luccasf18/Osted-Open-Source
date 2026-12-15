# Stops everything dev.ps1 started.
$ErrorActionPreference = "Continue"
$Root = $PSScriptRoot
$Local = Join-Path $Root ".local"
$PidFile = Join-Path $Local "pids.txt"

if (-not (Test-Path $PidFile)) { Write-Host "Nada rodando."; exit 0 }

foreach ($line in Get-Content $PidFile) {
    $name, $id = $line.Split("=", 2)
    if ($name -eq "postgres") {
        $pgctl = Get-ChildItem -Path (Join-Path $Local "tools\postgresql") -Recurse -Filter pg_ctl.exe | Select-Object -First 1
        if ($pgctl) { & $pgctl.FullName -D (Join-Path $Local "pgdata") -m fast -w stop | Out-Null }
        Write-Host "postgres parado"
        continue
    }
    $p = Get-Process -Id ([int]$id) -ErrorAction SilentlyContinue
    if ($p) { Stop-Process -Id $p.Id -Force; Write-Host "$name parado" }
}
Remove-Item $PidFile
