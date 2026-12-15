# Deletes the WHOLE local Osted database: accounts, servers, messages and files.
# Usage (in the project folder):  .\reset-db.ps1
# Then run .\dev.ps1 and it creates a new, empty database.
$ErrorActionPreference = "Stop"
$Root  = $PSScriptRoot
$Local = Join-Path $Root ".local"

Write-Host "Isto apaga TODAS as contas, servidores, mensagens e arquivos do Osted neste PC." -ForegroundColor Yellow
$c = Read-Host "Digite APAGAR para confirmar"
if ($c -ne "APAGAR") { Write-Host "Cancelado. Nada foi apagado."; exit 0 }

& (Join-Path $Root "dev-stop.ps1")
Start-Sleep -Seconds 2

foreach ($d in "pgdata", "uploads") {
    $p = Join-Path $Local $d
    if (Test-Path $p) {
        try {
            Remove-Item -Recurse -Force $p
            Write-Host "$d apagado"
        } catch {
            Write-Host "Nao consegui apagar $p. Feche o Osted e o dev.ps1 e tente de novo." -ForegroundColor Red
            exit 1
        }
    }
}
Write-Host "Pronto. Rode .\dev.ps1 para subir tudo de novo, com o banco vazio." -ForegroundColor Green
