# Creates the key that signs Osted updates. Run it ONCE:
#
#   cd desktop
#   powershell -ExecutionPolicy Bypass -File gerar-chave-atualizacao.ps1
#
# - The public half goes to updater.pub (project root): commit it. It is built
#   into the app, which only accepts updates signed with this key.
# - The private half stays in %USERPROFILE%\.osted\updater.key and goes into the
#   GitHub Secrets. Never commit it or send it to anyone.
#
# If the private key is lost, installed apps stop accepting updates and everyone
# has to install the new version by hand once.
$ErrorActionPreference = "Stop"

$dir = Join-Path $env:USERPROFILE ".osted"
$key = Join-Path $dir "updater.key"
$pub = Join-Path $PSScriptRoot "..\updater.pub"

if (Test-Path $key) {
    Write-Host "Voce ja tem uma chave em $key." -ForegroundColor Yellow
    Write-Host "Nao gere outra: os apps instalados so aceitam atualizacoes da chave atual."
    Set-Clipboard -Value ([System.IO.File]::ReadAllText($key).Trim())
    Write-Host "Copiei a chave de novo para a area de transferencia, caso precise colar no GitHub."
    exit 0
}

New-Item -ItemType Directory -Force -Path $dir | Out-Null
Push-Location $PSScriptRoot
try {
    if (-not (Test-Path "node_modules")) { npm install --no-fund --no-audit }
    npx tauri signer generate --ci -w $key
    if ($LASTEXITCODE -ne 0) { throw "nao consegui gerar a chave" }
} finally {
    Pop-Location
}
Copy-Item "$key.pub" $pub -Force
Set-Clipboard -Value ([System.IO.File]::ReadAllText($key).Trim())

Write-Host ""
Write-Host "Pronto! A chave ja esta copiada. No GitHub, no repositorio do Osted:" -ForegroundColor Green
Write-Host "Settings > Secrets and variables > Actions > New repository secret"
Write-Host "  Nome: TAURI_SIGNING_PRIVATE_KEY    Valor: cole (Ctrl+V)"
Write-Host ""
Write-Host "Depois faca commit do arquivo updater.pub (na raiz do projeto)."
