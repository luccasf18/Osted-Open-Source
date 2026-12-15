# Builds the Windows installer for your server.
#
#   cd desktop
#   powershell -ExecutionPolicy Bypass -File build-release.ps1 -Domain osted.seudominio.com
#
# The server address is built into the executable (the app cannot be pointed at
# another server) and the CSP only allows connections to that domain.
#
# Automatic updates (off unless all of these are set; used by GitHub Actions):
#   -Version 0.2.15                       app version
#   $env:OSTED_UPDATES_BASE               where the update files live (e.g. https://github.com/you/osted-downloads/releases/latest/download)
#   $env:TAURI_SIGNING_PRIVATE_KEY and $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD: sign the installer
#   The public key comes from updater.pub at the project root.
param(
    [Parameter(Mandatory = $true)][string]$Domain,
    [string]$Version = ""
)
$ErrorActionPreference = "Stop"

if ($Domain -notmatch '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$') {
    Write-Host "ERRO: dominio invalido: $Domain (use so o nome, ex.: osted.seudominio.com)" -ForegroundColor Red
    exit 1
}

# Rust (cargo) lives in %USERPROFILE%\.cargo\bin, which is not in every terminal's
# PATH (a PowerShell opened from Git Bash, for example). Add it if missing.
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
    if (Test-Path (Join-Path $cargoBin "cargo.exe")) {
        $env:Path = "$cargoBin;$env:Path"
    } else {
        Write-Host "ERRO: nao achei o Rust (cargo). Instale pelo https://rustup.rs e abra um terminal novo." -ForegroundColor Red
        exit 1
    }
}

$conf = Join-Path $PSScriptRoot "src-tauri\tauri.conf.json"
$backup = "$conf.bak"
Copy-Item $conf $backup -Force
try {
    # Read and write as UTF-8 WITHOUT the BOM mark: Windows PowerShell 5 adds one
    # with Set-Content -Encoding utf8, and Tauri cannot parse a JSON file that has it.
    $utf8 = New-Object System.Text.UTF8Encoding $false
    $text = [System.IO.File]::ReadAllText($conf, $utf8).Replace("osted.example.com", $Domain)
    [System.IO.File]::WriteAllText($conf, $text, $utf8)

    $env:OSTED_API_URL = "https://$Domain"
    $env:OSTED_GATEWAY_URL = "wss://$Domain/ws"

    # Extra settings for this build only, merged over tauri.conf.json.
    $override = @{}
    if ($Version) {
        if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "versao invalida: $Version" }
        $override.version = $Version
    }
    $pubFile = Join-Path $PSScriptRoot "..\updater.pub"
    $base = $env:OSTED_UPDATES_BASE
    if ((Test-Path $pubFile) -and $base -and $base.StartsWith("https://")) {
        $pubkey = ([System.IO.File]::ReadAllText($pubFile)).Trim()
        $env:OSTED_UPDATER_PUBKEY = $pubkey
        $env:OSTED_UPDATES_URL = $base.TrimEnd("/") + "/latest.json"
        # The bundler checks the signature it makes against this public key.
        $override.plugins = @{ updater = @{ pubkey = $pubkey } }
        if ($env:TAURI_SIGNING_PRIVATE_KEY) {
            # Also writes the signed copy the app downloads when it updates itself.
            $override.bundle = @{ createUpdaterArtifacts = $true }
        }
        Write-Host "    atualizacao automatica: ligada"
    } else {
        Write-Host "    atualizacao automatica: desligada (sem updater.pub ou OSTED_UPDATES_BASE)"
    }
    $overrideFile = Join-Path $env:TEMP "osted-build-config.json"
    [System.IO.File]::WriteAllText($overrideFile, ($override | ConvertTo-Json -Depth 5), $utf8)

    Write-Host "==> Conferindo o servidor em https://$Domain" -ForegroundColor Cyan
    try {
        $h = Invoke-RestMethod -Uri "https://$Domain/healthz" -TimeoutSec 10
        if ($h.status -ne "ok") { throw "resposta inesperada" }
        Write-Host "    servidor respondendo."
    } catch {
        Write-Host "AVISO: https://$Domain/healthz nao respondeu. O app vai ser gerado, mas so funciona com o servidor no ar." -ForegroundColor Yellow
    }

    Write-Host "==> Compilando o app em modo release (alguns minutos)" -ForegroundColor Cyan
    Push-Location $PSScriptRoot
    npm install --no-fund --no-audit
    # The build downloads its installer tools (NSIS) from GitHub; that download
    # sometimes arrives corrupted ("hash mismatch") with nothing wrong in the code.
    # Try again a few times: the Rust part is already compiled, so a retry is quick.
    $ok = $false
    for ($try = 1; $try -le 4; $try++) {
        npm run tauri build -- --config $overrideFile
        if ($LASTEXITCODE -eq 0) { $ok = $true; break }
        if ($try -lt 4) {
            Write-Host "AVISO: o build falhou (tentativa $try de 4). Tentando de novo em 30 s." -ForegroundColor Yellow
            Start-Sleep -Seconds 30
        }
    }
    if (-not $ok) { throw "tauri build falhou" }
    Pop-Location
} finally {
    Move-Item $backup $conf -Force
    Remove-Item Env:OSTED_API_URL, Env:OSTED_GATEWAY_URL, Env:OSTED_UPDATES_URL, Env:OSTED_UPDATER_PUBKEY -ErrorAction SilentlyContinue
}

$out = Join-Path $PSScriptRoot "target\release\bundle"
Write-Host ""
Write-Host "Pronto! Instaladores em:" -ForegroundColor Green
Get-ChildItem -Path $out -Recurse -Include *.exe, *.msi | ForEach-Object { Write-Host "  $($_.FullName)" }
Write-Host ""
Write-Host "Mande o instalador .exe (pasta nsis) para os seus amigos."
Write-Host "Como ele nao tem assinatura digital, o Windows vai mostrar 'O Windows protegeu o computador':"
Write-Host "eles clicam em 'Mais informacoes' e depois em 'Executar assim mesmo'."
