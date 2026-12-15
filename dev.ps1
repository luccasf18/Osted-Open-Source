# Osted dev environment on Windows, without Docker.
#
#   powershell -ExecutionPolicy Bypass -File dev.ps1        (starts everything)
#   powershell -ExecutionPolicy Bypass -File dev-stop.ps1   (stops everything)
#
# The first run downloads portable PostgreSQL, Redis and LiveKit into .local\
# (ignored by git). Nothing is installed in Windows and no services are created.
# Everything listens on 127.0.0.1 only.
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = "SilentlyContinue"

$Root   = $PSScriptRoot
$Local  = Join-Path $Root ".local"
$Tools  = Join-Path $Local "tools"
$Bin    = Join-Path $Local "bin"
$Logs   = Join-Path $Local "logs"
$PgData = Join-Path $Local "pgdata"
$PidFile = Join-Path $Local "pids.txt"
$EnvFile = Join-Path $Root "deploy\.env"
$PgPort = 55432

New-Item -ItemType Directory -Force -Path $Local, $Tools, $Bin, $Logs | Out-Null

function Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Fail($msg) { Write-Host "ERRO: $msg" -ForegroundColor Red; exit 1 }

# ------------------------------------------------------------------ secrets
if (-not (Test-Path $EnvFile)) {
    Fail "deploy\.env nao existe. Rode primeiro: cd deploy; sh gen-env.sh  (Git Bash) ou ./gen-env.ps1 (PowerShell)"
}
$cfg = @{}
Get-Content $EnvFile | ForEach-Object {
    $line = $_.Trim()
    if ($line -and -not $line.StartsWith("#") -and $line.Contains("=")) {
        $i = $line.IndexOf("=")
        $cfg[$line.Substring(0, $i)] = $line.Substring($i + 1)
    }
}
foreach ($k in "OSTED_DB_OWNER_PASSWORD","OSTED_DB_APP_PASSWORD","OSTED_REDIS_PASSWORD","OSTED_JWT_SEED","OSTED_PASSWORD_PEPPER","OSTED_IP_HASH_KEY","OSTED_LIVEKIT_API_KEY","OSTED_LIVEKIT_API_SECRET") {
    if (-not $cfg[$k]) { Fail "$k faltando em deploy\.env" }
}

# ------------------------------------------------------------------ downloads
# Gets the asset of the latest GitHub release, checks the SHA-256 GitHub publishes
# (when there is one) and extracts it.
function Get-Tool($name, $repo, $pattern, $exe, [switch]$Optional) {
    $dir = Join-Path $Tools $name
    $found = Get-ChildItem -Path $dir -Recurse -Filter $exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { return $found.DirectoryName }

    Step "Baixando $name ($repo)"
    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers @{ "User-Agent" = "osted-dev" }
    $asset = $rel.assets | Where-Object { $_.name -match $pattern } | Select-Object -First 1
    if (-not $asset) {
        if ($Optional) { Write-Host "    AVISO: $repo nao publicou versao para Windows; seguindo sem $name." -ForegroundColor Yellow; return $null }
        Fail "Nao achei um arquivo para Windows em $repo (release $($rel.tag_name))."
    }
    $file = Join-Path $Tools $asset.name
    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $file -UseBasicParsing

    if ($asset.digest -and $asset.digest.StartsWith("sha256:")) {
        $want = $asset.digest.Substring(7).ToLower()
        $got = (Get-FileHash -Algorithm SHA256 $file).Hash.ToLower()
        if ($want -ne $got) { Remove-Item $file; Fail "SHA-256 nao confere para $($asset.name). Download corrompido ou adulterado." }
        Write-Host "    SHA-256 conferido."
    }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    # Windows' own tar: the Git Bash one (/usr/bin/tar) does not understand C:\ paths
    & (Join-Path $env:SystemRoot "System32\tar.exe") -xf $file -C $dir
    if ($LASTEXITCODE -ne 0) { Fail "Falha ao extrair $($asset.name)" }
    Remove-Item $file
    $found = Get-ChildItem -Path $dir -Recurse -Filter $exe | Select-Object -First 1
    if (-not $found) { Fail "$exe nao encontrado dentro de $($asset.name)" }
    Write-Host "    $name $($rel.tag_name) pronto."
    return $found.DirectoryName
}

$PgBin    = Get-Tool "postgresql" "theseus-rs/postgresql-binaries" "x86_64-pc-windows-msvc\.(zip|tar\.gz)$" "pg_ctl.exe"
$RedisBin = Get-Tool "redis" "redis-windows/redis-windows" "Windows-x64-(msys2|cygwin)\.zip$" "redis-server.exe"
$LkBin    = Get-Tool "livekit" "livekit/livekit" "windows_amd64\.zip$" "livekit-server.exe" -Optional

# ------------------------------------------------------------------ Osted server (Go)
$ServerDir = Join-Path $Root "server"
# A Go installed just now is not in the PATH of terminals that were already open.
if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    $goBin = Join-Path $env:ProgramFiles "Go\bin"
    if (Test-Path (Join-Path $goBin "go.exe")) { $env:Path = "$goBin;$env:Path" }
}
if (Get-Command go -ErrorAction SilentlyContinue) {
    go telemetry off 2>$null   # nem o registro local de telemetria do Go
    Step "Compilando o servidor com o Go instalado"
    Push-Location $ServerDir
    go mod tidy
    foreach ($c in "api","gateway","auditverify") {
        go build -trimpath -o (Join-Path $Bin "osted-$c.exe") "./cmd/$c"
        if ($LASTEXITCODE -ne 0) { Pop-Location; Fail "go build ./cmd/$c falhou" }
    }
    Pop-Location
} elseif (-not (Test-Path (Join-Path $Bin "osted-api.exe"))) {
    Fail "Go nao instalado e .local\bin\osted-api.exe nao existe. Instale o Go (go.dev/dl) e rode de novo."
} else {
    Write-Host "==> Go nao instalado: usando os executaveis prontos de .local\bin" -ForegroundColor Yellow
}

# ------------------------------------------------------------------ processes
if (Test-Path $PidFile) {
    Write-Host "Parece que ja esta rodando. Desligando antes de subir de novo..." -ForegroundColor Yellow
    & (Join-Path $Root "dev-stop.ps1")
}

# Leftovers from earlier runs (Ctrl+C, closed terminal) hold ports and log files.
# Stop every process running from .local\, except PostgreSQL (pg_ctl handles it).
$orphans = Get-Process -ErrorAction SilentlyContinue | Where-Object {
    $path = $null
    try { $path = $_.Path } catch {}
    $path -and $path.StartsWith($Local, [StringComparison]::OrdinalIgnoreCase) -and $_.ProcessName -notmatch '^(postgres|pg_ctl)$'
}
foreach ($o in $orphans) {
    Write-Host "==> Encerrando resto de execucao anterior: $($o.ProcessName) (pid $($o.Id))" -ForegroundColor Yellow
    Stop-Process -Id $o.Id -Force -ErrorAction SilentlyContinue
}
if ($orphans) { Start-Sleep -Milliseconds 800 }

# New binaries copied while the server was running are named *.new.exe; swap them now that everything is stopped.
foreach ($c in "api","gateway","auditverify") {
    $new = Join-Path $Bin "osted-$c.new.exe"
    if (Test-Path $new) { Move-Item -Force $new (Join-Path $Bin "osted-$c.exe"); Write-Host "==> osted-$c atualizado" -ForegroundColor Cyan }
}

# Downloaded files carry a "came from the internet" mark that Smart App Control
# and SmartScreen use to block them. Remove it from our own binaries.
Get-ChildItem -Path $Bin -Filter *.exe -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue

function Start-Bg($name, $exe, $argList, $envVars) {
    foreach ($k in $envVars.Keys) { [Environment]::SetEnvironmentVariable($k, $envVars[$k], "Process") }
    $out = Join-Path $Logs "$name.log"
    $err = Join-Path $Logs "$name.err.log"
    $opts = @{ FilePath = $exe; WindowStyle = "Hidden"; PassThru = $true
               RedirectStandardOutput = $out; RedirectStandardError = $err; WorkingDirectory = (Split-Path $exe) }
    if ($argList.Count -gt 0) { $opts["ArgumentList"] = $argList }
    try {
        $p = Start-Process @opts
    } catch {
        $msg = $_.Exception.Message
        if ($msg -match "Controle de Aplicativo|Application Control") {
            Fail "O Windows bloqueou $name porque o executavel veio de fora do seu PC. Instale o Go (winget install GoLang.Go), feche e abra o terminal e rode o dev.ps1 de novo: ele compila o servidor aqui mesmo e o bloqueio some."
        }
        Fail "Nao consegui iniciar $name ($exe): $msg"
    }
    foreach ($k in $envVars.Keys) { [Environment]::SetEnvironmentVariable($k, $null, "Process") }
    Add-Content -Path $PidFile -Value "$name=$($p.Id)"
    return $p
}

function Wait-Port($port, $name, $seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        $c = New-Object Net.Sockets.TcpClient
        try { $c.Connect("127.0.0.1", $port); $c.Close(); return } catch { Start-Sleep -Milliseconds 300 }
    }
    Fail "$name nao respondeu na porta $port. Veja .local\logs\$name*.log"
}

# --- PostgreSQL
$psql = Join-Path $PgBin "psql.exe"
$env:PGPASSWORD = $cfg["OSTED_DB_OWNER_PASSWORD"]
if (-not (Test-Path (Join-Path $PgData "PG_VERSION"))) {
    Step "Criando o banco de dados local"
    $pw = Join-Path $Local "pw.tmp"
    Set-Content -Path $pw -Value $cfg["OSTED_DB_OWNER_PASSWORD"] -NoNewline -Encoding ascii
    & (Join-Path $PgBin "initdb.exe") -D $PgData -U osted_owner --pwfile=$pw -A scram-sha-256 -E UTF8 --locale=C | Out-Null
    Remove-Item $pw
    if ($LASTEXITCODE -ne 0) { Fail "initdb falhou" }
}
# pg_ctl leaves postgres running as a child that inherits the console output,
# so start it with Process.Start, redirect nothing, and wait only for pg_ctl.
function Invoke-PgCtl([string]$arguments) {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $PgBin "pg_ctl.exe"
    $psi.Arguments = $arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $proc = [Diagnostics.Process]::Start($psi)
    if (-not $proc.WaitForExit(60000)) { Fail "pg_ctl nao respondeu em 60 s. Veja .local\logs\postgres.log" }
    return $proc.ExitCode
}

$pgArgs = "-D `"$PgData`""
if ((Invoke-PgCtl "status $pgArgs") -eq 0) {
    Step "PostgreSQL ja esta rodando (127.0.0.1:$PgPort)"
} else {
    Step "Subindo PostgreSQL (127.0.0.1:$PgPort)"
    $code = Invoke-PgCtl "start $pgArgs -w -t 30 -l `"$(Join-Path $Logs 'postgres.log')`" -o `"-p $PgPort -h 127.0.0.1`""
    if ($code -ne 0) { Fail "PostgreSQL nao subiu. Veja .local\logs\postgres.log" }
}
Add-Content -Path $PidFile -Value "postgres=pg_ctl"

# Creates the database and role only if missing (an earlier run may have stopped halfway).
$hasDb = & $psql -h 127.0.0.1 -p $PgPort -U osted_owner -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='osted'"
if ($hasDb -ne "1") {
    Step "Criando banco osted e papel osted_app"
    $app = $cfg["OSTED_DB_APP_PASSWORD"]
    & $psql -h 127.0.0.1 -p $PgPort -U osted_owner -d postgres -v ON_ERROR_STOP=1 -q -c "CREATE DATABASE osted;" | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "Falha ao criar o banco osted" }
    & $psql -h 127.0.0.1 -p $PgPort -U osted_owner -d osted -v ON_ERROR_STOP=1 -q `
        -c "DO `$`$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='osted_app') THEN CREATE ROLE osted_app LOGIN PASSWORD '$app'; END IF; END `$`$;" `
        -c "REVOKE ALL ON DATABASE osted FROM PUBLIC;" `
        -c "GRANT CONNECT ON DATABASE osted TO osted_app;" `
        -c "REVOKE CREATE ON SCHEMA public FROM PUBLIC;" | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "Falha ao criar o papel osted_app" }
}
Remove-Item Env:PGPASSWORD

# --- Redis
Step "Subindo Redis (127.0.0.1:6379)"
Start-Bg "redis" (Join-Path $RedisBin "redis-server.exe") @("--port","6379","--bind","127.0.0.1","--requirepass",$cfg["OSTED_REDIS_PASSWORD"],"--save",'""',"--appendonly","no") @{} | Out-Null
Wait-Port 6379 "redis" 15

# --- LiveKit (SFU): voice and screen. Chat works without it.
if ($LkBin) {
    Step "Subindo LiveKit (127.0.0.1:7880)"
    $lkKeys = "$($cfg['OSTED_LIVEKIT_API_KEY']): $($cfg['OSTED_LIVEKIT_API_SECRET'])"
    Start-Bg "livekit" (Join-Path $LkBin "livekit-server.exe") @("--config",(Join-Path $Root "deploy\livekit.yaml"),"--bind","127.0.0.1","--node-ip","127.0.0.1") @{ "LIVEKIT_KEYS" = $lkKeys } | Out-Null
    Wait-Port 7880 "livekit" 20
}

# --- API and gateway
$redisUrl = "redis://:$($cfg['OSTED_REDIS_PASSWORD'])@127.0.0.1:6379/0"
$common = @{
    "OSTED_DATABASE_URL" = "postgres://osted_app:$($cfg['OSTED_DB_APP_PASSWORD'])@127.0.0.1:$PgPort/osted?sslmode=disable"
    "OSTED_REDIS_URL" = $redisUrl
    "OSTED_JWT_SEED" = $cfg["OSTED_JWT_SEED"]
    "OSTED_PASSWORD_PEPPER" = $cfg["OSTED_PASSWORD_PEPPER"]
    "OSTED_IP_HASH_KEY" = $cfg["OSTED_IP_HASH_KEY"]
    "OSTED_LIVEKIT_API_KEY" = $cfg["OSTED_LIVEKIT_API_KEY"]
    "OSTED_LIVEKIT_API_SECRET" = $cfg["OSTED_LIVEKIT_API_SECRET"]
    "OSTED_LIVEKIT_URL" = "ws://localhost:7880"
    "OSTED_LIVEKIT_API_URL" = "http://127.0.0.1:7880"
    "OSTED_PUBLIC_API_URL" = "http://localhost:8080"
    "OSTED_HTTP_ADDR" = "127.0.0.1:8080"
    "OSTED_GATEWAY_ADDR" = "127.0.0.1:8081"
    "OSTED_UPLOAD_DIR" = (Join-Path $Root ".local\uploads")
}

Step "Aplicando migracoes do banco"
$mig = $common.Clone()
$mig["OSTED_MIGRATE_DATABASE_URL"] = "postgres://osted_owner:$($cfg['OSTED_DB_OWNER_PASSWORD'])@127.0.0.1:$PgPort/osted?sslmode=disable"
$mig["OSTED_MIGRATE_ONLY"] = "1"
foreach ($k in $mig.Keys) { [Environment]::SetEnvironmentVariable($k, $mig[$k], "Process") }
$ErrorActionPreference = "Continue"
& (Join-Path $Bin "osted-api.exe") *> (Join-Path $Logs "migrate.log")
$code = $LASTEXITCODE
$ErrorActionPreference = "Stop"
foreach ($k in $mig.Keys) { [Environment]::SetEnvironmentVariable($k, $null, "Process") }
if ($code -ne 0) { Fail "Migracoes falharam. Veja .local\logs\migrate.log" }

Step "Subindo API (127.0.0.1:8080) e gateway (127.0.0.1:8081)"
Start-Bg "api" (Join-Path $Bin "osted-api.exe") @() $common | Out-Null
Start-Bg "gateway" (Join-Path $Bin "osted-gateway.exe") @() $common | Out-Null
Wait-Port 8080 "api" 20
Wait-Port 8081 "gateway" 20

$h = Invoke-RestMethod -Uri "http://127.0.0.1:8080/healthz"
if ($h.status -ne "ok") { Fail "API respondeu algo inesperado" }

Write-Host ""
Write-Host "Osted rodando!" -ForegroundColor Green
Write-Host "  API      http://localhost:8080/healthz"
Write-Host "  Gateway  ws://localhost:8081/ws"
Write-Host "  LiveKit  ws://localhost:7880"
Write-Host "  Logs     .local\logs\"
Write-Host ""
Write-Host "Agora abra o app:  cd desktop; npm install; npm run tauri dev"
Write-Host "Para desligar:     powershell -ExecutionPolicy Bypass -File dev-stop.ps1"
