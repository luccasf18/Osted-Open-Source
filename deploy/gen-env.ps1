# Generates deploy/.env with fresh random secrets (Windows PowerShell).
#   cd deploy; ./gen-env.ps1
# Refuses to overwrite an existing .env: rotating secrets by accident logs everyone out
# and makes stored password hashes unverifiable (pepper).
$ErrorActionPreference = "Stop"
$envFile = Join-Path $PSScriptRoot ".env"
if (Test-Path $envFile) { Write-Error ".env already exists. Delete it yourself if you really want new secrets." }

function RandB64([int]$n) {
  $b = New-Object byte[] $n
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  [Convert]::ToBase64String($b)
}
function RandHex([int]$n) {
  $b = New-Object byte[] $n
  [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  ($b | ForEach-Object { $_.ToString("x2") }) -join ""
}

@"
OSTED_DOMAIN=osted.example.com
OSTED_PUBLIC_API_URL=http://localhost:8080
OSTED_LIVEKIT_PUBLIC_URL=ws://localhost:7880
OSTED_LIVEKIT_NODE_IP=127.0.0.1
OSTED_TRUST_PROXY=0

OSTED_DB_OWNER_PASSWORD=$(RandHex 24)
OSTED_DB_APP_PASSWORD=$(RandHex 24)
OSTED_REDIS_PASSWORD=$(RandHex 24)

OSTED_JWT_SEED=$(RandB64 32)
OSTED_PASSWORD_PEPPER=$(RandB64 32)
OSTED_IP_HASH_KEY=$(RandB64 32)

OSTED_LIVEKIT_API_KEY=osted$(RandHex 6)
OSTED_LIVEKIT_API_SECRET=$(RandHex 32)
"@ | Set-Content -Path $envFile -Encoding ascii -NoNewline

Write-Host "Created $envFile. Keep it out of git and back it up somewhere safe (the pepper cannot be recovered)."
