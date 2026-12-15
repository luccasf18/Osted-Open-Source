#!/usr/bin/env bash
# Deletes the WHOLE local Osted database: accounts, servers, messages and files.
# Usage (Git Bash, in the project folder):  bash reset-db.sh
# Then:  powershell -ExecutionPolicy Bypass -File ./dev.ps1
set -u
cd "$(dirname "$0")"

echo "Isto apaga TODAS as contas, servidores, mensagens e arquivos do Osted neste PC."
read -r -p "Digite APAGAR para confirmar: " c
if [ "$c" != "APAGAR" ]; then
  echo "Cancelado. Nada foi apagado."
  exit 0
fi

# Stops Postgres, Redis, API and gateway cleanly (dev-stop knows how to stop Postgres).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ./dev-stop.ps1
sleep 2

for d in pgdata uploads; do
  if [ -e ".local/$d" ]; then
    if rm -rf ".local/$d"; then
      echo "$d apagado"
    else
      echo "Nao consegui apagar .local/$d. Feche o Osted e o dev.ps1 e tente de novo."
      exit 1
    fi
  fi
done

echo "Pronto. Agora rode:  powershell -ExecutionPolicy Bypass -File ./dev.ps1"
