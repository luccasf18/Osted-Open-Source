#!/usr/bin/env bash
# Builds the Linux installers (.deb and .AppImage) for your server.
#
#   bash linux/build.sh osted.seudominio.com
#
# Without a domain, it prepares the dev version (local servers) and opens the app:
#   bash linux/build.sh
#
# Automatic updates (off unless all of these are set; used by GitHub Actions):
#   OSTED_VERSION        app version (e.g. 0.2.15)
#   OSTED_UPDATES_BASE   where the update files live (e.g. https://github.com/you/osted-downloads/releases/latest/download)
#   TAURI_SIGNING_PRIVATE_KEY and TAURI_SIGNING_PRIVATE_KEY_PASSWORD: sign the installers
#   The public key comes from updater.pub at the project root.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$here/.."
domain="${1:-}"

if [ -n "$domain" ] && ! printf '%s' "$domain" | grep -Eq '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'; then
  echo "ERRO: dominio invalido: $domain (use so o nome, ex.: osted.seudominio.com)" >&2
  exit 1
fi

echo "==> Interface (a mesma do app de Windows)"
(cd "$root/desktop" && npm ci --no-fund --no-audit && npm run build)
rm -rf "$here/ui"
cp -r "$root/desktop/dist" "$here/ui"
cp "$root/desktop/src-tauri/icons/icon.png" "$here/icon.png"
cp "$root/THIRD_PARTY_LICENSES.txt" "$here/THIRD_PARTY_LICENSES.txt"

cd "$here"
npm ci --no-fund --no-audit

if [ -z "$domain" ]; then
  rm -f config.json
  echo "==> Abrindo em modo desenvolvimento (servidor em http://localhost:8080)"
  exec npx electron .
fi

pubkey=""
[ -f "$root/updater.pub" ] && pubkey="$(tr -d ' \r\n' < "$root/updater.pub")"
OSTED_DOMAIN="$domain" OSTED_PUBKEY="$pubkey" node -e '
  const c = { api_url: "https://" + process.env.OSTED_DOMAIN, gateway_url: "wss://" + process.env.OSTED_DOMAIN + "/ws" };
  const base = process.env.OSTED_UPDATES_BASE || "";
  if (base.startsWith("https://") && process.env.OSTED_PUBKEY) {
    c.updates_url = base.replace(/\/+$/, "") + "/latest-linux.json";
    c.updater_pubkey = process.env.OSTED_PUBKEY;
  }
  require("fs").writeFileSync("config.json", JSON.stringify(c) + "\n");
'
if grep -q updates_url config.json; then echo "    atualizacao automatica: ligada"; else echo "    atualizacao automatica: desligada (sem updater.pub ou OSTED_UPDATES_BASE)"; fi
echo "==> Conferindo o servidor em https://$domain"
if curl -fsS --max-time 10 "https://$domain/healthz" | grep -q '"ok"'; then
  echo "    servidor respondendo."
else
  echo "AVISO: https://$domain/healthz nao respondeu. O app vai ser gerado, mas so funciona com o servidor no ar." >&2
fi

echo "==> Empacotando"
rm -rf dist
version_args=()
if [ -n "${OSTED_VERSION:-}" ]; then
  printf '%s' "$OSTED_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "ERRO: versao invalida: $OSTED_VERSION" >&2; exit 1; }
  version_args=("--config.extraMetadata.version=$OSTED_VERSION")
fi
npx electron-builder --linux deb AppImage --publish never "${version_args[@]}"

if [ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ]; then
  echo "==> Assinando os instaladores (para a atualizacao automatica)"
  for f in dist/*.deb dist/*.AppImage; do
    "$root/desktop/node_modules/.bin/tauri" signer sign "$f" >/dev/null
  done
fi
echo
echo "Pronto! Instaladores em $here/dist:"
ls -1 "$here"/dist/*.deb "$here"/dist/*.AppImage "$here"/dist/*.sig 2>/dev/null
