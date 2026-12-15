# Como hospedar o seu Osted

Cada Osted é independente: você sobe o servidor, gera os apps apontando para ele e manda o instalador para os amigos. Não existe um servidor central, e este projeto não coleta nada de ninguém.

## O que você precisa

- Uma VPS com **Ubuntu 22.04 ou 24.04**, 2 GB de RAM e 2 vCPUs. Para um grupo de amigos sobra.
- Um **domínio** apontando para o IP da VPS. Um subdomínio grátis do [DuckDNS](https://www.duckdns.org) serve.
- Portas liberadas no firewall do provedor (painel da hospedagem):

| Porta | Para quê |
| --- | --- |
| TCP 80 e 443, UDP 443 | HTTPS (o certificado é gerado sozinho pelo Caddy) |
| TCP 7881 | voz e tela por TCP, quando UDP está bloqueado |
| UDP 3478 | TURN, para redes mais fechadas |
| UDP 50000-50100 | mídia das calls |

## Instalação com o script (VPS só para o Osted)

1. **Domínio:** aponte `osted.seudominio.com` (ou `seunome.duckdns.org`) para o IP da VPS.
2. **Mande o projeto para a VPS:**
   ```bash
   git clone https://github.com/luccasf18/Osted-Open-Source.git /opt/osted
   ```
3. **Rode o instalador:**
   ```bash
   cd /opt/osted/deploy
   sudo bash setup-vps.sh osted.seudominio.com
   ```
   O script:
   - para sem mudar nada se as portas 80 ou 443 já estiverem em uso (outro site na mesma VPS);
   - instala o Docker pelos repositórios do Ubuntu;
   - adiciona as regras de firewall do Osted sem ligar, zerar ou apagar regras que já existem;
   - gera os segredos em `deploy/.env`;
   - sobe tudo com HTTPS;
   - agenda um backup diário do banco às 03:30, guardando 7 dias.
4. **Crie a sua conta logo em seguida** (passo 5 abaixo). Com `OSTED_GUILD_CREATORS` vazio, **a primeira conta criada vira a dona**: cria servidores e aprova quem se cadastrar. Se alguém criar conta antes de você, apague o banco e comece de novo, ou ponha o seu e-mail em `OSTED_GUILD_CREATORS` no `.env` e rode `docker compose --profile prod up -d`.
5. **Gere os apps** (veja [Apps](#apps)) e crie sua conta por eles.
6. **Ligue a verificação em duas etapas** na sua conta (Configurações → Segurança). Sem ela, o Osted não deixa o dono aprovar contas nem criar servidores.

## VPS que já tem outros sites

Se outro servidor web (nginx, Apache, Traefik ou um painel) já usa as portas 80 e 443, o Osted entra atrás dele:

1. Gere os segredos: `cd deploy && sh gen-env.sh`.
2. No `.env`, ajuste:
   ```
   OSTED_DOMAIN=osted.seudominio.com
   OSTED_PUBLIC_API_URL=https://osted.seudominio.com
   OSTED_LIVEKIT_PUBLIC_URL=wss://osted.seudominio.com
   OSTED_LIVEKIT_NODE_IP=<IP público da VPS>
   OSTED_TRUST_PROXY=1
   ```
3. Suba **sem** o Caddy: `docker compose up -d --build`. A API fica em `127.0.0.1:8080`, o gateway em `127.0.0.1:8081` e o LiveKit em `127.0.0.1:7880`.
4. No seu servidor web, crie o site `osted.seudominio.com` com HTTPS e estas rotas, as mesmas do `deploy/Caddyfile`:

| Caminho | Vai para |
| --- | --- |
| `/v1/*` e `/healthz` | `http://127.0.0.1:8080` (limite de corpo 51 MB) |
| `/ws` | `http://127.0.0.1:8081` (WebSocket) |
| `/rtc` e `/rtc/*` | `http://127.0.0.1:7880` (WebSocket) |

   O proxy precisa repassar o IP real no cabeçalho `X-Forwarded-For`, que a API só lê com `OSTED_TRUST_PROXY=1`. **Não** exponha o resto do LiveKit: a API de administração dele precisa ficar interna.
5. Libere no firewall as portas de mídia (TCP 7881, UDP 3478 e UDP 50000-50100).

## Configuração (`deploy/.env`)

O `gen-env` (ou o `setup-vps.sh`, que chama ele) cria tudo com valores aleatórios. Nunca coloque o `.env` no git.

Nenhum desses valores vem de fora. Postgres, Valkey e LiveKit rodam como containers na sua VPS, pelo `docker-compose.yml`. Não precisa criar conta no LiveKit Cloud nem em nenhum outro serviço: a chave e o segredo do LiveKit são só uma senha combinada entre a API e o seu LiveKit, e o `gen-env` sorteia os dois. O mesmo vale para as senhas do banco e as chaves de token. De fora você só precisa da VPS e do domínio.

| Variável | Para quê |
| --- | --- |
| `OSTED_DOMAIN` | o domínio do HTTPS. |
| `OSTED_PUBLIC_API_URL` | o endereço público da API (`https://domínio`). Entra na conferência do DPoP: se estiver errado, todo pedido dá `unauthorized`. |
| `OSTED_LIVEKIT_PUBLIC_URL` | o endereço que os apps usam para a call (`wss://domínio`). |
| `OSTED_LIVEKIT_NODE_IP` | o IP público da VPS, anunciado para a mídia. |
| `OSTED_TRUST_PROXY` | `1` quando há um proxy na frente (Caddy ou o seu). |
| `OSTED_GUILD_CREATORS` | e-mails dos donos, separados por vírgula. `@dominio.com` vale para um domínio inteiro. Vazio: a primeira conta é a dona. |
| `OSTED_DB_OWNER_PASSWORD`, `OSTED_DB_APP_PASSWORD` | senhas do Postgres. As migrações usam o papel dono; a API usa um papel limitado. |
| `OSTED_REDIS_PASSWORD` | senha do Valkey (Redis). |
| `OSTED_JWT_SEED` | chave que assina os tokens. Se mudar, todos são deslogados. |
| `OSTED_JWT_PREV_PUBLIC` | opcional: a chave pública anterior, para trocar o `OSTED_JWT_SEED` sem derrubar ninguém. |
| `OSTED_PASSWORD_PEPPER` | entra no hash das senhas. **Se perder, ninguém mais consegue entrar.** |
| `OSTED_IP_HASH_KEY` | o servidor guarda só um hash dos IPs, feito com esta chave. |
| `OSTED_LIVEKIT_API_KEY`, `OSTED_LIVEKIT_API_SECRET` | ligam a API ao LiveKit. |

Guarde uma cópia do `.env` fora da VPS, num lugar seguro.

## Apps

O endereço do servidor fica gravado dentro do app. Um app gerado para o seu domínio só conversa com ele, e a CSP do app bloqueia qualquer outro endereço.

**Pelo GitHub Actions (recomendado):** no seu fork, abra **Actions → Instaladores → Run workflow** e informe o domínio. No fim, os instaladores ficam na página da execução, em **Artifacts**:

- `Osted-windows`: `.exe` e `.msi`;
- `Osted-linux`: `.deb` (Ubuntu, Mint, Debian, Pop!_OS) e `.AppImage` (qualquer distro).

Eles ficam lá por 2 dias, porque o plano grátis do GitHub tem pouco espaço para artifacts. Com a atualização automática ligada, são apagados logo depois de publicados, já que passam a ficar no repositório de downloads.

**No seu computador:**

- Windows: `powershell -ExecutionPolicy Bypass -File desktop/build-release.ps1 -Domain osted.seudominio.com`. Precisa de Node 20+, Rust e Microsoft C++ Build Tools. Com o Controle Inteligente de Aplicativos do Windows ligado, a compilação local é bloqueada; use o GitHub Actions.
- Linux: `bash linux/build.sh osted.seudominio.com`.

Os instaladores não têm assinatura de código, que é paga. Por isso o Windows mostra o aviso do SmartScreen na primeira vez. Para conferir que ninguém trocou o arquivo, compare o SHA-256 com o que aparece no log do Actions.

**Conferir de onde veio um instalador.** Se o seu fork for público, cada instalador gerado pelo Actions ganha uma attestation: um registro assinado que diz de qual repositório, commit e workflow ele saiu. Qualquer pessoa com o [GitHub CLI](https://cli.github.com) confere assim:

```
gh attestation verify Osted_0.3.20_x64-setup.exe --repo seu-usuario/seu-fork
```

Se aparecer `Verification succeeded`, o arquivo é exatamente o que o workflow gerou a partir do código público daquele repositório, e dá para ver o commit no resultado. Em repositório privado o GitHub só oferece isso em plano pago, então o passo é pulado.

## Atualização automática (opcional)

Vem **desligada**. Sem ela, o botão "Checar atualizações" não aparece, e cada versão nova é instalada à mão. Para ligar:

1. Crie um repositório **público** só para os instaladores (por exemplo `osted-downloads`), com um README.
2. Crie um token *fine-grained* com acesso só a esse repositório, permissão **Contents: Read and write**.
3. Gere a chave de assinatura: `powershell -ExecutionPolicy Bypass -File desktop/gerar-chave-atualizacao.ps1`. Ela cria o `updater.pub` na raiz e guarda a chave privada em `%USERPROFILE%\.osted\updater.key`. Não perca esse arquivo: sem ele, os apps deixam de aceitar atualizações.
4. No seu fork, em **Settings → Secrets and variables → Actions**, crie os secrets `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` (se usou senha) e `OSTED_DOWNLOADS_TOKEN`. Se o repositório não se chamar `osted-downloads`, crie a variável `OSTED_DOWNLOADS_REPO` com `usuario/nome`.
5. Faça commit do `updater.pub` e rode o workflow.

O app só instala arquivos assinados por essa chave e só procura atualização quando a pessoa clica no botão.

## Manutenção

- **Ver os logs:** `cd deploy && docker compose logs -f api` (ou `gateway`, `livekit`, `caddy`).
- **Atualizar o servidor:** `git pull` e depois `docker compose --profile prod up -d --build`. As migrações do banco rodam sozinhas antes da API subir.
- **Backup:** o script cria `/var/backups/osted/osted-AAAA-MM-DD.dump`. Para restaurar: `docker compose exec -T postgres pg_restore -U osted_owner -d osted --clean < arquivo.dump`. Os anexos ficam no volume Docker `uploads`, que fica fora desse backup.
- **Conferir o log de auditoria:** `docker compose run --rm auditverify`. Ele avisa se alguém mexeu no histórico de moderação, mesmo direto no banco.
- **Hora certa:** tokens e provas dependem do relógio. Mantenha `timedatectl set-ntp true` ligado.
- **Sistema em dia:** ative as atualizações de segurança do Ubuntu (`sudo apt install unattended-upgrades`).

## Desenvolvimento local

- **Com Docker:** `cd deploy && sh gen-env.sh && docker compose up -d --build`. Depois, `cd desktop && npm install && npm run tauri dev`.
- **No Windows, sem Docker:** `powershell -ExecutionPolicy Bypass -File dev.ps1`. Ele baixa versões portáteis do PostgreSQL, do Redis e do LiveKit para `.local\`, confere o SHA-256 de cada download e sobe tudo só em `127.0.0.1`. Para desligar: `dev-stop.ps1`. Para apagar o banco local: `reset-db.ps1`.
- **App de Linux apontando para o servidor local:** `bash linux/build.sh` (sem domínio).
