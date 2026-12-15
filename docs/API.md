# API do servidor Osted

Referência de tudo que o servidor expõe: as rotas HTTP da API (`server/cmd/api`) e o WebSocket de tempo real (`server/cmd/gateway`). Os apps (Windows e Linux) usam só o que está aqui, então dá para escrever outro cliente a partir deste documento.

Os nomes no código seguem o Discord em alguns pontos: **guild** é um servidor do Osted (o grupo com canais), **channel** é um canal e **member** é alguém dentro de um servidor.

## Básico

- **Endereço:** em produção, `https://SEU_DOMINIO`. Em desenvolvimento, a API fica em `http://localhost:8080` e o gateway em `ws://localhost:8081/ws`.
- **Formato:** corpo e resposta em JSON (UTF-8). As exceções são o envio de arquivos e de avatar, que mandam os bytes crus.
- **IDs** são UUID (texto). **Datas** vêm em RFC 3339 (`2026-12-14T18:30:00Z`).
- **Tamanho máximo do corpo:** 6 MB (50 MB para anexos).

### Erros

Todo erro tem o mesmo formato:

```json
{ "error": "rate_limited", "message": "muitas requisições, tente de novo em instantes", "retry_after": 4.2 }
```

- `error` é um código fixo, feito para o programa ler. A lista completa, com o que fazer em cada caso, está em [ERROS.md](ERROS.md).
- `message` é um texto em português para mostrar à pessoa.
- `retry_after` (segundos) só aparece quando há limite de uso. O cabeçalho `Retry-After` vem junto.

Quando algo existe mas você não pode ver (um canal privado, o perfil de um estranho, a conta de outra pessoa), a resposta é **404**, nunca 403. Assim ninguém descobre o que existe testando IDs.

### Autenticação (tokens presos ao aparelho)

O login gera dois tokens:

- **access token**: um JWT Ed25519 que vale 10 minutos;
- **refresh token**: um valor aleatório que vale 30 dias e troca a cada uso.

Os dois ficam **presos ao aparelho** com DPoP (RFC 9449). Cada aparelho tem uma chave Ed25519 guardada no cofre de senhas do sistema, e toda requisição leva uma prova assinada com essa chave. Um token copiado para outro computador não serve para nada.

Toda rota que exige login recebe dois cabeçalhos:

```
Authorization: DPoP <access_token>
DPoP: <prova>
```

A prova é um JWT com:

- cabeçalho `{"typ": "dpop+jwt", "alg": "EdDSA", "jwk": {"kty": "OKP", "crv": "Ed25519", "x": "<chave pública>"}}`;
- corpo `{"htm": "<MÉTODO>", "htu": "<URL completa, sem query>", "iat": <agora>, "jti": "<aleatório>", "ath": "<SHA-256 base64url do access token>"}`.

Cada `jti` só pode ser usado uma vez. O `iat` pode estar até 30 segundos no futuro ou 60 no passado. No login e no refresh, a prova vai sem `ath`.

Nos apps, quem faz tudo isso é o núcleo em Rust (`desktop/core`) ou o `linux/client.cjs`. A interface nunca vê os tokens.

### Senhas

Os apps nunca mandam a senha. Eles mandam `PBKDF2-SHA256(senha, "osted-login|" + e-mail em minúsculas, 600000 iterações)`, 32 bytes em base64, com `password_v: 2`. O servidor guarda o Argon2id desse valor e recusa com `update_required` qualquer pedido sem `password_v: 2`. As regras de senha (tamanho e lista de senhas comuns) são conferidas no app, porque o servidor nunca vê a senha.

### Limites de uso

Contados no Redis. Quando estoura, a resposta é **429** `rate_limited`.

| Ação | Limite |
| --- | --- |
| Qualquer rota, por pessoa | 60 a cada 10 s |
| Qualquer rota, por IP | 300 a cada 10 s |
| Login, por IP | 10 por minuto |
| Login, por conta | 5 por minuto |
| Cadastro, por IP | 5 por hora |
| Refresh, por sessão | 10 por minuto |
| Mensagens, por pessoa em cada canal | 5 a cada 5 s |
| `@everyone`, por pessoa em cada servidor | 1 a cada 10 min |
| Época nova de criptografia, por canal | 60 por hora |
| Ticket do gateway | 10 por minuto |
| Criar servidor | 10 por dia |
| Criar convite | 20 por hora |
| Entrar por convite | 10 por hora |
| Token de voz | 20 por minuto |
| Assistir tela | 20 por minuto |
| Anexos | 30 a cada 10 min, e 1 GB por dia |
| Baixar arquivo, por IP | 600 por minuto |
| Códigos de 2FA | 10 a cada 15 min |
| Cópia de recuperação | 10 por hora |
| Pedido de aprovação de aparelho | 10 por hora |
| Nova identidade (reset) | 3 por dia |

---

## Saúde

### `GET /healthz`
Público. Responde `{"status": "ok"}` quando a API está de pé. Serve para monitoramento e para os scripts de instalação.

---

## Conta e sessão

### `POST /v1/auth/register`
Público. Cria uma conta.

```json
{ "username": "marina", "email": "marina@exemplo.com", "password": "<prehash>", "password_v": 2 }
```

- `username`: de 2 a 32 caracteres. Vale letra latina (com acento), número, `_`, `.` e `-`. Letras de outros alfabetos são recusadas, para ninguém imitar um nome com letras parecidas.
- Resposta **201**: `{"user_id": "...", "pending": true}`. `pending` diz se a conta espera aprovação de um dono (veja [Contas esperando aprovação](#contas-esperando-aprovação-só-donos)).
- Se o e-mail já existe, a resposta é a mesma de um cadastro novo, para não revelar quem tem conta.
- Erros: `bad_request` (nome, e-mail ou prehash inválido), `unavailable` (409, nome em uso), `update_required` (426, app antigo que mandaria a senha).

### `POST /v1/auth/login`
Público, mas exige a prova DPoP (sem `ath`). A chave dessa prova vira a chave da sessão.

```json
{ "email": "...", "password": "<prehash>", "password_v": 2, "device_name": "Osted Windows", "totp": "123456" }
```

- `totp` só é necessário se a conta tiver verificação em duas etapas. Aceita também um código de recuperação.
- Resposta **200**:
  ```json
  { "access_token": "...", "access_expires_at": "...", "refresh_token": "...", "refresh_expires_at": "...",
    "session_id": "...", "user_id": "..." }
  ```
- Erros: `invalid_credentials` (401, e-mail ou senha errados, mesma resposta e mesmo tempo para os dois casos), `pending_approval` (403), `totp_required` (401), `totp_invalid` (401), `update_required` (426, sem `password_v: 2`), `bad_request` (prova DPoP ausente), `rate_limited`.

### `POST /v1/auth/refresh`
Público, com prova DPoP feita **pela mesma chave** do login.

```json
{ "refresh_token": "..." }
```

Devolve um par novo, no mesmo formato do login. O refresh antigo deixa de valer.

- `refresh_race` (409): o mesmo refresh foi usado de novo nos últimos 10 segundos (duas abas, duas tentativas). Use o par mais novo que você recebeu.
- Usar de novo um refresh antigo depois de 2 minutos, ou usá-lo de outro aparelho, **revoga a sessão inteira** e responde `unauthorized`. É assim que o servidor percebe um token roubado.

### `POST /v1/auth/logout`
Encerra a sessão atual. Resposta **204**.

### `POST /v1/auth/logout-all`
Encerra todas as sessões da conta, inclusive a atual. Resposta **204**.

### `POST /v1/auth/password`
Troca a senha. As outras sessões continuam abertas; para derrubá-las, use `logout-all`.

```json
{ "current_password": "<prehash>", "current_password_v": 2, "new_password": "<prehash>", "password_v": 2 }
```

Resposta **204**. Erros: `reauth_failed` (403, senha atual errada), `bad_request`, `update_required`.

### `GET /v1/sessions`
Lista as sessões abertas da conta: `[{"id", "device_name", "created_at", "last_seen_at", "current"}]`.

### `DELETE /v1/sessions/{sessionID}`
Encerra uma sessão sua. Resposta **204**, ou `not_found` se a sessão não for sua.

### `GET /v1/users/@me`
Seu perfil completo:

```json
{ "id", "username", "avatar", "accent", "bio", "status", "email", "session_id",
  "can_create_guilds": false, "is_admin": false, "totp_enabled": false, "owner_needs_2fa": false }
```

`can_create_guilds` e `is_admin` são verdadeiros só para os donos do Osted. `owner_needs_2fa` é verdadeiro para um dono que ainda não ligou a verificação em duas etapas: enquanto isso, as funções de dono respondem `owner_2fa_required`.

### `POST /v1/gateway/ticket`
Gera um ticket de uso único, que vale 30 segundos, para abrir o WebSocket: `{"ticket": "...", "expires_in": 30}`. Veja [Tempo real](#tempo-real-websocket).

---

## Contas esperando aprovação (só donos)

Conta nova só consegue entrar depois que um dono aprova. Os donos vêm de `OSTED_GUILD_CREATORS`. Se essa variável estiver vazia, a primeira conta criada é a dona. Para quem não é dono, estas rotas respondem 404.

Os donos precisam estar com a verificação em duas etapas ligada para usar estas rotas e para criar servidores. Sem ela, a resposta é **403** `owner_2fa_required`. Assim, a senha de um dono sozinha não basta para aprovar contas nem criar servidores.

### `GET /v1/admin/accounts/pending`
`[{"id", "username", "email", "created_at"}]`. Cadastros sem resposta somem sozinhos depois de 14 dias.

### `POST /v1/admin/accounts/{userID}/approve`
Aprova. Resposta **204**.

### `DELETE /v1/admin/accounts/{userID}`
Recusa e apaga o cadastro (só contas ainda pendentes). Resposta **204**.

---

## Perfil

### `PATCH /v1/users/@me`
Muda o que é público no perfil. Mande só os campos que mudam.

```json
{ "accent": 3, "bio": "até 190 caracteres", "status": "até 60 caracteres" }
```

Devolve o perfil atualizado. Quem divide servidor com você recebe `USER_UPDATE` no gateway.

### `PUT /v1/users/@me/avatar`
Corpo = os bytes da imagem (PNG, JPEG ou GIF, até 5 MB, de 32 a 4096 pixels por lado). O servidor identifica o tipo pelos bytes, recorta, diminui e refaz a imagem como PNG, então EXIF, GPS e qualquer coisa escondida no arquivo somem. Resposta: `{"avatar": "<hash>"}`.

### `DELETE /v1/users/@me/avatar`
Tira o avatar. Resposta **204**.

### `GET /v1/avatars/{userID}/{hash}`
Público. Devolve o PNG. O endereço muda quando o avatar muda, então pode ficar em cache para sempre.

### `GET /v1/users/{userID}`
O perfil público de alguém. Só funciona para você mesmo ou para quem divide um servidor com você. Para os outros, 404.

---

## Verificação em duas etapas (TOTP)

### `POST /v1/users/@me/2fa/setup`
Gera um segredo novo para ler no app autenticador: `{"secret": "ABCD EFGH ...", "uri": "otpauth://totp/..."}`. Só passa a valer depois do `enable`. Erro `totp_enabled` (409) se já estiver ligado.

### `POST /v1/users/@me/2fa/enable`
```json
{ "password": "<prehash>", "password_v": 2, "code": "123456" }
```
Liga e devolve `{"recovery_codes": ["...", ...]}`. Esses códigos aparecem uma vez só, e cada um serve uma vez no lugar do código do app. Erros: `wrong_password`, `totp_invalid`, `bad_request` (o segredo expirou: comece de novo pelo `setup`).

### `POST /v1/users/@me/2fa/disable`
Mesmo corpo do `enable`. Desliga. Resposta **204**. Erro `totp_disabled` (409) se já estava desligado.

---

## Criptografia de ponta a ponta

O servidor guarda e repassa só dados cifrados e assinados. As regras ficam nos apps (`desktop/src/msgcrypto.ts`, `identity.ts` e `e2ee.ts`). O servidor confere as assinaturas que guarda só para não encher o banco de lixo. Os apps conferem tudo de novo e não confiam no servidor.

Resumo do modelo:

- Cada conta tem uma **identidade**: uma chave ECDSA P-256. A parte privada fica só nos aparelhos da pessoa, mais uma cópia cifrada com o **código de recuperação**.
- Cada sessão (aparelho) tem uma chave ECDH P-256, usada para receber chaves de canal, e uma chave ECDSA, usada para assinar mensagens e chaves de call.
- A identidade assina cada aparelho. Essa assinatura é o **cert**, feito sobre `osted device v1|user_id|session_id|public_key|sign_key|cert_at`. Aparelho sem cert não recebe chaves, não manda mensagem e não entra em call.
- Chaves em base64. Chaves públicas no formato bruto não comprimido (65 bytes). Assinaturas no formato do WebCrypto (r‖s, 64 bytes).

### `PUT /v1/e2ee/device`
Registra as chaves desta sessão. Pode ser chamada de novo com as mesmas chaves; com chaves diferentes, dá erro.

```json
{ "public_key": "<ECDH>", "sign_key": "<ECDSA>", "cert": "<opcional>", "cert_at": 1765740000 }
```

`cert` só vai quando o aparelho já tem a identidade (primeiro aparelho da conta, ou depois de usar o código de recuperação). Resposta **204**. Erros: `device_key_set` (409), `update_required` (426, sem `sign_key`), `bad_request` (chave ou assinatura inválida), `no_identity` (409, mandou cert mas a conta não tem identidade).

### `GET /v1/e2ee/identity`
A identidade da sua conta: `{"public_key", "created_at"}`, ou **404** `no_identity`.

### `PUT /v1/e2ee/identity`
Cria a identidade da conta. Só funciona uma vez, no primeiro aparelho.

```json
{ "public_key": "...", "recovery_blob": "...", "recovery_salt": "...", "cert": "<cert deste aparelho>", "cert_at": 1765740000 }
```

`recovery_blob` é a chave privada da identidade cifrada com AES-GCM, usando uma chave derivada do código de recuperação (PBKDF2, 600 mil iterações). Resposta **201**. Erro `identity_exists` (409).

### `GET /v1/e2ee/identity/recovery`
Devolve `{"recovery_blob", "recovery_salt"}`. Sem o código, isso não serve para nada.

### `PUT /v1/e2ee/identity/recovery`
Troca o código de recuperação. Exige um aparelho aprovado e a assinatura da identidade sobre `osted recovery v1|user_id|recovery_blob|recovery_salt`, para que um login roubado não consiga estragar a recuperação.

```json
{ "recovery_blob": "...", "recovery_salt": "...", "sig": "..." }
```

### `POST /v1/e2ee/identity/reset`
Cria uma identidade nova para quem perdeu todos os aparelhos e o código. Exige a senha (e o código do 2FA, se estiver ligado).

```json
{ "public_key": "...", "recovery_blob": "...", "recovery_salt": "...", "cert": "...", "cert_at": 0,
  "password": "<prehash>", "password_v": 2, "totp": "123456" }
```

Efeitos: os outros aparelhos da conta são desconectados, e quem divide servidor com você recebe `IDENTITY_CHANGED`. Os apps deles mostram um aviso e só voltam a mandar mensagens para você depois que a pessoa confirma. Limite de 3 por dia.

### `GET /v1/users/{userID}/identity`
A chave de identidade de alguém com quem você divide servidor: `{"user_id", "public_key"}`.

### `GET /v1/e2ee/devices`
Os aparelhos conectados da sua conta:

```json
[{ "session_id", "device_name", "created_at", "public_key", "sign_key", "cert", "cert_at", "approved": true, "current": false }]
```

### `POST /v1/e2ee/device/approval-request`
Um aparelho novo pede aprovação. Os outros aparelhos da conta recebem `DEVICE_APPROVAL_REQUEST` com as chaves dele e mostram um código de 6 dígitos, calculado dessas chaves. O mesmo código aparece na tela do aparelho novo. Resposta **202**. Erro `already_approved` (409).

### `POST /v1/e2ee/devices/{sessionID}/approve`
Um aparelho já aprovado aprova outro da mesma conta.

```json
{ "cert": "<assinado pela identidade>", "cert_at": 0, "wrapped": "<identidade cifrada para o aparelho novo>" }
```

`wrapped` é a chave privada da identidade cifrada com ECDH entre os dois aparelhos, mais HKDF (`osted identity wrap v1|user_id|session_id`) e AES-GCM. O aparelho novo recebe `DEVICE_APPROVED`. Erros: `device_not_approved` (403, quem aprova também está esperando), `not_found` (aparelho de outra conta), `already_approved`, `bad_request` (cert não confere com a identidade).

### `GET /v1/e2ee/device/approval`
O aparelho aprovado busca `{"wrapped", "approver"}`. `approver` é o aparelho que aprovou, com o cert dele. O app confere esse cert e confere se a chave aberta corresponde à identidade antes de aceitar. **404** enquanto ninguém aprovou.

### `DELETE /v1/e2ee/device/approval`
Apaga a cópia depois de usada. Resposta **204**.

### `GET /v1/channels/{channelID}/e2ee`
Quem pode ler o canal e as chaves deste aparelho. Exige `VIEW_CHANNEL`.

```json
{
  "devices": [{ "session_id", "user_id", "public_key", "sign_key", "cert", "cert_at", "identity" }],
  "members_hash": "<base64>",
  "latest": { "epoch": 7, "creator_key": "...", "members_hash": "..." },
  "keys": [{ "epoch": 7, "creator_key": "...", "creator": { ...aparelho que criou... }, "wrapped": "..." }]
}
```

`members_hash` é o SHA-256 das linhas `session:public_key:sign_key:cert_at:cert:identity\n` de cada aparelho, ordenadas pela sessão. Se for diferente do `members_hash` da última época, quem pode ler mudou, e quem mandar a próxima mensagem precisa criar uma época nova. `creator` é o aparelho que criou a época, com o cert dele. O app confere esse cert antes de usar a chave.

### `POST /v1/channels/{channelID}/e2ee/epochs`
Cria uma época nova: uma chave AES aleatória, cifrada separadamente para **cada aparelho aprovado** que pode ler o canal agora. Exige `SEND_MESSAGES` e um aparelho aprovado.

```json
{ "epoch": 8, "members_hash": "<o que veio no GET>", "keys": [{ "session_id": "...", "wrapped": "..." }] }
```

Cada `wrapped` usa ECDH (seu aparelho × aparelho destino), HKDF (`osted message key wrap v1|canal|época|sessão destino`) e AES-GCM (AAD `osted epoch v1|canal|época|sessão destino`). Resposta **201** `{"epoch": 8}`. Erros (409, e a solução é buscar o estado de novo e repetir): `members_changed` e `epoch_conflict`.

---

## Servidores

### `POST /v1/guilds`
Só donos do Osted, com a verificação em duas etapas ligada. `{"name": "1 a 100 caracteres"}`. Cria o servidor com o cargo `@everyone` e uma categoria "Canais" com o canal de texto `geral` e a sala de voz `Voz`. Resposta **201** `{"id", "name"}`. Erros: `forbidden` para quem não é dono, `owner_2fa_required` para dono sem 2FA.

### `GET /v1/guilds`
Os servidores em que você está: `[{"id", "name", "owner_id"}]`.

### `GET /v1/guilds/{guildID}`
Detalhes para montar a tela:

```json
{ "id", "name", "owner_id", "permissions": <suas permissões no servidor>,
  "channels": [{ "id", "parent_id", "kind", "name", "position", "permissions": <suas permissões nele> }],
  "roles": [...], "my_top_position": 0, "permission_names": { "VIEW_CHANNEL": 1, ... } }
```

`kind`: `0` categoria, `1` texto, `2` voz. Canais que você não pode ver nem aparecem.

### `DELETE /v1/guilds/{guildID}`
Só o dono do servidor. Apaga tudo. Resposta **204**.

### `GET /v1/guilds/{guildID}/members`
`[{"id", "username", "avatar", "accent", "status", "timeout_until", "roles": [ids]}]`.

### `GET /v1/guilds/{guildID}/voice-states`
Quem está em cada sala de voz que você pode ver: `{ "<channelID>": [pessoas] }`. Salas vazias ficam de fora.

### `DELETE /v1/guilds/{guildID}/members/@me`
Sair do servidor. O dono não pode sair; precisa excluir o servidor.

### `POST /v1/guilds/{guildID}/members/{userID}/kick`
Exige `KICK_MEMBERS`. Corpo opcional `{"reason": "até 512 caracteres"}`. A pessoa sai na hora: o gateway tira o acesso aos canais e o servidor de voz derruba a call.

### `POST /v1/guilds/{guildID}/members/{userID}/ban`
Exige `BAN_MEMBERS`. Como o kick, mas a pessoa não volta nem com convite.

### `DELETE /v1/guilds/{guildID}/bans/{userID}`
Exige `BAN_MEMBERS`. Tira o banimento.

### `POST /v1/guilds/{guildID}/members/{userID}/timeout`
Exige `MODERATE_MEMBERS`. `{"seconds": 600, "reason": "..."}`, de 0 (tira o castigo) até 28 dias. Durante o castigo, a pessoa lê mas não fala.

Em kick, ban e timeout, você só age sobre quem tem o cargo mais alto **abaixo** do seu. Erro `hierarchy` (403).

### `GET /v1/guilds/{guildID}/audit-log?before=<id>`
Exige `VIEW_AUDIT_LOG`. As últimas 50 ações de moderação: `[{"id", "ts", "actor_id", "actor_name", "action", "target_kind", "target_id", "reason", "data"}]`. Para ver mais antigas, passe o menor `id` recebido em `before`. O log é encadeado por SHA-256 e não pode ser editado (confira com `auditverify`).

---

## Cargos

Todas exigem `MANAGE_ROLES`. Você só mexe em cargos abaixo do seu cargo mais alto e só concede permissões que você mesmo tem. Os erros são `hierarchy` e `escalation`.

### `POST /v1/guilds/{guildID}/roles`
`{"name": "...", "permissions": 1234}`. Resposta **201** `{"id"}`. No máximo 250 cargos.

### `PATCH /v1/guilds/{guildID}/roles/{roleID}`
`{"name": "...", "permissions": 1234}`, só o que mudar.

### `DELETE /v1/guilds/{guildID}/roles/{roleID}`
Não funciona no `@everyone`.

### `PUT /v1/guilds/{guildID}/members/{userID}/roles/{roleID}`
Dá o cargo à pessoa.

### `DELETE /v1/guilds/{guildID}/members/{userID}/roles/{roleID}`
Tira o cargo.

---

## Canais

### `POST /v1/guilds/{guildID}/channels`
Exige `MANAGE_CHANNELS`. `{"name": "...", "kind": 1, "parent_id": "<categoria, opcional>"}`. Categoria não pode ficar dentro de outra. No máximo 500 canais. Resposta **201** `{"id"}`.

### `DELETE /v1/channels/{channelID}`
Exige `MANAGE_CHANNELS`.

### `PUT /v1/channels/{channelID}/overwrites/{kind}/{targetID}`
Exige `MANAGE_ROLES`. Muda as permissões de um cargo (`kind` = `role`) ou de uma pessoa (`kind` = `member`) só neste canal: `{"allow": <bits>, "deny": <bits>}`. O mesmo bit não pode estar nos dois. Se o canal seguia a categoria, ele passa a ter as próprias regras, copiadas da categoria antes da mudança.

### `DELETE /v1/channels/{channelID}/overwrites/{kind}/{targetID}`
Tira essa regra.

---

## Convites

### `POST /v1/guilds/{guildID}/invites`
Exige `CREATE_INVITE`. `{"max_uses": 0, "ttl_hours": 24}`. `max_uses` vai de 0 (sem limite) a 1000. `ttl_hours` vai de 1 a 168; se ficar de fora, vale 24. Resposta **201** `{"code", "expires_at", "max_uses"}`.

### `POST /v1/invites/{code}`
Entra no servidor. Resposta `{"guild_id"}`. Convite vencido, esgotado ou inexistente, ou pessoa banida: **404**.

---

## Mensagens

O conteúdo de toda mensagem é cifrado no app. O servidor guarda só o texto cifrado (`content`, base64) e o número da época.

Por dentro, cada mensagem é um JSON `{"v": 2, "b": "<corpo>", "s": "<assinatura>"}`. O corpo é `{"a": autor, "t": texto, "f": [arquivos], "d": <aparelho com cert>, "n": id aleatório, "ts": hora do envio em ms, pelo relógio do servidor}`, e a assinatura é do aparelho, sobre `osted message v2|canal|época|corpo`. Antes de cifrar, o JSON é completado com espaços até 1, 2, 4, 8, 16 ou 32 KB, para o servidor não saber o tamanho real. Tudo isso é cifrado com AES-GCM, usando a chave da época e o AAD `osted message v1|canal|época`.

O app esconde como cópia uma mensagem cujo `n` ele já viu em outra mensagem do canal, ou cujo `ts` fica a mais de 5 minutos do `created_at` dado pelo servidor. Os `n` já vistos ficam guardados no PC (os 2000 mais recentes de cada canal). O `ts` usa a diferença entre o relógio do PC e o do servidor, que o app aprende pelo cabeçalho `Date` das respostas, então um PC com o relógio errado não atrapalha.

### `GET /v1/channels/{channelID}/messages?before=<id>&limit=50`
Exige `VIEW_CHANNEL`. Mais novas primeiro, até 100 por vez.

```json
[{ "id", "channel_id", "author_id", "author_name", "author_avatar", "author_accent",
   "content": "<cifrado>", "epoch": 7, "mention_everyone": false, "mentions": [ids],
   "created_at", "edited_at", "attachments": [{ "id", "kind", "mime", "name", "size", "width", "height", "url" }] }]
```

### `POST /v1/channels/{channelID}/messages`
Exige `SEND_MESSAGES` e um aparelho aprovado.

```json
{ "content": "<cifrado>", "epoch": 7, "mentions": ["<userID>"], "mention_everyone": false,
  "nonce": "<opcional>", "attachments": ["<id do anexo>"] }
```

- `mentions` fica fora da cifra para o servidor poder avisar quem foi marcado. No máximo 20.
- `mention_everyone` exige `MENTION_EVERYONE` e tem espera de 10 minutos.
- Resposta **201** com a mensagem. Todo mundo que lê o canal recebe `MESSAGE_CREATE`.
- Erros: `epoch_stale` (409, a época mudou: busque o estado e cifre de novo), `device_not_approved`, `update_required`, `bad_request`.

### `PATCH /v1/channels/{channelID}/messages/{messageID}`
Só o autor. `{"content": "<cifrado>", "epoch": 7}`. Dispara `MESSAGE_UPDATE`.

### `DELETE /v1/channels/{channelID}/messages/{messageID}`
O autor apaga a própria mensagem. Apagar a de outra pessoa exige `MANAGE_MESSAGES`, e a ação fica no log de auditoria. Os anexos são apagados do disco. Dispara `MESSAGE_DELETE`.

---

## Arquivos

Os arquivos também são cifrados no app antes do envio, cada um com a própria chave, que vai dentro da mensagem cifrada.

### `POST /v1/channels/{channelID}/attachments?name=<nome>`
Exige `ATTACH_FILES`. Corpo = os bytes do arquivo **já cifrado** pelo app (até 50 MB). Antes de cifrar, o app completa o arquivo com zeros até um tamanho arredondado (no máximo cerca de 12% a mais), e o tamanho real vai dentro da mensagem. O servidor não abre nem confere o conteúdo, e o `name` é ignorado: tudo fica guardado como `arquivo-criptografado`. O nome real, o tipo e a chave vão dentro da mensagem cifrada. O envio passa por uma quarentena até chegar inteiro, e o anexo tem 1 hora para ser usado numa mensagem. Resposta **201** `{"id", "kind", "mime", "name", "size", "url"}`.

Erros: `too_large` (413), `quota` (429, passou de 1 GB no dia), `disk_full` (507, o servidor guarda sempre 5 GB livres no disco).

### `GET /v1/files/{fileID}/{nome}?e=<validade>&s=<assinatura>`
Público, mas o link é assinado e vale de 1 a 2 dias. Só quem lê o canal recebe esse link. O arquivo sai com `nosniff`, tipo fixo e CSP `sandbox`. Link vencido ou alterado: **404**.

---

## Voz e compartilhamento de tela

As calls passam pelo LiveKit (SFU). O servidor de voz só repassa mídia cifrada: cada app cifra o próprio áudio e vídeo e troca as chaves com os outros pelo data channel, assinadas pelo aparelho (veja `desktop/src/e2ee.ts`).

### `POST /v1/channels/{channelID}/voice`
Exige `CONNECT` e um aparelho aprovado. Corpo `{"e2ee": 2}`; app sem essa versão de criptografia recebe `update_required`. Resposta:

```json
{ "url": "wss://...", "token": "<token do LiveKit>", "identity": "<user>.<sessão>", "room": "...",
  "can_speak": true, "can_stream": true }
```

O token vale para essa sala só. Microfone exige `SPEAK`, câmera e tela exigem `STREAM`.

### `PUT /v1/channels/{channelID}/voice/screen`
Exige `STREAM`. Pega (ou renova) a vaga de tela da call. Só uma pessoa compartilha por vez. Resposta `{"renew_seconds": 20}`: chame de novo antes disso, senão a vaga se libera. Erros: `not_in_voice`, `screen_taken` (409).

### `DELETE /v1/channels/{channelID}/voice/screen`
Devolve a vaga.

### `PUT /v1/channels/{channelID}/voice/watch/{identity}`
Pede um lugar para assistir a tela de alguém (`identity` é a do LiveKit). Cada tela tem um limite de espectadores, para não pesar o servidor. Resposta `{"watchers", "limit"}`; renove como a vaga de tela. Erros: `not_in_voice`, `not_sharing`, `screen_full` (409).

### `DELETE /v1/channels/{channelID}/voice/watch/{identity}`
Para de assistir.

---

## Tempo real (WebSocket)

Endereço: `wss://SEU_DOMINIO/ws` (em desenvolvimento, `ws://localhost:8081/ws`). O `Origin` precisa estar em `OSTED_ALLOWED_ORIGINS`.

Toda mensagem é `{"op": "...", "d": {...}}`.

1. Peça um ticket em `POST /v1/gateway/ticket`.
2. Abra o socket e, em até 5 segundos, mande `{"op": "identify", "d": {"ticket": "..."}}`.
3. O servidor responde `READY` com `{"user_id", "session_id", "channels": [...], "reauth_in": 900}`. Os tokens nunca passam pelo socket.
4. Antes de `reauth_in` acabar, peça outro ticket e mande `{"op": "reauth", "d": {"ticket": "..."}}`. A resposta é `REAUTH_OK`.
5. `{"op": "heartbeat"}` é respondido com `HEARTBEAT_ACK`. Qualquer outra coisa mandada pelo cliente fecha a conexão: toda escrita passa pela API.

Os canais que você recebe são calculados pelo servidor e recalculados quando suas permissões mudam.

### Eventos recebidos

| op | Quando | d |
| --- | --- | --- |
| `MESSAGE_CREATE` | mensagem nova num canal que você lê | a mensagem, mais `guild_id` |
| `MESSAGE_UPDATE` | mensagem editada | a mensagem |
| `MESSAGE_DELETE` | mensagem apagada | `{"id", "channel_id"}` |
| `GUILD_UPDATE` | canais, cargos ou permissões mudaram | `{"guild_id"}` (busque o servidor de novo) |
| `GUILD_DELETE` | servidor apagado, ou você saiu ou foi tirado | `{"guild_id"}` |
| `GUILD_MEMBERS_UPDATE` | alguém entrou ou saiu | `{"guild_id", "user_id"}` |
| `USER_UPDATE` | alguém mudou o perfil | o perfil |
| `IDENTITY_CHANGED` | alguém criou uma identidade nova | `{"user_id"}` |
| `DEVICE_APPROVAL_REQUEST` | um aparelho seu novo pede aprovação | `{"session_id", "device_name", "public_key", "sign_key"}` |
| `DEVICE_APPROVED` | este aparelho foi aprovado | `{"session_id"}` |

### Códigos de fechamento

| Código | Motivo | O que o app faz |
| --- | --- | --- |
| 4001 | sessão encerrada (logout, senha trocada, token roubado) | volta para o login |
| 4002 | frame inválido | reconecta |
| 4003 | o `reauth` não chegou a tempo | pede ticket e reconecta |
| 4004 | mandou frames demais (mais de 120 por minuto) | espera e reconecta |
| 4005 | ticket inválido, usado ou vencido | pede outro ticket |
| 4006 | conexões demais para a mesma pessoa (máximo 5) | fecha alguma aba ou aparelho |
| 4007 | cliente lento demais para receber os eventos | reconecta |

---

## Permissões

Um número com um bit por permissão. As permissões são resolvidas assim: servidor → categoria → canal, depois cargo e por fim a pessoa. O cálculo acontece sempre no servidor.

| Bit | Nome | O que libera |
| --- | --- | --- |
| 1 | `VIEW_CHANNEL` | ver o canal e ler mensagens |
| 2 | `SEND_MESSAGES` | mandar mensagens |
| 4 | `ATTACH_FILES` | mandar arquivos |
| 8 | `MENTION_EVERYONE` | usar `@everyone` |
| 16 | `MANAGE_MESSAGES` | apagar mensagens dos outros |
| 32 | `CONNECT` | entrar em salas de voz |
| 64 | `SPEAK` | falar nas salas |
| 128 | `STREAM` | câmera e compartilhamento de tela |
| 256 | `CREATE_INVITE` | criar convites |
| 512 | `MANAGE_CHANNELS` | criar e apagar canais |
| 1024 | `MANAGE_ROLES` | cargos e permissões por canal |
| 2048 | `KICK_MEMBERS` | expulsar |
| 4096 | `BAN_MEMBERS` | banir |
| 8192 | `MODERATE_MEMBERS` | castigo (timeout) |
| 16384 | `VIEW_AUDIT_LOG` | ver o log de auditoria |
| 32768 | `MANAGE_GUILD` | mudar o servidor |
| 65536 | `ADMINISTRATOR` | tudo, menos apagar o servidor |

Um servidor novo dá ao `@everyone`: `VIEW_CHANNEL`, `SEND_MESSAGES`, `ATTACH_FILES`, `CONNECT`, `SPEAK`, `STREAM` e `CREATE_INVITE`.
