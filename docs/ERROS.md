# Erros: o que cada um quer dizer e como resolver

Este guia tem duas partes:

- [Mensagens que aparecem no app](#mensagens-do-app), para quem usa o Osted.
- [Códigos de erro da API](#códigos-de-erro-da-api), para quem hospeda o servidor ou escreve um cliente.

Quando reportar um problema, mande também o diagnóstico do app: clique na sua foto, abra a aba **Sobre** e use **Copiar diagnóstico**. Ele não leva mensagens, senhas nem tokens.

---

## Mensagens do app

### Entrar e conta

| Mensagem | O que aconteceu | Como resolver |
| --- | --- | --- |
| E-mail ou senha incorretos | O e-mail não existe ou a senha está errada. O servidor responde igual nos dois casos, de propósito. | Confira o e-mail. Se esqueceu a senha, peça ao dono do servidor (não há recuperação por e-mail). |
| Sua conta foi criada e está esperando o dono do Osted aprovar | Todo cadastro novo precisa ser aprovado. | Avise o dono. Ele aprova pelo aviso "contas esperando" no app. Cadastros sem resposta somem em 14 dias. |
| Digite o código de 6 dígitos do seu app autenticador | A conta tem verificação em duas etapas. | Abra o app autenticador. Sem ele, use um dos códigos de recuperação. |
| Código incorreto. Confira o app autenticador | O código venceu ou o relógio do celular está errado. | Use o código mais novo. Ative a hora automática no celular. |
| Essa senha é fácil demais de adivinhar | A senha está numa lista de senhas comuns ou contém seu nome ou e-mail. | Use uma frase longa que só você conheça. |
| Ative a verificação em duas etapas (aviso no topo, para donos) | Donos aprovam contas e criam servidores, então só a senha não basta. | Clique no aviso e ligue o 2FA em Configurações → Segurança. Depois disso, as funções de dono voltam. |
| Muitas requisições, tente de novo em instantes | Tentativas demais em pouco tempo. | Espere o tempo indicado. O login aceita 5 tentativas por minuto por conta. |
| Sem resposta do servidor. Tentando reconectar | O app não alcança o servidor. | Veja sua internet. Se só o Osted falha, o servidor pode estar fora do ar; avise quem hospeda. |
| Não encontrei o cofre de senhas do sistema (Linux) | O app guarda o login no cofre do sistema e não achou nenhum. | Instale e ative o `gnome-keyring` (ou o KWallet, no KDE) e abra o Osted de novo. |
| Não consegui acessar o cofre de senhas do sistema (Windows) | O Gerenciador de Credenciais do Windows recusou o pedido. | Reinicie o PC. Se continuar, veja se algum antivírus está bloqueando o Osted. |

### Aparelho novo e criptografia

| Mensagem | O que aconteceu | Como resolver |
| --- | --- | --- |
| Aparelho novo. Antes de abrir suas conversas, confirme que ele é seu | Toda conta tem uma identidade, e aparelho novo só entra depois de aprovado. | Abra o Osted num aparelho já conectado e aprove, conferindo se o código é igual nas duas telas. Ou use o código de recuperação. |
| Código de recuperação errado | O código digitado não abre a cópia da identidade. | Confira letra por letra. Espaços, traços e letras minúsculas não importam, e "O" vale como zero. |
| Esse código é de uma identidade antiga desta conta | A identidade foi trocada (reset) depois que esse código foi gerado. | Use o código mais novo, ou aprove por um aparelho já conectado. |
| A aprovação recebida não confere com a identidade da sua conta | O que chegou como aprovação não foi assinado pela sua identidade. | Ignore e peça de novo. Se repetir, alguém pode estar mexendo no servidor. |
| Este aparelho ainda não foi aprovado | Você tentou mandar mensagem, entrar em call ou aprovar outro aparelho antes de ser aprovado. | Termine a aprovação primeiro. |
| A identidade de fulano mudou | Essa pessoa criou uma identidade nova (perdeu os aparelhos) ou alguém está tentando se passar por ela. Até você confirmar, o app não manda mensagens para ela. | Fale com a pessoa por outro meio (ligação, pessoalmente). Se foi ela, clique "Confirmei com fulano". |
| Mensagem de antes de este aparelho entrar no canal | A mensagem foi cifrada antes deste aparelho existir. | Normal. Ela só abre nos aparelhos que já estavam lá. |
| Cópia de uma mensagem antiga enviada de novo pelo servidor | A mensagem é igual a outra que o app já abriu, ou foi assinada em uma hora muito diferente da que o servidor mostra. O servidor tentou reaproveitar uma mensagem antiga como se fosse nova. Também aparece se o relógio do PC de quem mandou estava errado em mais de um dia. | Não confie nela. Se a pessoa não mandou de novo, avise quem hospeda o servidor. Se o relógio dela estava errado, peça para acertar a hora. |
| Não foi possível abrir esta mensagem: ela não está assinada por um aparelho da pessoa | A assinatura não confere: a mensagem foi alterada ou não veio da pessoa. | Não confie no conteúdo. Se aparecer muito, avise quem hospeda o servidor. |
| Você já tinha verificado fulano (no aviso de identidade trocada) | Você tinha conferido o código dessa pessoa, e agora a identidade dela é outra. | Desconfie mais ainda. Só aceite depois de ouvir da própria pessoa que ela trocou de identidade, e confira o código novo com ela. |
| Ainda não verificada (no perfil de alguém) | Você nunca comparou o código de identidade com essa pessoa. O app confia no que o servidor mostrou na primeira vez. | Peça para ela ler o código da aba Segurança e compare com o do perfil. Se for igual, clique "O código é igual, marcar como verificada". Numa call, também dá para conferir o código da call em voz alta. |
| "identidade diferente" (etiqueta na mensagem) | Assinada por uma identidade diferente da que este PC conhecia para a pessoa. | Normal em mensagens antigas de alguém que trocou de identidade. Em mensagem nova, confira com a pessoa. |
| Um aparelho deste canal tem uma assinatura que não confere | O servidor listou um aparelho que a identidade do dono não assinou. O app se recusa a mandar a chave para ele. | Não force. Avise quem hospeda o servidor. |
| A chave de criptografia deste aparelho se perdeu | O cofre do sistema perdeu a chave desta sessão. | Saia e entre de novo. |
| Não consegui preparar a criptografia deste canal | Quem pode ler o canal mudou várias vezes seguidas enquanto você enviava. | Tente de novo em alguns segundos. |

### Calls e tela

| Mensagem | O que aconteceu | Como resolver |
| --- | --- | --- |
| Não consegui abrir a conexão da chamada com o servidor | A mídia (UDP 50000-50100 ou TCP 7881) não passa entre você e o servidor. | Tente de novo. Em Wi-Fi de empresa ou faculdade, VPN ou firewall, a call pode ser bloqueada. Quem hospeda deve conferir as portas (veja [HOSPEDAGEM.md](HOSPEDAGEM.md)). |
| Não consegui falar com o servidor de voz | O LiveKit não respondeu. | Quem hospeda: `docker compose logs livekit`. |
| Seu microfone não entrou na call | O sistema não entregou o microfone. | Veja se outro programa está usando o microfone e se o Osted tem permissão (Windows: Configurações → Privacidade → Microfone). |
| O dispositivo está sendo usado por outro programa | Câmera ou microfone presos em outro app. | Feche o outro programa. |
| O sistema não deixou o Osted usar esse dispositivo | Permissão negada no sistema. | Libere nas configurações de privacidade do sistema. |
| Este computador não consegue criptografar a call | O sistema não tem o recurso que a criptografia das calls usa. | Atualize o Osted e o sistema operacional. |
| Este aparelho ainda não foi aprovado. Aprove por outro aparelho seu para entrar em calls | Calls também exigem aparelho aprovado. | Aprove o aparelho. |
| X pessoas na call não puderam ser verificadas | Alguém na sala não provou ser quem diz ser. Essa pessoa não ouve nem vê nada seu. | Se for alguém que você conhece, peça para atualizar o app. Se não for, saia e avise quem hospeda. |
| Outra pessoa começou a compartilhar agora. Só uma tela por vez | A call tem uma vaga só de tela. | Espere a pessoa parar. |
| Essa tela já tem N pessoas assistindo | Cada tela tem um limite de espectadores, para não pesar o servidor. | Tente de novo quando alguém sair. |
| Essa pessoa parou de compartilhar a tela | Você tentou assistir uma tela que acabou. | Nada a fazer. |
| Entre no canal de voz para compartilhar a tela / para assistir | Tela e espectadores exigem estar na call. | Entre na sala primeiro. |
| O servidor de voz não liberou o compartilhamento a tempo | A vaga de tela foi pedida, mas o LiveKit demorou a liberar. | Tente de novo. |
| Você entrou nesta call por outro aparelho | A mesma conta entrou na call por outro aparelho. | Normal. |
| Você foi tirado da call | Um moderador removeu você ou suas permissões mudaram. | Fale com a moderação. |
| A call foi encerrada pelo servidor | O LiveKit reiniciou ou a sala foi fechada. | Entre de novo. |
| Sua conexão com a call caiu | A internet oscilou. | O app tenta voltar sozinho. |

### Arquivos

| Mensagem | O que aconteceu | Como resolver |
| --- | --- | --- |
| Grande demais: até 50 MB (imagens até 15 MB) | Passou do limite. | Comprima ou divida o arquivo. |
| A imagem pode ter no máximo 5 MB (avatar) | Avatar grande demais. | Use uma imagem menor. |
| Formato não suportado: use PNG, JPEG ou GIF (avatar) | O avatar aceita só esses formatos. | Converta a imagem. |
| Imagem grande demais (máximo 4096×4096) / pequena demais (mínimo 32×32) (avatar) | O servidor refaz o avatar e limita o tamanho. | Use uma imagem entre 32 e 4096 pixels de lado. |
| Você já enviou 1 GB de arquivos hoje | Limite diário por pessoa. | Espere o dia seguinte. |
| O servidor está sem espaço para arquivos agora | O servidor guarda sempre 5 GB livres no disco e parou de aceitar envios. | Quem hospeda: libere espaço no disco. |
| Este arquivo pode mexer no seu PC | Aviso do app antes de baixar um arquivo que pode executar comandos. | Só baixe se estava esperando o arquivo. Na dúvida, confirme por voz com quem mandou. |

### Atualizações

| Mensagem | O que aconteceu | Como resolver |
| --- | --- | --- |
| Não consegui checar agora | O servidor de atualizações não respondeu. | Tente mais tarde. Se o seu Osted foi compilado sem atualização automática, o botão não aparece. |
| A atualização baixada não tem a assinatura do Osted e foi descartada | O arquivo não foi assinado pela chave de quem publica o app. | Não instale nada por fora. Avise quem publica o app. |
| Não consegui instalar a atualização | Falhou a troca do arquivo (Linux `.deb` pede a senha do computador). | Baixe a versão nova pelo link de sempre e instale à mão. |
| A instalação foi cancelada | A senha do computador não foi digitada. | Clique em Atualizar de novo e digite a senha. |
| Atualize o Osted para continuar | O servidor exige recursos de segurança que esta versão não tem. | Instale a versão mais nova. |

---

## Códigos de erro da API

O formato da resposta está em [API.md](API.md#erros). A tabela segue o campo `error`.

| Código | HTTP | Significado | O que fazer |
| --- | --- | --- | --- |
| `bad_request` | 400 | Corpo ou parâmetro inválido. O `message` diz qual. | Corrija o pedido. |
| `unauthorized` | 401 | Sem token, token vencido, prova DPoP inválida ou sessão encerrada. | Renove com `/v1/auth/refresh`. Se o refresh também falhar, faça login de novo. |
| `invalid_credentials` | 401 | E-mail ou senha errados. | Confira os dados. |
| `totp_required` | 401 | Falta o código da verificação em duas etapas. | Mande `totp`. |
| `totp_invalid` | 401 | Código de 2FA errado ou já usado. | Use um código novo. |
| `forbidden` | 403 | Sem a permissão necessária, ou criar servidor sem ser dono. | Peça a permissão a quem administra o servidor. |
| `hierarchy` | 403 | O alvo tem um cargo igual ou acima do seu. | Só quem está acima pode agir. |
| `escalation` | 403 | Tentou dar uma permissão que você não tem. | Peça a quem tem. |
| `owner_2fa_required` | 403 | Um dono tentou aprovar contas ou criar servidor sem a verificação em duas etapas ligada. | Ligue o 2FA em Configurações → Segurança. |
| `pending_approval` | 403 | Conta esperando aprovação. | Um dono aprova em `/v1/admin/accounts`. |
| `reauth_failed` / `wrong_password` | 403 | Senha atual errada numa ação que pede confirmação. | Digite a senha certa. |
| `device_not_approved` | 403 | Aparelho ainda não aprovado pela identidade da conta. | Aprove (veja `/v1/e2ee/device/approval-request`) ou use o código de recuperação. |
| `not_found` | 404 | Não existe, ou existe mas você não pode ver. | Confira o ID e as permissões. |
| `no_identity` | 404/409 | A conta ainda não tem identidade. | O primeiro aparelho cria com `PUT /v1/e2ee/identity`. |
| `unavailable` | 409 | Nome de usuário em uso. | Escolha outro. |
| `refresh_race` | 409 | O mesmo refresh token foi usado duas vezes em menos de 10 s. | Use o par mais novo. |
| `device_key_set` | 409 | Esta sessão já tem outras chaves. | Saia e entre de novo. |
| `identity_exists` | 409 | A conta já tem identidade. | Aprove este aparelho por outro, ou use o código. |
| `already_approved` | 409 | O aparelho já foi aprovado. | Nada a fazer. |
| `members_changed` | 409 | Quem pode ler o canal mudou enquanto a época era criada. | Busque `/e2ee` de novo e repita. |
| `epoch_conflict` | 409 | Outro aparelho criou a mesma época ao mesmo tempo. | Busque `/e2ee` de novo e use a época dele. |
| `epoch_stale` | 409 | A mensagem foi cifrada com uma época que não é a atual. | Busque `/e2ee` de novo e cifre de novo. |
| `screen_taken` | 409 | Já tem alguém compartilhando a tela na call. | Espere. |
| `screen_full` | 409 | A tela chegou ao limite de espectadores. | Espere. |
| `not_sharing` | 409 | A pessoa parou de compartilhar. | Nada a fazer. |
| `not_in_voice` | 409 | A ação exige estar na call. | Entre na sala. |
| `totp_enabled` / `totp_disabled` | 409 | O 2FA já está ligado / desligado. | Nada a fazer. |
| `too_large` | 413 | Corpo ou arquivo grande demais. | Mande menos (6 MB por pedido, 50 MB por anexo, 5 MB por avatar). |
| `update_required` | 426 | O cliente não tem um recurso de segurança obrigatório. | Atualize o app. |
| `rate_limited` | 429 | Limite de uso. Vem com `retry_after`. | Espere esse tempo. |
| `quota` | 429 | 1 GB de anexos no dia. | Espere o dia seguinte. |
| `internal` | 500 | Erro no servidor. O detalhe fica só no log, nunca na resposta. | Quem hospeda: `docker compose logs api`. |
| `disk_full` | 507 | Menos de 5 GB livres no disco do servidor. | Libere espaço. |

### Problemas comuns de quem hospeda

| Sintoma | Causa provável | Como resolver |
| --- | --- | --- |
| A API não sobe: `OSTED_JWT_SEED is required` (ou outro segredo) | Falta o `.env`. | Rode `deploy/gen-env.sh` (ou `gen-env.ps1`). |
| `OSTED_LIVEKIT_API_SECRET must be at least 32 characters` | Segredo do LiveKit curto. | Gere um novo com o `gen-env`. |
| Todo mundo é deslogado de repente | O `OSTED_JWT_SEED` mudou (`.env` recriado). | Restaure o `.env` antigo. Para trocar a chave sem derrubar ninguém, coloque a pública antiga em `OSTED_JWT_PREV_PUBLIC`. |
| Ninguém consegue entrar depois de restaurar um backup | O `OSTED_PASSWORD_PEPPER` é outro. | Use o `.env` do mesmo servidor do backup. Sem o pepper certo, nenhuma senha confere. |
| Logins caem com "token used before issued" no log | O relógio do servidor ou do PC está errado. | Ative a sincronização de hora (`timedatectl set-ntp true`). O servidor aceita até 30 s de diferença. |
| Chat funciona, call não | Portas de mídia bloqueadas, ou `OSTED_LIVEKIT_NODE_IP` errado. | Libere TCP 7881, UDP 3478 e UDP 50000-50100 no firewall do provedor, e confira se o IP no `.env` é o IP público. |
| Ninguém consegue criar servidor | `OSTED_GUILD_CREATORS` aponta para um e-mail que não existe, ou a primeira conta criada não é a sua. | Ponha o seu e-mail em `OSTED_GUILD_CREATORS` e reinicie a API. |
| O app diz que o certificado é inválido | O Caddy não conseguiu gerar o HTTPS. | O domínio precisa apontar para o IP do servidor e as portas 80/443 precisam estar livres. Veja `docker compose logs caddy`. |
| O WebSocket nem abre (403) | A origem do app não está em `OSTED_ALLOWED_ORIGINS`. | Use o valor padrão, que já cobre os apps oficiais. |
| O WebSocket fecha com 4005 o tempo todo | O ticket venceu antes de chegar (rede lenta ou relógio errado). | Confira a hora do servidor e a latência. |
