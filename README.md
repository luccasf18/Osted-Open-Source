# Osted

Chat, voz e compartilhamento de tela para grupos de amigos, num servidor que é seu. As mensagens, os arquivos e as calls são cifrados de ponta a ponta: quem hospeda o servidor guarda e repassa só dados que não consegue abrir.

O Osted nasceu para um grupo pequeno que queria algo parecido com o Discord, mas sem depender de uma empresa, sem anúncios e sem telemetria. Ele roda numa VPS barata e não manda nada para fora dela.

> **Não é para vender.** O Osted usa a licença [PolyForm Noncommercial 1.0.0](LICENSE). Você pode usar, estudar, modificar, hospedar para o seu grupo e redistribuir. Não pode vender o Osted, cobrar pelo acesso a ele nem usá-lo num produto ou serviço pago. Por isso ele é "código aberto" no sentido de código disponível, e não "open source" no sentido da OSI.

## O que ele faz

- **Servidores, canais de texto e salas de voz**, com cargos, permissões por canal, convites, expulsão, banimento, castigo e log de auditoria.
- **Mensagens cifradas de ponta a ponta.** Cada canal tem uma chave que muda quando entra ou sai alguém. Cada mensagem é assinada pelo aparelho que mandou, então nem o servidor nem outro membro consegue escrever em nome de alguém.
- **Aparelhos aprovados.** Um aparelho novo só abre as conversas depois de ser aprovado por outro aparelho seu (conferindo um código nas duas telas) ou com o código de recuperação.
- **Aviso de identidade trocada.** Se a identidade de alguém mudar, o app avisa e para de mandar mensagens para essa pessoa até você confirmar com ela.
- **Pessoas verificadas.** Compare o código de identidade com alguém no perfil, ou leiam juntos o código de uma call, e a pessoa ganha um selo. Se a identidade de quem você verificou mudar, o aviso fica mais forte.
- **Mensagens repetidas são barradas.** Cada mensagem tem um id e uma hora assinados, então o servidor não consegue reenviar uma mensagem antiga como nova.
- **Calls e tela cifradas**, passando por um SFU (LiveKit). Ninguém vê o IP de ninguém, e cada participante prova quem é antes de receber a chave da call.
- **Senha que não sai do PC.** O app manda só um valor derivado dela.
- **Donos com verificação em duas etapas obrigatória.** Aprovar contas e criar servidores exige o 2FA ligado.
- **Tamanho escondido.** Mensagens são completadas até tamanhos fixos e arquivos são arredondados antes de cifrar, então o servidor só sabe o tamanho aproximado.
- **Arquivos** de até 50 MB, cifrados no app antes do envio. O servidor guarda só bytes que não consegue abrir, e o app confere o arquivo de verdade (não só o nome) e avisa antes de baixar algo que pode mexer no PC.
- **Apps para Windows** (Tauri) **e Linux** (Electron). Os tokens de login ficam no cofre de senhas do sistema e nunca chegam à interface. Num fork público, cada instalador sai com uma attestation que prova de qual código ele foi gerado.

## Como funciona

```
desktop/   app de Windows: interface em React/TypeScript + Tauri (Rust)
  core/    núcleo do cliente em Rust: chave do aparelho, DPoP, tokens
  src/     a interface (usada também pelo app de Linux)
linux/     app de Linux em Electron, com a mesma interface
server/    servidor em Go: API HTTP, gateway WebSocket, verificador de auditoria
deploy/    Docker Compose: Postgres, Valkey, LiveKit e Caddy (HTTPS)
docs/      API, erros e hospedagem
```

Por dentro:

- Login com tokens presos ao aparelho (DPoP). Um token copiado para outro computador não funciona.
- Senhas com Argon2id e pepper.
- Permissões calculadas sempre no servidor.
- Limites de uso no Redis.
- Containers somente leitura, sem capabilities, e banco numa rede sem acesso à internet.

## Documentação

- [Como hospedar](docs/HOSPEDAGEM.md): VPS, domínio, portas, configuração, apps e backups.
- [API](docs/API.md): cada rota, o WebSocket, as permissões e o modelo de criptografia.
- [Erros](docs/ERROS.md): cada mensagem do app e cada código da API, com o que fazer.
- [Segurança](SECURITY.md): como reportar uma falha e o que o Osted protege ou não.

## Começar rápido (desenvolvimento)

Precisa de Docker, Node 20+ e Rust. No Windows, também do Microsoft C++ Build Tools.

```bash
cd deploy
sh gen-env.sh                 # cria deploy/.env com segredos aleatórios
docker compose up -d --build  # Postgres, Valkey, LiveKit, API e gateway

cd ../desktop
npm install
npm run tauri dev             # app de Windows apontando para localhost
```

A primeira conta criada vira a dona: pode criar servidores e aprovar quem se cadastrar.

No Windows sem Docker, use `powershell -ExecutionPolicy Bypass -File dev.ps1`. No Linux, `bash linux/build.sh` abre o app apontando para o servidor local.

## Sobre o uso de IA

Boa parte do código e da documentação foi escrita com a ajuda de um assistente de IA (Claude). As decisões de produto e de segurança, os testes no uso real e a revisão foram feitos por mim. Mesmo assim, trate o projeto como qualquer software de uma pessoa só: leia o código antes de confiar nele, e reporte o que achar de errado.

## Licença

[PolyForm Noncommercial 1.0.0](LICENSE). As bibliotecas usadas têm as próprias licenças, listadas em `THIRD_PARTY_LICENSES.txt`.
