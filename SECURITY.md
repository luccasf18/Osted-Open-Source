# Segurança

## Achou uma falha?

Não abra uma issue pública. Use **Security → Report a vulnerability** neste repositório, que cria um aviso privado. Conte:

- o que dá para fazer;
- como reproduzir;
- qual versão ou commit você usou.

Respondo assim que puder. Quando a correção sair, você recebe o crédito, se quiser.

Teste só contra um servidor seu, rodando local. Não teste contra servidores de outras pessoas sem autorização.

## O que o Osted protege

- **Servidor comprometido** (alguém com acesso à VPS ou ao banco):
  - não lê mensagens, arquivos nem calls, que são cifrados de ponta a ponta;
  - não consegue colocar um aparelho espião num canal, porque aparelho só recebe chaves se a identidade do dono o assinou, e os apps conferem isso;
  - não consegue escrever em nome de alguém, porque as mensagens são assinadas pelo aparelho;
  - não vê as senhas, porque o app manda só um valor derivado.
- **Token roubado:** não funciona em outro computador (DPoP), e um refresh token reaproveitado derruba a sessão.
- **Senha do dono roubada:** aprovar contas e criar servidores exige a verificação em duas etapas ligada, então só a senha não basta.
- **Membro mal-intencionado:** as permissões são calculadas no servidor, ninguém age sobre quem está acima, e o que não pode ver responde 404.
- **Arquivos maliciosos:** depois de abrir o arquivo, o app confere o tipo pelos primeiros bytes (não confia no nome) e avisa antes de salvar um programa, script ou atalho. Avatares são refeitos pelo servidor, então EXIF, GPS e qualquer coisa escondida no arquivo somem.
- **Moderação apagada:** o log de auditoria é encadeado e o `auditverify` detecta alteração, mesmo feita direto no banco.
- **Mensagem antiga reenviada:** cada mensagem assina um id aleatório e a hora do envio. O app esconde uma mensagem com id repetido ou com hora muito diferente da do servidor.
- **Tamanho das mensagens:** antes de cifrar, cada mensagem é completada até 1, 2, 4, 8, 16 ou 32 KB, e cada arquivo é arredondado para cima (no máximo cerca de 12% a mais). O servidor vê só a faixa de tamanho, não o tamanho real.
- **Identidade falsa no primeiro contato:** dá para verificar cada pessoa comparando o código de identidade no perfil dela, ou lendo juntos em voz alta o código de uma call. Quem foi verificado ganha um selo, e se a identidade dessa pessoa mudar o aviso fica mais forte.
- **Instalador trocado:** num repositório público, o GitHub Actions gera uma attestation para cada instalador. Com `gh attestation verify` qualquer um confere se o arquivo saiu daquele código, sem alteração (veja docs/HOSPEDAGEM.md).

## O que ele não protege

- **Metadados.** O servidor precisa saber quem está em qual servidor e canal, quando cada pessoa manda mensagem e quem está em cada call, porque é ele que entrega as mensagens e o áudio. Do tamanho, ele só vê a faixa.
- **Quem você ainda não verificou.** Até você comparar o código de identidade com alguém, o app confia na identidade que o servidor mostrou na primeira vez. Sem verificar, um servidor comprometido desde o começo poderia se passar por essa pessoa para você.
- **Cópia perto da hora da original.** O app só reconhece uma mensagem repetida quando já abriu as duas. Se o servidor puser a cópia até 26 horas depois da original, e a original estiver numa parte do histórico que você ainda não carregou, a cópia aparece como mensagem normal até a original ser carregada. Aí uma das duas é escondida. O texto e o autor nunca mudam.
- **Um computador já infectado.** Nada protege as conversas de um vírus rodando no PC de quem lê.
- **Quem compila o app.** Os apps são compilados com o endereço de um servidor, de propósito: assim o app não consegue falar com nenhum outro endereço. Por isso cada grupo usa o instalador de quem hospeda. Use só instaladores de quem você confia, confira a attestation quando o repositório for público, ou compile você mesmo.

## Boas práticas para quem hospeda

- Guarde o `deploy/.env` fora da VPS. Nunca faça commit dele. O CI deste repositório procura segredos em todo push.
- Ative a verificação em duas etapas no app e no painel da hospedagem.
- Mantenha o Ubuntu atualizado (`unattended-upgrades`) e a hora sincronizada.
- Faça backup do banco e teste a restauração de vez em quando.
