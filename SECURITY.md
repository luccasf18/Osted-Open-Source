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

## O que ele não protege

- **Metadados.** O servidor sabe quem está em qual servidor e canal, quando cada pessoa manda mensagem, o tamanho aproximado delas e quem está em cada call.
- **Primeiro contato num aparelho novo.** Na primeira vez que o app vê alguém, ele confia na identidade que o servidor informa. Para ter certeza, compare o código de identidade com a pessoa, pessoalmente ou por ligação (aba Segurança do perfil).
- **Mensagem repetida.** O servidor pode reenviar uma mensagem assinada como duplicata no mesmo canal. Não pode mudar o texto nem o autor.
- **Um computador já infectado.** Nada protege as conversas de um vírus rodando no PC de quem lê.
- **Quem compila o app.** Os apps são compilados com o endereço de um servidor. Use apenas instaladores de quem você confia, ou compile você mesmo.

## Boas práticas para quem hospeda

- Guarde o `deploy/.env` fora da VPS. Nunca faça commit dele. O CI deste repositório procura segredos em todo push.
- Ative a verificação em duas etapas no app e no painel da hospedagem.
- Mantenha o Ubuntu atualizado (`unattended-upgrades`) e a hora sincronizada.
- Faça backup do banco e teste a restauração de vez em quando.
