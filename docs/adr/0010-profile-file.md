# Um Profile vai para outra pessoa num arquivo próprio, sem usuário nem senha

**Status:** aceito em 2027-01-01. Depois, o [ADR 0011](0011-openvpn-engine-and-ovpn-import.md) passou a importar também o Arquivo .ovpn, de outro cliente.

Para passar uma VPN a um colega, era preciso ditar cada campo, e o digest do certificado e as redes saíam errados. Decidimos exportar e importar um Profile por vez num formato nosso, o **Arquivo de Profile**: um JSON com a extensão `.vpnconnect`, os nomes de campo do `--json` da CLI e um número de versão.

- **Vai só o que é do gateway**: nome, Engine, host, porta, método de login, OTP, realm ou Login option, domínios DNS, redes e certificados confiáveis. O que entra é uma lista própria, e não o Profile inteiro: um campo novo fica de fora até alguém decidir que ele pode ir.
- **Usuário e senha nunca vão**, nem por opção. O arquivo circula por e-mail e chat, e uma senha nele valeria para sempre.
- **O Auto-trust nunca vai.** Quem recebe passaria a aceitar qualquer certificado sem ter escolhido isso.
- **Importar cria sempre um Profile novo.** Trocar o host de um Profile que já tem senha salva mandaria essa senha ao endereço do arquivo no primeiro Connect.
- **Nada é gravado sem a pessoa conferir.** Na janela, o arquivo só preenche a sheet de New Profile, com o aviso do que olhar e o Advanced aberto. Na CLI, os certificados ficam de fora sem `--trust-certs`, e a saída os lista.
- **O arquivo é entrada de fora.** O Rust confere tudo antes de mostrar ou gravar: tamanho, versão, o host pela regra do Helper, e nenhum caractere de controle, de direção ou de largura zero, que faria um nome parecer outro. Os que unem emojis passam, porque nomes comuns os usam. A exportação passa pela mesma conferência: o que ninguém importaria não sai.

## Considered Options

- **Importar os arquivos dos clientes oficiais**: fica para quando alguém precisar. O XML do FortiClient é documentado e traria host, porta e pouco mais; a versão gratuita só o exporta pela linha de comando, e a partir do FortiOS 7.6.3 o gateway nem oferece mais o túnel SSL. O `trac.config` do Check Point vem ofuscado e sem documentação, e dele só aproveitaríamos o nome e o host.
- **Senha no arquivo, cifrada por outra senha**: as duas acabam indo pelo mesmo chat.
- **Vários Profiles por arquivo**: pediria uma tela de escolha e de conflito de nomes, e o uso é mandar um. Na CLI, um laço sobre o `profile ls` cobre o resto.

## Consequences

- O formato é público: renomear ou tirar um campo quebra arquivos já enviados. Um campo novo e opcional não muda a versão, porque um app antigo o ignora; uma mudança que ele entenderia errado sobe a versão, e ele pede para atualizar.
- O arquivo não é assinado nem prova quem o mandou. A defesa é a conferência do gateway e dos certificados por quem importa.
- Ele não serve de backup: as senhas ficam no cofre de cada máquina.
- O duplo clique no arquivo ainda não abre o app.
