# VPN Connect

Cliente para macOS e Windows de VPNs FortiGate SSL-VPN, Check Point e OpenVPN, com um Engine próprio para cada um rodando no Helper.

## Language

**Profile**:
A configuração salva de um gateway VPN: Engine, host, porta, método de autenticação, certificados confiáveis e domínios DNS. O Engine é fixo depois da criação; no Check Point o Profile entra pelo IdP (sem usuário nem senha) ou por senha, e nunca exige OTP antecipado: o gateway o pede no meio do login. O Profile OpenVPN só nasce de um Arquivo .ovpn, que decide se ele entra por senha ou só com o certificado do cliente, e se exige um OTP junto da senha (`static-challenge`).
_Avoid_: Connection, account, server

**Arquivo de Profile**:
Um Profile num arquivo, para enviar a outra pessoa. Leva o que é do gateway e deixa de fora o que é de cada um: usuário, senha e Auto-trust. Exportar o escreve; importar cria sempre um Profile novo, e só depois de a pessoa conferir. A extensão é `.vpnconnect`. Um Profile OpenVPN não tem um: para passá-lo adiante, envia-se o Arquivo .ovpn.
_Avoid_: Backup, arquivo de configuração, template

**Arquivo .ovpn**:
A configuração de cliente que o administrador de uma VPN OpenVPN entrega: os gateways, a autoridade certificadora, as chaves e as opções do túnel. É a única origem de um Profile OpenVPN: um arquivo novo vira um Profile novo.
_Avoid_: Arquivo de Profile (é o nosso, `.vpnconnect`), perfil OpenVPN, config

**OpenVPN Connect**:
O cliente oficial da OpenVPN Inc., outro app instalado na mesma máquina. Não é o VPN Connect, apesar do nome parecido.
_Avoid_: vpnconnect, VPN Connect, "o app de VPN"

**Helper**:
O processo privilegiado que o sistema mantém no ar: no macOS, um daemon que roda como root; no Windows, um serviço que roda como LocalSystem. É o dono da sessão: hospeda o Engine, cria o túnel, aplica rotas e DNS e desfaz tudo quando a sessão termina. A GUI e a CLI `vpnconnect` são clientes iguais do canal local dele.
_Avoid_: Daemon, service, agent

**Usuário presente**:
Quem está usando a máquina agora: no macOS, o usuário do console; no Windows, o de um logon interativo ativo, no console ou por Área de Trabalho Remota. É quem o Helper atende, além do root ou do administrador.
_Avoid_: Sessão do Windows, sessão de logon (Sessão é a conexão da VPN), usuário logado

**Sessão**:
A conexão viva de um Profile com o seu gateway, do login até o Disconnect, ou até uma expiração ou queda do túnel que a Reconexão automática não recupera. Existe no máximo uma por vez, e o Helper é o dono dela. Na GUI e na CLI, _session_.
_Avoid_: Conexão, connection, túnel (o túnel é só a parte de rede da sessão)

**Engine**:
A implementação de um protocolo de VPN dentro do Helper: faz o login e o túnel e entrega a configuração à camada de rede. São três: o Fortinet SSL VPN, o Check Point (túnel SSL, com o login pelo IdP ou por senha) e o OpenVPN. O Profile escolhe o seu na criação (`engine`).
_Avoid_: Motor externo, backend, driver

**Login option**:
Uma das formas de login que o gateway Check Point oferece, com um id e um nome legível. Servem a um Profile as do método dele (IdP ou senha). O Profile pode guardar o id de uma; sem ele, vale a única que serve ou, com várias, a que a pessoa escolher no Connect. No código, `realm`.
_Avoid_: Realm (no Check Point), login method

**Auto-trust**:
Opção do Profile que aceita qualquer certificado do gateway, só do host daquele Profile, registrando no log as trocas de digest entre conexões. Não existe no OpenVPN, em que só vale a autoridade certificadora do Arquivo .ovpn. No código, `ignore_cert_errors`.
_Avoid_: Ignorar certificado, insecure, skip verify

**Full tunnel**:
Sessão em que todo o tráfego IPv4 da máquina passa pela VPN, porque o gateway mandou (full tunnel ou rota default) ou porque as redes do Profile cobrem tudo. É questão de privacidade: a organização da VPN vê todo esse tráfego. O Helper marca `full_tunnel` no estado, e a GUI (painel, barra de menus ou área de notificação, notificação) e a CLI (`status`, `connect`) avisam. Em full tunnel o DNS da VPN resolve todos os nomes; os domínios de split DNS ficam só como domínios de busca.
_Avoid_: Túnel completo, all traffic mode

**Redes pela VPN**:
Opção do Profile com as redes, em CIDR IPv4, que passam pelo túnel. Preenchida, substitui as rotas do gateway, inclusive a default e o full tunnel; vazia, valem as rotas do gateway. No código, `tunnel_routes`; na CLI, `--route`.
_Avoid_: Split routes, rotas customizadas

**Reconexão automática**:
Quando o túnel de uma Sessão cai ou a autenticação dela expira no gateway, o Helper traz a Sessão de volta sem pedir nada ao usuário: reabre o túnel com a autenticação que o gateway ainda aceita ou, num Profile com senha, refaz o login em silêncio. Se o gateway exige navegador, código ou aprovação, a Sessão termina com o motivo, e só um Connect novo a traz de volta, do usuário ou do agente que a abriu a pedido dele. É uma configuração do app, ligada por padrão. No código, `auto_reconnect`.
_Avoid_: Relogin, retry, reconectar (sozinho: é o Connect manual do usuário)

**OTP**:
Código de uso único que o usuário, ou um agente a pedido dele, informa para concluir o segundo fator de um Profile com senha. No Fortinet vai no `connect` (`--otp`); no Check Point o gateway o pede no meio do login (estado `waiting-otp`), e ele vai no comando `otp` (na CLI, `vpnconnect otp`). No OpenVPN valem os dois: o Arquivo .ovpn pode exigi-lo no `connect`, e o gateway pode pedi-lo no meio do login.
_Avoid_: Token, 2FA code, TOTP code

**FortiToken push**:
Segundo fator em que o gateway envia uma notificação ao celular do usuário, que a aprova sem digitar nenhum OTP.
_Avoid_: Push token, push OTP

**Login pelo agente**:
O login no IdP que um agente de IA conclui no navegador, a pedido do usuário e com os meios dele (o navegador, o cofre de senhas, o gerador de OTP). O VPN Connect só entrega a URL e recebe o resultado: não conhece o agente nem guarda as credenciais do IdP.
_Avoid_: Login assistido, login autônomo, autenticação assistida

**CLI**:
O comando `vpnconnect`, a linha de comando do cliente. Faz pelo terminal o que a GUI faz e é cliente do Helper, igual a ela.
_Avoid_: Binário da CLI, app de terminal
