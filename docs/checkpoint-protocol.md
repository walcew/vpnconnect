# Protocolo Check Point (túnel SSL) no Engine

O que o Engine Check Point do Helper (`rust/helper/src/checkpoint/`) implementa hoje: canal de controle, login pelo provedor de identidade (IdP) no navegador ou por senha (com o OTP que o gateway pedir, ver o [ADR 0005](adr/0005-checkpoint-password-login.md)), túnel SSL com quadros de controle e de dados, e signout. Escrito a partir do entendimento do comportamento público de clientes de terceiros (snx-rs, AGPL-3.0, e cpyvpn, GPLv3), lidos só como referência de protocolo, como manda o [ADR 0004](adr/0004-engine-trait-and-checkpoint-engine.md). Nenhum código deles foi copiado, traduzido ou linkado.

Marcas: **ref** = como os clientes de referência fazem, ainda sem prova contra o gateway de validação; **obs** = visto no gateway de validação; **inf** = inferência nossa.

## Conexões

Todo tráfego vai ao host e à porta do Profile (443 por padrão), em TLS, com as mesmas regras de confiança do Fortinet: raízes do sistema, digest fixado em `trusted_certs`, Auto-trust e o digest do certificado recusado no `disconnected` (`tls.rs`, código comum; ver `fortinet-protocol.md`, seção "Conexões"). O gateway de validação recusa um hello só TLS 1.3 e aceita TLS 1.2 com ECDHE e AES-GCM (**obs**); o Engine usa a negociação padrão do rustls, que oferece os dois.

O canal de controle e o túnel chegam na mesma porta. As informações do servidor trazem um `tcpt_port` (443 nas referências); o Engine o ignora e usa a porta do Profile (**inf**).

## S-expression

O canal de controle e os quadros de controle do túnel levam texto numa S-expression própria do Check Point:

```
(CCCserverResponse
	:ResponseHeader (
		:id (2)
		:type (UserPass)
		:session_id ()
		:return_code (600))
	:ResponseData (
		:authn_status (continue)
		:message ("Hello world")
		:servers (
			: (10.0.0.1)
			: (10.0.0.2))
		:free (text here)))
```

- Todo nó fica entre parênteses. Um objeto tem nome opcional (`CCCserverResponse`) e campos `:nome (valor)`; uma lista tem itens `: (valor)`, com espaço ou nada entre `:` e `(`; um valor é uma palavra ou um texto entre aspas.
- `()` é o valor vazio, que também serve de objeto ou lista vazia.
- O texto entre aspas não tem escape. Valor com algo fora de letras, dígitos, `_`, `-` e `.` sai entre aspas. Valor sem aspas com espaços vai até o `)`, como o `:free (text here)` da amostra, lido como `text here` (**inf**).
- Algumas listas chegam como objeto de chaves numéricas (`:0 (...) :1 (...)`), como a lista de opções de login. O Engine lê as duas formas.
- Espaço, tab, quebra de linha e NUL separam os elementos. O Engine escreve um campo por linha, recuado com tab, como as referências (**ref**); não se sabe se o gateway exige esse layout.
- O Engine recusa aninhamento acima de 64 níveis, e o canal de controle recusa resposta HTTP acima de 4 MiB.

### Ofuscação

Valores secretos (credenciais, URL do IdP, chave da sessão, código do IdP, mensagem de erro) trafegam ofuscados por um esquema fixo, sem segredo nenhum (**ref**):

1. cada byte `b` na posição `i` vira `(b mod 255) XOR K[i mod 77]`, e um resultado 0 vira 255;
2. os bytes saem em ordem inversa;
3. em hex minúsculo.

`K` é a chave fixa de 77 bytes do protocolo, em ASCII: ``-ODIFIED&W0ROPERTY3HEET7ITH/+4HE3HEET)$3?,$!0?!5?02/0%24)%3.5,,`` seguido do byte `0x10` e de ``&7?70?/"*%#43``. Desofuscar é desfazer o hex, voltar à ordem original e aplicar o passo 1 de novo. O esquema devolve qualquer byte ASCII de 1 a 127; fora disso, e no NUL, dois bytes diferentes podem sair como o mesmo 255.

Amostras: `vpnconnect` vira `2345212b27292a2a3f5b`; o texto vazio vira o valor vazio.

## Canal de controle

Cada pedido é um `POST /clients/` numa conexão TLS nova, com `Connection: close`, `Content-Type: text/plain` e o corpo:

```
(CCCclientRequest
	:RequestHeader (
		:id (<n>)
		:type (<tipo>)
		:session_id (<sessão ou vazio>))
	:RequestData (...))
```

`id` conta a partir de 1 em cada Engine. Só o `Signout` e o `ClientSettings` levam também `:protocol_version (100)` no cabeçalho (**ref**). A resposta é `(CCCserverResponse :ResponseHeader (... :return_code (600)) :ResponseData (...))`; o Engine exige HTTP 200, o nome `CCCserverResponse` e o retorno `600` (sucesso), e usa o `ResponseData`.

### Identificação do cliente

Os pedidos levam `client_type (TRAC)`, a família de cliente que o gateway espera (a do Endpoint Security VPN, **ref**), e não o sistema. O pedido de login traz `client_logging_data` com `client_name ("VPN Connect")`, `client_ver (<versão do Helper>)` e `os_name (macOS)`: o Engine se declara como é. O snx-rs se declara Windows e manda também um `device_id`; se o gateway de validação recusar a identificação honesta, este trecho registra o motivo (a confirmar no aceite manual da 0.7.0, #53).

## Login pelo IdP

1. **Informações do servidor**: pedido `ClientHello` com `:RequestData (:client_info (:client_type (TRAC) :client_version (1) :client_support_saml (true)))`. A resposta traz `connectivity_info:supported_data_tunnel_protocols`, uma lista com valores como `IPSec`, `SSL` e `L2TP`, e `login_options_data:login_options_list`, com as opções de login: cada uma tem `id`, `display_name` (o nome que a pessoa reconhece), `show_realm` e `factors`, cujos `factor_type` dizem o tipo (`password`, `certificate`, `identity_provider`...). `show_realm (0)` esconde a opção da pessoa (**inf**, pelo nome; os gateways de validação mandam 1). Sem `SSL` na lista, o login falha com "The gateway does not offer the SSL tunnel".
2. **Opção de login**: com o `realm` do Profile preenchido, a opção com esse `id`, que precisa ter um fator `identity_provider`; vazio, a única opção com esse fator, sem contar as escondidas se uma visível serve. Com várias, o login termina para a pessoa escolher (ver "Escolha da opção de login"); sem nenhuma, ou com a opção do Profile inexistente ou de outro tipo, falha. O `realm` só aceita até 64 caracteres entre letras, dígitos, `_`, `-` e `.`, conferidos antes de qualquer login (`Invalid login option`). Num Profile com `auth: "password"` a regra é a mesma com o fator `password` (ver "Login por senha").
3. **Início da autenticação**: pedido `UserPass` com `client_type`, `username` e `password` vazios (ofuscados), o `client_logging_data` e `selectedLoginOption (<id>)`. A resposta traz `authn_status (continue)`, o `session_id` da autenticação e o `prompt` ofuscado, que desofuscado é a URL do IdP (**ref**). O Engine só aceita uma URL `https://`.
4. **Espera no navegador**: o Helper escuta em `127.0.0.1:7779`, a porta fixa para onde o portal do gateway manda o navegador no fim do login (**ref**), e só então emite `waiting-saml` com a URL do passo 3. Porta ocupada vira `disconnected` com "Local SSO port 7779 is already in use", que cita quem costuma ocupá-la (o Check Point Endpoint Security ou o snx-rs). A espera dura 120 s, o prazo do snx-rs.
5. **Código**: o navegador chega com `GET /<código>`. O listener é o mesmo do SAML do Fortinet (`browser_login.rs`: limite de tamanho e de conexões, 400 para qualquer outro pedido e o login continua). Vale só `GET` com um código de 1 a 1024 caracteres entre letras, dígitos e `-_.~%=+` (**inf**; o snx-rs aceita também `OPTIONS`). Num gateway real (**obs**, 2026-12-28), o IdP abre em outra aba, e a página do portal entrega o código, de 60 letras e dígitos, num pedido de imagem em segundo plano. O Chrome trata esse pedido como acesso à rede local, que depende de permissão: o automatizado a nega sozinho (`LocalNetworkAccessPermissionDenied`), e o código só chega se alguém abrir o endereço por fora, como com o `curl`.
6. **Resposta do desafio**: pedido `MultiChallange` (a grafia é a do protocolo), com o `session_id` da autenticação no cabeçalho e `:RequestData (:client_type (TRAC) :auth_session_id (<sessão>) :user_input (<código ofuscado>))`. A resposta de sucesso traz `authn_status (done)`, `is_authenticated (true)`, `active_key` (a chave da sessão, ofuscada), o `session_id` da sessão e `active_key_timeout`. `authn_status (done)` sem `is_authenticated (true)`, aqui ou no passo 3, é recusa do gateway (`cause: login-failed`), com o `error_message` desofuscado quando vier, sem caracteres de controle e cortado em 200 caracteres.

A chave da sessão e o código do IdP ficam no Helper: não vão em evento, log nem resposta.

### Escolha da opção de login

Com o `realm` vazio e várias opções do método, só a pessoa sabe qual é a dela: o Engine não escolhe por ela nem tenta uma depois da outra, porque um login recusado repetido pode bloquear a conta. O login termina logo depois do `ClientHello`, sem nenhuma credencial enviada, e o `disconnected` leva as opções na ordem do gateway:

```json
{"state":"disconnected","reason":"The gateway offers several password logins; ...","login_options":[{"id":"vpn_Username_Password","name":"Username Password"},{"id":"vpn","name":"Standard"}]}
```

- `name` é o `display_name` sem caracteres de controle e cortado em 200; sem ele, vale o `id`. Uma opção com `id` fora do formato do `realm` fica de fora da lista; se sobra uma, ela é usada sem perguntar.
- O cliente conecta de novo com a escolhida no `realm`. A GUI pergunta, e grava a opção no Profile só quando a Sessão sobe: uma escolha errada não fica, e o próximo Connect pergunta outra vez. A CLI sai com `LOGIN_OPTION_REQUIRED` e as mesmas `login_options`.
- Com o `realm` preenchido nada disso acontece: uma opção errada é o erro da tabela abaixo.
- Na Reconexão automática, um gateway que passou a oferecer várias encerra a Sessão com `cause: expired`, sem `login_options`.

## Login por senha

O gateway de validação deste modo (o da PMDF) oferece no `ClientHello` duas opções, `vpn` ("Standard") e `vpn_Username_Password`, cada uma com um único fator `password` e nenhuma de IdP (**obs**). O manual do gateway descreve usuário e senha seguidos de um código enviado ao e-mail corporativo (**obs**, no manual; o desafio em si ainda não foi visto no gateway).

1. **Opção de login**: como no IdP, com o fator `password`. Num gateway com as duas opções acima, um Profile sem `realm` passa pela escolha.
2. **Início da autenticação**: o mesmo `UserPass` do IdP, com `username` (o do Profile, sem espaços nas pontas) e `password` (a do `connect`) ofuscados. Profile por senha sem usuário é recusado na resposta do `connect`.
3. **Desafios**: `authn_status (continue)` traz o `session_id` da autenticação e o `prompt` ofuscado, que desofuscado é o pedido do gateway ao usuário (**ref**: snx-rs e cpyvpn mostram esse texto e mandam o que o usuário digitar). O Engine emite `waiting-otp` com `prompt` (sem caracteres de controle, cortado em 200; vazio vira um texto padrão) e espera que um cliente mande o OTP com o comando `otp` do Helper, por até 300 s. Depois manda o `MultiChallange` do passo 6 do IdP com o OTP em `user_input`. O gateway pode pedir outro passo; acima de 3 desafios seguidos o login falha.
4. **Fim**: igual ao IdP. `done` com `is_authenticated (true)` entrega a sessão; `done` sem ele, já no `UserPass` (senha errada) ou depois do OTP, é `cause: login-failed`. Um `UserPass` que responde `done` direto, sem desafio, conclui o login sem OTP.

A senha e o OTP ficam no Helper como a chave da sessão: não vão em evento, log nem resposta.

### Comando `otp`

`{"v":2,"cmd":"otp","otp":"<código>"}` entrega o OTP ao login em `waiting-otp`, venha de que cliente vier (a GUI ou a CLI `vpnconnect otp`) e peça-o que Engine pedir (o [OpenVPN](openvpn-protocol.md#código-como-segundo-fator) também). O Helper apara espaços nas pontas e recusa código vazio, acima de 256 caracteres ou fora do ASCII visível e do espaço (`Invalid OTP`), sem mexer na espera; o gateway só preserva ASCII na ofuscação. Sem login esperando OTP, `No login is waiting for an OTP`. Aceito, a sessão volta a `connecting` enquanto o gateway confere o código. `cancel` e `disconnect` encerram a espera como as do SAML e do push.

### Respostas de erro

Só a recusa explícita do gateway nos passos 3 e 6 leva `cause: login-failed`; as outras falhas terminam em `disconnected` com a razão e sem `cause`. As do Profile são recusadas na resposta do `connect`, antes de qualquer contato com o gateway.

| Situação | Onde | Razão |
|---|---|---|
| `auth: "password"` sem usuário | resposta do `connect` | "A Check Point password Profile needs a user name" |
| `realm` fora do formato | resposta do `connect` | "Invalid login option" |
| Sem `SSL` em `supported_data_tunnel_protocols` | `disconnected` | "The gateway does not offer the SSL tunnel" |
| `realm` sem opção com esse `id` | `disconnected` | "The gateway has no login option <id>; available: <ids>" |
| `realm` de opção sem o fator do método | `disconnected` | "Login option <id> is not an identity provider login" (ou "a password login") |
| `realm` vazio e nenhuma opção do método | `disconnected` | "The gateway offers no identity provider login" (ou "no password login") |
| `realm` vazio e várias opções do método | `disconnected`, `login_options` | "The gateway offers several identity provider logins; set the login option to one of: <ids>" (ou "password logins") |
| Porta do listener ocupada | `disconnected` | "Local SSO port <porta> is already in use; close the app using it (e.g. Check Point Endpoint Security or snx-rs) and try again" |
| Sem código em 120 s | `disconnected` | "Identity provider login timed out after 120 s" |
| Sem OTP em 300 s | `disconnected` | "No OTP was entered within 300 s" |
| Mais de 3 desafios no login por senha | `disconnected` | "The gateway kept asking for more login steps" |
| Desafio que não é do IdP, sem chave da sessão ou outro passo depois do código | `disconnected` | mensagem do passo |
| Recusa no `UserPass` (senha errada, no login por senha) ou no `MultiChallange` (código do IdP ou OTP errado) (`authn_status (done)` sem `is_authenticated (true)`) | `disconnected`, `cause: login-failed` | "Login failed: <error_message>" |
| Resposta do `UserPass` ou do `MultiChallange` sem `authn_status` ou com outro valor | `disconnected` | "Unexpected gateway answer to the login" |
| HTTP diferente de 200 ou `return_code` diferente de 600 | `disconnected` | "Gateway refused the request <tipo> (HTTP <n>)" ou "... with return code \"<n>\"" |

## Túnel

Nova conexão TLS na mesma porta, sem HTTP: direto os quadros, nos dois sentidos.

```
[tamanho: u32 big-endian][tipo: u32 big-endian][conteúdo]
```

- `tamanho` conta só o conteúdo. O Engine recusa quadro acima de 1 MiB.
- Tipo `1` é controle: a S-expression seguida de um NUL, que entra no tamanho.
- Tipo `2` é dado: um pacote IP cru, sem PPP.

### Apresentação da sessão

O primeiro quadro do cliente (**ref**):

```
(client_hello
	:client_version (2)
	:protocol_version (2)
	:OM (
		:ipaddr (0.0.0.0)
		:keep_address (false))
	:optional (
		:client_type (4))
	:cookie (<chave da sessão, desofuscada>))
```

### Resposta inicial

O gateway responde com o `hello_reply`, ou com `(disconnect :code (<n>) :message (<texto>))` quando recusa a sessão:

```
(hello_reply
	:version (1)
	:protocol_version (1)
	:OM (
		:ipaddr (10.20.30.40)
		:dns_servers (
			: (10.1.0.53)
			: (10.1.0.54))
		:dns_suffix ("corp.example,lab.example"))
	:range (
		: (
			:from (10.1.0.0)
			:to (10.1.255.255)))
	:timeouts (
		:authentication (43200)
		:keepalive (20))
	:optional (
		:subnet (255.255.255.0)))
```

| Campo | Uso |
|---|---|
| `OM:ipaddr` | IP do túnel (Office Mode); também vira o par da interface, porque o protocolo não dá par |
| `OM:dns_servers` | servidores DNS |
| `OM:dns_suffix` | sufixos DNS, separados por vírgula ou `;`, ou como lista |
| `range` | redes a rotear, como intervalos `from`–`to`; opcional, ver "Faixas de rede" |
| `timeouts:authentication` | `expires_at` = início do login + segundos; `0` ou ausente = sem expiração; teto de 30 dias |
| `timeouts:keepalive` | intervalo do keepalive em segundos; `0` ou ausente vale 20 (**inf**); teto de 3600 |
| `optional:subnet` | ignorado: a interface é ponto a ponto |

- Valor de `timeouts` acima do teto vale o teto, e ilegível conta como ausente; os dois saem no log.
- O MTU é 1350, o do snx-rs: nenhum campo de MTU é conhecido (**inf**).
- Cada intervalo vira os blocos CIDR que o cobrem, do maior alinhado em diante. Amostras: `10.1.0.0`–`10.1.255.255` vira `10.1.0.0/16`; `172.16.4.0`–`172.16.6.255` vira `172.16.4.0/23` e `172.16.6.0/24`; `10.0.0.1`–`10.0.0.6` vira `.1/32`, `.2/31`, `.4/31` e `.6/32`; `0.0.0.0`–`255.255.255.255` vira a rota default, que a camada de rede aplica em duas metades. Intervalo invertido não dá rota.
- Intervalo cujo `from` está em `0.0.0.0/8` sai das rotas, com log. O snx-rs descarta os que começam em `0.0.0.1` (**ref**); o Engine descarta a rede `0.0.0.0/8` inteira, que não é endereçável, para um intervalo assim não virar um túnel completo disfarçado de split (**inf**: o significado desse início não é conhecido). O túnel completo do Check Point não é suportado.
- Os domínios DNS do Profile substituem os sufixos do gateway, como no Fortinet. Com sufixos, só os nomes sob eles vão ao DNS da VPN: um gateway cujos nomes internos ficam fora dos sufixos que ele anuncia exige `--dns-domain` no Profile.

### Faixas de rede (`ClientSettings`)

No gateway de validação o `hello_reply` não traz `range` (**obs**): as redes vêm de um pedido `ClientSettings` no canal de controle, que o Engine faz depois do `hello_reply` e antes de entregar o túnel à sessão, com o `session_id` da sessão autenticada (o do passo 6 do login) no cabeçalho (**ref**; é como o snx-rs obtém as rotas nesse gateway):

```
:RequestData (ClientSettings
	:requested_policies_and_current_versions (
		:range ()))
```

A lista `range` vazia pede a política de faixas sem versão conhecida (**inf**). A resposta traz as políticas em `updated_policies`, cada uma com `settings`, `expiry`, `id` e `name`; as faixas ficam em `updated_policies:range:settings`, uma lista de `(:from (<ip>) :to (<ip>))` (**ref**):

```
:ResponseData (
	:gw_internal_ip (10.1.0.1)
	:updated_policies (
		:range (
			:settings (
				: (
					:from (10.1.0.0)
					:to (10.1.255.255)))
			:expiry (0)
			:name (range))))
```

- As rotas são a união das faixas do `range` do `hello_reply`, quando vier, com as do `ClientSettings`, sem repetir bloco, nem dentro de uma mesma fonte. Cada faixa vira blocos CIDR como na seção anterior, com o mesmo descarte de `0.0.0.0/8`.
- Tetos (**inf**): mais de 1024 faixas somando as duas fontes, ou mais de 4096 rotas geradas, derruba o `connect`.
- O resto da resposta (`gw_internal_ip`, outras políticas como `mep` e `scv`) é ignorado.
- A faixa que é exatamente o /32 do próprio gateway sai das rotas, com log, como no Fortinet: ela colidiria com o /32 pela interface física.
- Falha do `ClientSettings` (HTTP, `return_code` ou resposta ilegível) sem `range` no `hello_reply` derruba o `connect`, com `Signout`: sem rota o túnel pareceria conectado e não passaria nada. Com `range` no `hello_reply`, a falha sai no log e o túnel sobe com essas faixas.
- Nenhuma faixa no fim, de nenhuma das duas fontes, também derruba o `connect`.

| Situação | Razão no `disconnected` |
|---|---|
| `ClientSettings` falhou e o `hello_reply` não trouxe `range` | "Could not get the network ranges from the gateway: <motivo>" |
| Nenhuma faixa no `hello_reply` nem no `ClientSettings` | "The gateway announced no network ranges for the tunnel" |
| Mais de 1024 faixas | "The gateway announced <n> network ranges, more than the limit of 1024" |
| Mais de 4096 rotas | "The gateway network ranges make more than 4096 routes" |

### Com o túnel de pé

- Dados nos dois sentidos, um pacote IP por quadro.
- O cliente manda `(keepalive :id (0))` a cada intervalo de `timeouts:keepalive`, contado da abertura do túnel, e o gateway responde com o mesmo quadro.
- Cada intervalo sem resposta conta uma falta; a resposta zera a contagem. Na terceira falta seguida o túnel cai com `Tunnel dropped: no response from the gateway` (`cause: tunnel-dropped`): três intervalos depois da última resposta, com dois keepalives sem resposta no meio.
- Troca de rede ou wake: a sessão move o /32 do gateway para a rota default nova e pede uma sondagem, que é um keepalive fora de hora. Ele não conta falta; se o gateway não responder, as faltas seguem nos ticks normais.
- Outros quadros de controle do gateway que não são `keepalive` nem `disconnect` são ignorados.
- `disconnect` do gateway e conexão fechada derrubam o túnel na hora. Uma escrita que não termina em três intervalos (TCP meio aberto) também derruba.
- Em qualquer queda a sessão desfaz interface, rotas e DNS, sem `Signout`. Com a Reconexão automática ela segue para a seção abaixo.

### Prazos

- `expires_at` é o início do login mais `timeouts:authentication`; a sessão emite `expiring` 15 minutos antes e encerra com `cause: expired` no horário, como no Fortinet.
- A sessão confere o relógio de parede a cada 10 s, além de dormir até o prazo: depois de um sleep do Mac, o aviso e a expiração saem no primeiro tick.

### Reconexão automática

Com `auto_reconnect` no `connect`, a queda do túnel (inclusive o `disconnect` do gateway com o túnel de pé) e a expiração de uma Sessão que chegou a `connected` não a terminam. O contrato do Helper (`auto_reconnect`, `connecting` com `resuming: true`, `cause` e as razões) está em [`fortinet-protocol.md`](fortinet-protocol.md), seção "Contrato do Helper na Reconexão automática"; a decisão, no [ADR 0007](adr/0007-auto-reconnect.md). Aqui, o que o Engine Check Point faz.

- **Reabrir o túnel.** Repete a seção "Túnel" com a mesma chave da sessão no `cookie` do `client_hello`, sem login novo, e pede o `ClientSettings` de novo com o `session_id` da sessão. A configuração do `hello_reply` e as faixas dessa abertura são as que valem.
- **Recusa e falha.** `disconnect` em resposta ao `client_hello` é recusa da autenticação (`TunnelError::Refused`, razão `Gateway refused the tunnel (code <n>: <texto>)`). Qualquer outra resposta, falha de rede, TLS ou prazo é falha, e a próxima tentativa segue a espera, sem login. Em dois gateways reais, com túnel fechado pelo cliente (**obs**, 2026-12-22), o `client_hello` com a chave antiga foi aceito 2 s e 45 s depois da queda e recusado aos 150 s, com `code 201: Authentication failed`; o método de login não mudou o resultado. A janela em que o gateway guarda a sessão, portanto, é de um a dois minutos nesses gateways.
- **Login em silêncio.** Com a chave recusada, e só num Profile `auth: "password"` que conectou sem OTP, o Engine refaz o `login` com a senha do `connect` (em memória, nunca em disco), troca a chave e abre o túnel. Na expiração, vai direto ao login. Um Profile pelo IdP, ou por senha em que o gateway pediu OTP no meio do login, não refaz o login: a recusa termina a Sessão. Um gateway que sempre pede o OTP nunca tem login em silêncio (**inf**).
- **Espera pelo usuário encerra a reconexão.** Se o `UserPass` do login em silêncio devolve `continue`, o desafio do OTP termina a reconexão, sem o estado `waiting-otp`: o Helper solta a espera e não aguarda código. A senha recusada (`done` sem `is_authenticated (true)`) também termina, sem outra tentativa. Falha de rede ou de prazo segue a espera.
- **`expires_at`.** Com a mesma chave, `timeouts:authentication` conta do início do login original e `expires_at` continua o mesmo; depois de um login em silêncio, conta do login novo. O `expiring` sai uma vez por `expires_at`.
- **Tentativas.** As mesmas do Fortinet: janela de 5 minutos de Mac acordado, espera de 1 s a 15 s, uma tentativa na hora depois de uma troca de rede, até três logins em silêncio por janela e 1 minuto de túnel de pé para a janela recomeçar.
- **`disconnect` e `cancel`** durante a reconexão param as tentativas e fazem só o `Signout`, sem despedida: o túnel já caiu.

## Signout

No `disconnect` do usuário, na ordem do cpyvpn (**ref**):

1. O cliente se despede pelo túnel com o quadro de controle `(disconnect :code (28) :message ("User disconnected"))`, o mesmo código que o gateway usa ao encerrar a sessão, e fecha o TLS. Na expiração, com o túnel ainda de pé, a despedida também sai; na queda o túnel já morreu e não há despedida.
2. A sessão desfaz a rede.
3. O Engine manda o pedido `Signout` com o `session_id` da sessão no cabeçalho, `:protocol_version (100)` e `:RequestData ()`, A despedida e o `Signout` dividem os 2 s do prazo do logout da sessão, com no máximo 1 s para a despedida: TCP meio aberto ou gateway mudo não seguram a desconexão por mais que antes da despedida existir.

Antes o Engine fechava o túnel sem o quadro `disconnect` e só mandava o `Signout`, no mesmo formato acima; o gateway de validação respondia `return_code (699)` (**obs**). O formato do pedido é o mesmo dos dois clientes de referência, e os dois também recebem erro nesse passo: o snx-rs viu o 699 num gateway de usuário e deixou de mandar o `Signout` no túnel SSL, e o cpyvpn trata o erro como esperado em gateways R81 (**ref**). Por isso o Engine aceita o 699 ao `Signout` como sessão já encerrada, com uma linha no log, só quando o `disconnect` saiu pelo túnel. Sem despedida (túnel que falhou ao abrir, cancelamento), o 699 continua falha do logout. Uma resposta que não é `CCCserverResponse` é recusada antes de olhar o retorno. Que o quadro `disconnect` encerra a sessão no gateway é **inf**, a confirmar no gateway de validação.
