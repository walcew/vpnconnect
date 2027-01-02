# Protocolo Fortinet SSL VPN no Engine

O que o Engine Fortinet do Helper (`rust/helper/src/fortinet/`) implementa hoje: login por senha com OTP e FortiToken push, login SAML pelo navegador externo, configuração do túnel, túnel TLS com PPP e logout. Escrito do zero a partir do comportamento observado do FortiClient (doc de engenharia reversa do `vpn-client`, seções 4 e 5), das RFCs do PPP (1661 e 1332, DNS na 1877) e do comportamento público de clientes de terceiros. Nenhum código de openfortivpn ou openconnect foi copiado ou traduzido.

Marcas: **obs** = visto no FortiClient ou no gateway real; **rfc** = padrão PPP; **inf** = inferência, ainda sem prova contra o gateway real.

## Conexões

Cada passo HTTP abre uma conexão TLS nova com `Connection: close`. Todo passo HTTP leva `User-Agent: Mozilla/5.0 SV1` (o do openfortivpn): sem ele, o gateway do CNJ fecha a conexão do `logincheck` sem responder (**obs**, 2026-11-19). O `sslvpn-tunnel` vai sem, como no openfortivpn. O certificado do gateway é validado em `GatewayCertVerifier` (`tls.rs`, código comum a todos os Engines), criado por conexão do Profile. Com `ignore_cert_errors: false`, é aceito se a cadeia valer pelas raízes do sistema (`rustls-platform-verifier`, para o host do Profile) ou se o sha256 do DER estiver em `trusted_certs` (hex minúsculo, como no app); sem nenhum dos dois, o erro traz o motivo do verificador e o digest (`untrusted gateway certificate (<motivo>), sha256 digest <hex>`), e o estado `disconnected` do contrato leva o campo opcional `cert_digest` (sha256 hex) com o mesmo digest, que é o que a GUI lê. Com `ignore_cert_errors: true` (auto-trust), qualquer certificado é aceito, só para o host daquele Profile, e as assinaturas do handshake continuam verificadas. O Helper guarda em memória o digest da última conexão por host e, quando ele muda, registra um log (`gateway certificate of <host> changed: sha256 <antigo> -> <novo>`) depois do handshake concluir, que prova a posse da chave; o histórico se perde quando o Helper reinicia.

## 1. Login por senha

`POST /remote/logincheck` com corpo `application/x-www-form-urlencoded`:

```
username=<usuário>&credential=<senha>&realm=<realm>&ajax=1
```

É o formulário do openfortivpn 1.24 (`src/http.c`), sem os campos `just_logged_in` e `redir` do passo comum do FortiClient, que o Engine só manda depois do SAML.

`realm` vem do campo opcional `realm` do `profile` do `connect` (string, urlencoded no formulário). Ausente, nulo ou vazio manda `realm=` vazio. O Helper recusa o `connect` com `Invalid realm` se ele passar de 64 bytes ou tiver caractere de controle. Os dois passos do login levam o realm, como o openfortivpn. No SAML, ele vai só na URL do `/remote/saml/start`, e apenas quando preenchido (**inf**: é a URL que o openfortivpn monta em `src/http_server.c`; a confirmar contra um gateway real com realm). O `logincheck` pós-SAML não o leva: não há fonte de que o aceite.

- Sucesso: `Set-Cookie: SVPNCOOKIE=<valor>` com valor não vazio (**obs**).
- Falha: o cookie não vem ou vem vazio, e o corpo traz `ret=0` (**inf**). Sem cookie e sem `tokeninfo` no corpo, o Engine trata como credencial inválida.

### Segundo passo: OTP e push

Quando o gateway exige o segundo fator, o primeiro `logincheck` volta sem cookie e com um corpo de pares `chave=valor` separados por vírgula (**obs**, num gateway com push):

```
ret=2,tokeninfo=<tipo>,chal_msg=<texto>,reqid=..,polid=..,grp=..,portal=..,peer=..,magic=..
```

- A presença da chave `tokeninfo` marca o pedido do segundo fator. `tokeninfo=ftm_push` indica que o gateway oferece push do FortiToken Mobile (**obs**); outro valor (ou vazio) é código digitado (**inf**).
- O Engine guarda `reqid`, `polid`, `grp`, `portal`, `peer` e `magic` e ignora o resto. Valor com vírgula vem truncado (`chal_msg` não importa). Sem `reqid` o login falha com "incomplete login challenge", e não como OTP inválido; os outros não são exigidos e vão vazios quando faltam, como no openfortivpn (o gateway real não manda `peer`).
- Um gateway real com push respondeu `ret=2,reqid=…,polid=88-1-…,grp=,portal=full-access,magic=1-…,tokeninfo=ftm_push,chal_msg=…`: sem `peer` e com `grp` vazio.
- O segundo passo é outro `POST /remote/logincheck` no formulário do openfortivpn 1.24 (`src/http.c`): `username`, `realm`, `reqid`, `polid`, `grp`, `portal` e `peer`, mais `code=<otp>&code2=&magic=<magic>` com OTP ou só `ftmpush=1` com push. Não leva `credential`, `ajax` nem `just_logged_in`. Os dois foram conferidos contra o gateway real.
- Sem OTP e com push oferecido, o Engine manda `ftmpush=1`. O `magic` não vai no push, como no openfortivpn. `ftm_push` é o valor de `tokeninfo`, não o nome do campo: com `ftm_push=1` o gateway real segurou a resposta e o login expirou. O Engine emite o estado `waiting-push` e espera a resposta por até 60 s, prazo nosso; o gateway real a segura até a aprovação. Passado o prazo, o login falha com "push notification expired". Sem OTP e sem push, o login falha com "requires an OTP".
- Cancelar durante `waiting-push` não faz logout: o Engine ainda não tem cookie. Se o usuário aprovar o push depois de cancelar, a sessão fica aberta no gateway até expirar.
- Sucesso é o mesmo `Set-Cookie: SVPNCOOKIE` não vazio. Sem cookie, o código errado ou expirado e o push recusado ou expirado viram `disconnected` com `reason`. OTP enviado a um gateway que não pede token é ignorado.
- O OTP só trafega no corpo do `connect` (socket) e no corpo do `POST` (TLS); nunca em argv nem em log.

### SAML pelo navegador externo

O fluxo externo do FortiClient (doc de engenharia reversa, seção 4), com o Profile `auth: "saml"`, sem username nem senha:

1. `GET /remote/info` com o host do gateway. O Engine lê os atributos `sso_port='<n>'` e `remoteauthtimeout='<s>'` do corpo, com aspas simples ou duplas (**obs**: `remoteauthtimeout='120' sso_port='8020'`; o resto do formato do corpo não importa). O prazo do login é o `remoteauthtimeout` (**obs**: o FortiClient usa o menor entre o pedido e esse valor; o Engine não pede outro). Resposta fora de 2xx, ou sem um dos campos, segue com 8020 e 120 s, os do gateway testado, e registra um aviso no log.
2. Escuta em `127.0.0.1:<sso_port>`, nunca em `0.0.0.0`. Porta ocupada (o próprio FortiClient usa a 8020) vira `disconnected` com "Local SSO port <n> is already in use; close the app using it (e.g. FortiClient) and try again".
3. Emite o estado `waiting-saml` com `url` = `https://<host>[:<porta>]/remote/saml/start?redirect=1[&realm=<realm>]` (porta omitida quando é 443; `realm` urlencoded, omitido quando vazio). A GUI abre a URL no navegador padrão, porque o Helper roda como root (**obs**: a URL sem `realm` é a do FortiClient).
4. O navegador chega ao listener com `GET /?id=<id>`. Conexões vazias (o navegador abre de 2 a 5 antes da real, **obs**), que não mandam o cabeçalho em 10 s ou com mais de 8 KB são fechadas sem resposta. No máximo 16 conexões ficam abertas ao mesmo tempo; acima disso a nova é fechada na hora, para um processo local não esgotar os descritores do Helper. Só vale `GET` no caminho `/` com `?id=<id>`: o `id` vai até o primeiro espaço ou `&` e precisa ter de 1 a 1024 caracteres entre letras, dígitos e `-_.~%` (**inf**: o formato real do `id` não foi visto). Válido, a resposta é `HTTP/1.1 200 OK` com uma página dizendo que a aba pode ser fechada, e o listener fecha. Qualquer outro pedido (outro método, outro caminho, `id` ausente ou malformado) recebe `400` e o listener continua escutando até um `id` válido ou o prazo: uma página web que aponte para a porta não derruba o login.
5. `GET /remote/saml/auth_id?id=<id>`. Se a resposta trouxer `Set-Cookie: SVPNCOOKIE=<valor>` não vazio, o login acabou. **inf**: é onde o openfortivpn lê o cookie; onde o cookie aparece é a pergunta aberta nº 1 da spec, a confirmar contra o gateway real.
6. Sem o cookie ali, o passo comum do FortiClient (**obs**): `POST /remote/logincheck` com `username=&credential=&just_logged_in=1&redir=%2Fremote%2Findex&ajax=1`, levando no `Cookie` os cookies com valor que o `auth_id` deixou (**inf**: o FortiClient usa o pote de cookies do WinINet, então que o gateway amarre a sessão por cookie do `auth_id` é inferência). Sem `SVPNCOOKIE` também aqui, `disconnected` com "the gateway returned no session cookie".
7. Daí em diante o fluxo é o mesmo da senha (seções 2 a 4).

- Passado o prazo sem o `id`, `disconnected` com "SAML login timed out after <s> s".
- O comando `cancel` (ou `disconnect`) durante a espera fecha o listener e volta a `disconnected` sem `reason`. Não há logout: ainda não existe cookie. O cancelamento é marcado sob o mesmo lock do estado: se chegar enquanto o login ainda está pendente, a sessão nunca anuncia `connected`, mesmo que o túnel termine de subir logo depois; com a sessão já conectada, o `cancel` não faz nada.
- **Risco residual (login CSRF):** quem tiver um `id` SAML válido do mesmo gateway, obtido com a própria conta, e conseguir entregá-lo primeiro ao listener local (por exemplo com uma página web aberta durante a espera) prende a vítima na sessão VPN dele. O item 4 só mitiga em parte: pedidos malformados não derrubam mais o login, mas um `id` bem formado é aceito sem prova de que veio do navegador da vítima, e o protocolo não oferece um valor por login para amarrar o `id` ao `start` (**inf**).
- O cookie fica no Helper: não vai em evento, log nem resposta. O `id` também não vai para o log.

## 2. Configuração do túnel

`GET /remote/fortisslvpn_xml` com `Host: sslvpn` e `Cookie: SVPNCOOKIE=<valor>`, sem `dual_stack` (**obs**). Login e logout usam o host do gateway no `Host`. O Engine lê do XML, em qualquer nível do documento:

| Elemento | Uso |
|---|---|
| `<dns ip="..."/>` | servidores DNS |
| `<dns-suffix str="a;b"/>` | sufixos DNS; mais de um separado por `;` (**inf**) |
| `<split-tunnel-info><addr ip="..." mask="..."/></split-tunnel-info>` | rotas do split tunnel |
| `<auth-timeout val="segundos"/>` | `expires_at` = início do login + val; `0` = sem expiração |
| `<mtu val="..."/>` | MTU; o nome do elemento é **inf**, sem ele vale 1354 |

Sem nenhum `<addr>` em `split-tunnel-info`, o túnel é full tunnel (**inf**). `assigned-addr` é ignorado: vale o IP do IPCP.

## 3. Túnel

Nova conexão TLS e, nela:

```
GET /remote/sslvpn-tunnel HTTP/1.1
Host: sslvpn
Cookie: SVPNCOOKIE=<valor>
```

O gateway não responde com HTTP quando aceita: o stream passa direto a carregar quadros PPP (**inf**). Se os primeiros bytes forem `HTTP/`, é recusa e a conexão falha com a linha de status.

### Quadro

Cada quadro tem um cabeçalho de 6 bytes, big-endian:

| Bytes | Campo |
|---|---|
| 0–1 | tamanho total do quadro (cabeçalho + PPP) |
| 2–3 | magic `0x5050` |
| 4–5 | tamanho do PPP |

Depois vem o PPP sem HDLC (sem flags, escape nem FCS). O Engine envia o campo de endereço e controle `FF 03` antes do protocolo, como manda o PPP sem ACFC negociado (**rfc**), e aceita quadros com ou sem ele (**inf**: o formato exato que o gateway envia não foi confirmado). Quadro com magic errado ou tamanhos inconsistentes derruba o túnel.

### PPP

- **LCP** (`0xC021`): o Engine pede MRU (= MTU) e Magic-Number. Do gateway aceita MRU, ACCM e Magic-Number e rejeita o resto (autenticação, PFC, ACFC). Nak troca o valor da opção e Reject a remove; nos dois casos o pedido é refeito (**rfc**). Echo-Request do gateway recebe Echo-Reply com o nosso magic. Terminate-Request recebe Terminate-Ack e encerra o túnel. Com o IPCP aberto, o Engine manda um Echo-Request (com o nosso magic) a cada 10 s; veja "Túnel morto e expiração".
- **IPCP** (`0x8021`): começa quando o LCP abre. O Engine pede IP-Address `0.0.0.0` e DNS primário e secundário (129 e 131) zerados; o gateway responde com Nak trazendo os valores atribuídos, e o pedido é refeito com eles (**rfc**). Do gateway aceita só IP-Address, que vira o peer. IPCP aberto com IP `0.0.0.0` é erro.
- **IP** (`0x0021`): depois do IPCP, pacotes IPv4 passam nos dois sentidos entre o túnel e o canal da camada de rede.
- Outros protocolos (IPv6CP, CCP) recebem Protocol-Reject depois que o LCP abre. Não há IPv6CP.

DNS do XML tem prioridade; os do IPCP só valem se o XML não trouxer nenhum (**inf**). Isso diverge da 0.3.0: lá, sem DNS no XML, o `dns_fallback` (DNS do sistema mais Google) entra mesmo que o IPCP traga DNS; agora o fallback só entra se nem o XML nem o IPCP trouxerem (o DNS do IPCP é o do próprio gateway).

### Túnel morto e expiração

- **Echo:** com o túnel de pé, um Echo-Request sai a cada 10 s (o primeiro 10 s depois de abrir o túnel). Qualquer pacote LCP do gateway (Echo-Reply, Echo-Request dele etc.) zera a contagem. No terceiro tick seguido sem nenhum LCP do gateway o túnel cai, cerca de 30 s depois da última resposta, com o motivo `Tunnel dropped: no response from the gateway` (**rfc** para o echo; os 10 s e os 3 intervalos são escolha nossa, da spec).
- **Escrita travada:** toda escrita no túnel tem prazo de 3 intervalos de echo (30 s). Num TCP meio aberto com tráfego, o buffer de envio enche e a escrita travaria o laço, e com ele o echo; estourado o prazo, o túnel cai com `Tunnel dropped: write timed out`. Erro de escrita vira `Tunnel dropped: write failed: ...`.
- **TLS fechado e PPP encerrado:** EOF no stream vira `Tunnel dropped: connection closed by the gateway`, erro de leitura vira `Tunnel dropped: read failed: ...` e Terminate-Request do gateway vira `Tunnel dropped: the gateway terminated the PPP session`.
- **Expiração:** `expires_at` é o início do login + `auth-timeout` (push e SAML podem levar minutos antes do túnel). Ele dispara o evento `expiring` 15 min antes (ou logo ao conectar, se faltar menos que isso) e, no horário, encerra a sessão com o motivo `Session expired`. Sem `auth-timeout` (ou com `0`), não há aviso nem encerramento por tempo. Além de dormir até o próximo prazo, o Helper confere o relógio de parede a cada 10 s: o relógio monotônico para durante o sleep do macOS, e assim o aviso e a expiração saem no primeiro tick depois de acordar.
- Nos dois casos o teardown (utun, rotas, /32 do gateway, DNS) é imediato, sem logout: na queda o gateway não responde, na expiração ele já encerrou a sessão, e o prazo do logout só atrasaria a volta da rede. Com a Reconexão automática, a Sessão não termina aí: veja a próxima seção.

### Reconexão automática

Com `auto_reconnect` no `connect`, a queda do túnel e a expiração de uma Sessão que chegou a `connected` não a terminam: depois do teardown acima, o Helper tenta trazê-la de volta. A decisão e as alternativas estão no [ADR 0007](adr/0007-auto-reconnect.md); aqui, o que o Engine faz.

- **Reabrir o túnel.** Repete a configuração (seção 2) e o túnel (seção 3) com o mesmo `SVPNCOOKIE`, sem login novo. A configuração lida nessa abertura é a que vale: IP, rotas e DNS podem mudar.
- **Recusa e falha.** `GET /remote/fortisslvpn_xml` respondido com 3xx, 401 ou 403 é recusa da autenticação (`TunnelError::Refused`): o cookie já não vale. Qualquer outra coisa (rede, TLS, prazo, outro status HTTP, PPP) é falha, e a próxima tentativa segue a espera, sem login. Em dois FortiGate reais o gateway respondeu 302 já 2 s depois de o túnel fechar (**obs**, 2026-12-22), com login por senha e por SSO; só reabrir o túnel, portanto, não reconecta nesses gateways.
- **O que decide se o cookie sobrevive.** Segundo a documentação do FortiOS (não medido por nós além do 302 acima), `tunnel-connect-without-reauth` (desligada por padrão) deixa o cliente reabrir o túnel sem autenticar de novo, e `tunnel-user-session-timeout` (30 s por padrão) é quanto o gateway guarda a sessão depois da queda. Um gateway com a primeira ligada pode aceitar o cookie (**inf**).
- **Login em silêncio.** Com o cookie recusado, e só num Profile `auth: "password"` que conectou sem OTP e sem esperar push, o Engine refaz o `login` com as credenciais do `connect` (em memória, nunca em disco), troca o cookie e abre o túnel. Na expiração, o cookie já acabou e o Helper vai direto ao login. Profile SAML, ou com senha e OTP ou push, não refaz o login: a recusa termina a Sessão.
- **Espera pelo usuário encerra a reconexão.** No login em silêncio, o gateway que exige OTP sem push (`LoginError::NeedsOtp`) ou oferece push (`waiting-push`) encerra a reconexão, que nunca emite um estado `waiting-*`. O SAML não chega a rodar. Senha, OTP ou push recusados (`LoginError::Refused`) também encerram, sem outra tentativa, para o gateway não bloquear a conta. Falha de rede ou de prazo no login segue a espera.
- **`expires_at`.** Com o mesmo cookie, o `auth-timeout` da configuração conta do início do login original, e `expires_at` continua o mesmo; depois de um login em silêncio, conta do login novo. O `expiring` sai uma vez por `expires_at`. `since` e os contadores de tráfego recomeçam.
- **Tentativas.** A janela é de 5 minutos de Mac acordado, a primeira tentativa na hora e as seguintes depois de 1 s, dobrando até 15 s, ou logo depois de uma troca de rede. Até três logins em silêncio por janela. A janela só recomeça depois de o túnel ficar 1 minuto de pé. O OpenVPN tem uma [espera a mais](openvpn-protocol.md#reabertura-do-túnel).
- **`disconnect` e `cancel`** durante a reconexão param as tentativas e fazem o logout da seção 4 (prazo de 2 s; com o cookie já recusado, o erro é ignorado).


No contrato v2, essas quedas saem como `{"event":"state","state":"disconnected","reason":"...","cause":"tunnel-dropped"|"expired"|"login-failed"}`. `tunnel-dropped` e `expired` só aparecem quando uma sessão já conectada caiu ou expirou. `login-failed` marca a recusa do login pelo gateway (usuário ou senha, OTP, push negado ou expirado, desafio incompleto e SAML sem cookie de sessão), com a mesma razão de sempre. Os outros erros antes de conectar (rede, certificado não confiável, timeout do SAML, porta local ocupada) e a desconexão pedida pelo usuário não trazem `cause`. O aviso é o evento `{"v":2,"type":"event","event":"expiring","expires_at":"<RFC 3339>"}`, emitido uma vez por `expires_at` e não repetido a quem abrir o canal de eventos depois.

### Contrato do Helper na Reconexão automática

Este é o único lugar do contrato da Reconexão automática: o [protocolo Check Point](checkpoint-protocol.md) remete a ele.

- `connect` leva `auto_reconnect` (booleano; ausente vale `false`, e a GUI e a CLI mandam sempre o valor das settings). Desligada, a queda e a expiração terminam a Sessão como descrito acima.
- Enquanto o Helper tenta, o estado é `{"state":"connecting","profile_id":"<id>","resuming":true}`. `resuming` só sai quando é `true`, e não existe estado novo. Um `connect` nesse intervalo é recusado como numa conexão em andamento.
- `cause: expired` passa a dizer "precisa de um login que o Helper não faz sozinho": a expiração num Profile sem login em silêncio, a autenticação recusada num Profile sem ele, a senha recusada, ou que pode ter sido, também na renovação das chaves do OpenVPN, ou o gateway pedindo navegador, push, OTP ou um passo que o Engine não faz. `tunnel-dropped` fica para a janela que acabou sem o túnel voltar, para o teto de logins e para a queda que outra conexão repetiria, em que o Helper nem passa por `connecting`. Só o Engine OpenVPN reconhece uma queda dessas: um pacote que mostra que a compressão do gateway não serve, um gateway que não quer o cliente de volta, ou duas quedas seguidas sem resposta de um que pode estar com outra cifra. `login-failed` não muda, e `disconnect` e `cancel` não trazem `cause`.

| Situação | `cause` | `reason` |
|---|---|---|
| Expiração, Profile sem login em silêncio | `expired` | `Session expired` |
| Autenticação recusada, Profile sem login em silêncio | `expired` | `The session ended at the gateway; connect again to log in` |
| Login em silêncio pede navegador, push ou OTP | `expired` | `The gateway asked for <a browser login, a push approval ou an OTP code> to log in again; connect again` |
| OpenVPN: login em silêncio pede um passo por fora da senha | `expired` | `The gateway asked for a step that is not supported to log in again; connect again` |
| Login em silêncio recusado | `expired` | `The gateway refused the saved password; connect again` |
| OpenVPN: o gateway [fecha a conexão](openvpn-protocol.md#reabertura-do-túnel) depois da senha, no login em silêncio | `expired` | `The gateway may have refused the saved password; connect again` |
| OpenVPN: login recusado ao [renovar as chaves](openvpn-protocol.md#login-da-renovação) | `expired` | `Could not renew the keys: <motivo>; connect again`, com ` with a new code` se o login levou um código. Se o recusado é um token e há login em silêncio, ele vem antes |
| OpenVPN: queda depois de uma renovação que o gateway nunca usou, ou conexão TCP fechada antes de ele a usar | `expired` | `Tunnel dropped: <motivo da queda>: it may have refused the login when the keys were renewed; connect again`, com ` with a new code` se o login levou um código. O token, como acima |
| Túnel caiu de novo depois de 3 logins em silêncio na janela | `tunnel-dropped` | `The tunnel kept dropping after 3 automatic logins; connect again` |
| OpenVPN: o terceiro login em silêncio da janela falhou [depois de a senha sair](openvpn-protocol.md#reabertura-do-túnel) | `tunnel-dropped` | `Could not reconnect after 3 automatic logins: <último erro>` |
| Janela de 5 minutos sem o túnel voltar | `tunnel-dropped` | `Could not reconnect: <último erro>` |
| OpenVPN: o gateway comprime | `tunnel-dropped` | `Tunnel dropped: The gateway compresses packets, which is not supported` |
| OpenVPN: a opção de compressão do gateway não é a do arquivo | `tunnel-dropped` | `Tunnel dropped: The gateway's compression setting does not match the .ovpn file` |
| OpenVPN: o gateway [não quer o cliente de volta](openvpn-protocol.md#sondagem-queda-e-despedida) | `tunnel-dropped` | `Tunnel dropped: The gateway ended the session and does not want this client back`, com o texto dele no fim; na volta, com `Could not reconnect` no começo |
| OpenVPN: segunda queda seguida sem resposta, e o gateway pode estar com outra cifra | `tunnel-dropped` | `Tunnel dropped: <motivo da queda>: it may use the cipher <outra> instead of <a nossa>` |

## 4. Logout

`GET /remote/logout` com o cookie, no disconnect pedido pelo usuário, com prazo de 2 s (**obs**: o FortiClient chama no fim da sessão). Resposta e erro são ignorados. Queda do túnel e expiração não fazem logout; cancelar uma Reconexão automática em curso faz.

## O que ainda não está aqui

SAML embutido (sem `redirect`), echo imediato na troca de rede e no wake, DTLS, `tun`/`websocket` e IPv6.
