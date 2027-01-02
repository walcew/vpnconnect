# Protocolo OpenVPN no Engine

O que o Engine OpenVPN do Helper (`rust/helper/src/openvpn/`) implementa hoje: a conexão por UDP e por TCP, com os gateways do arquivo tentados um a um, o canal de controle, com a chave do `tls-auth`, do `tls-crypt` ou do `tls-crypt-v2` ou sem ela, o TLS e o login dentro dele, a configuração que o gateway manda, a renovação das chaves e o canal de dados com AES-GCM, ChaCha20-Poly1305 ou AES-CBC, com o enquadramento de compressão e sem nunca comprimir. Escrito a partir do rascunho público do protocolo ([openvpn-rfc](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html)) e da documentação do openvpn, que tem uma parte só do [tls-crypt-v2](https://github.com/OpenVPN/openvpn/blob/master/doc/tls-crypt-v2.txt). Nenhum código do openvpn, do openvpn3 ou de outro cliente foi copiado, traduzido ou linkado, como manda o [ADR 0011](adr/0011-openvpn-engine-and-ovpn-import.md).

Marcas: **rfc** = do rascunho; **doc** = da documentação do openvpn; **srv** = visto no servidor openvpn da comunidade, nas versões 2.7.10 e 2.4.12; **inf** = entendimento ou escolha nossa, ainda sem prova contra um servidor. O que o gateway falso dos testes (`rust/helper/src/testing/fake_openvpn.rs`) aceita não é prova: ele saiu da mesma leitura. A prova é o teste de [interoperabilidade](#conferido-com-o-openvpn-da-comunidade).

Os números são big-endian. O login e o túnel são a mesma conexão: não há cookie. Por TCP, fechá-la encerra a sessão; por UDP, é preciso [avisar](#sondagem-queda-e-despedida).

## Antes de conectar

O Profile traz o que a importação entendeu do Arquivo .ovpn, e o `connect` leva no corpo esse bloco (`profile.openvpn`), a senha (`password`) e as duas chaves em base64: `private_key`, a do certificado, e `control_key`, a do canal de controle.

O que ainda não é atendido é recusado na resposta do `connect`, sem nenhuma conexão, e também um bloco com gateway, rota, domínio, certificado, chave ou versão de TLS inválidos:

| O arquivo pede | Motivo |
|---|---|
| nenhuma [cifra que o Engine fala](#canal-de-dados) em `data-ciphers` | `None of the Profile's ciphers is supported: <lista>` |
| outro digest em `auth` | `The digest <nome> is not supported` |

A importação já recusa os dois: só chegam aqui num Profile mudado por fora.

## Gateways

O Engine tenta os `remote` na ordem do arquivo ou, com `remote-random`, numa ordem sorteada a cada vez (**doc**), misturando UDP e TCP. A [reabertura do túnel](#reabertura-do-túnel) segue a mesma ordem. O log diz qual está sendo tentado.

- Cada endereço tem o seu prazo e uma conexão só dele, com socket, id de sessão e proteção de controle novos. De um nome com vários endereços IPv4, todos são tentados, na ordem do sistema, antes do `remote` seguinte (**inf**).
- Só passa ao seguinte a falha de rede ou de prazo, inclusive a conexão fechada sem resposta. Senha, certificado ou configuração que não serve termina o login ali, para a senha recusada não ir a mais um gateway e bloquear a conta.
- Um código de uso único vai a um gateway só. Depois que ele saiu, qualquer falha termina o login, inclusive a de prazo.
- Por TCP, a conexão que cai depois de a senha sair também termina o login: pode ser a recusa dela, e o motivo diz isso. Só com certificado, ou se o gateway apenas se cala até o prazo, a vez passa ao seguinte (**inf**).
- Com um gateway só, o motivo é a falha dele. Com vários, `Could not connect to any gateway.` e o que houve com cada um.
- O endereço e a rota por fora do túnel são os do gateway que conectou.

## Ligação

Só por IPv4: a rota até o gateway por fora do túnel não leva IPv6. De um nome com os dois endereços, o Engine usa o IPv4; sem nenhum, é erro.

- **UDP.** Cada pacote do protocolo é um datagrama, sem nada a mais (**rfc**). O socket é ligado ao gateway e só recebe dele. Se não há ninguém na porta, o sistema devolve o aviso do ICMP como erro: antes da primeira resposta, o gateway conta como inalcançável e a vez passa ao seguinte; depois dela, o erro é ignorado, e quem derruba a Sessão é o silêncio.
- **TCP.** Cada pacote vai atrás do tamanho dele, em 16 bits, que não conta os próprios 2 bytes (**rfc**). A ligação sai sem o algoritmo de Nagle, porque cada pacote é uma escrita. Quando uma escrita falha, o Engine ainda lê o que o gateway mandou antes de fechar, porque ali pode estar a recusa do login.

## Canal de controle

O primeiro byte de todo pacote tem o tipo nos 5 bits altos e o id da chave nos 3 baixos (**rfc**). A primeira chave é a 0, e cada [renovação](#renovação-das-chaves) passa à seguinte, de 1 a 7 e de volta ao 1.

| Tipo | Nome | Uso |
|---|---|---|
| 3 | `CONTROL_SOFT_RESET_V1` | começa uma [renovação das chaves](#renovação-das-chaves), dos dois lados |
| 4 | `CONTROL_V1` | leva um pedaço do TLS |
| 5 | `ACK_V1` | só confirma |
| 6 | `DATA_V1` | dados |
| 7 | `CONTROL_HARD_RESET_CLIENT_V2` | o cliente abre a sessão |
| 8 | `CONTROL_HARD_RESET_SERVER_V2` | o gateway responde |
| 9 | `DATA_V2` | dados, com o id do par |
| 10 | `CONTROL_HARD_RESET_CLIENT_V3` | o cliente abre a sessão com `tls-crypt-v2` |
| 11 | `CONTROL_WKC_V1` | um `CONTROL_V1` com a chave embrulhada do `tls-crypt-v2` |

Um pacote de controle, sem a [proteção da chave](#chave-do-canal-de-controle) (**rfc**):

| Bytes | Campo |
|---|---|
| 1 | tipo e id da chave |
| 8 | id da sessão de quem manda, sorteado por cada lado |
| 1 | quantas confirmações vêm a seguir |
| 4 × n | os números confirmados |
| 8 | id da sessão do outro lado, só quando há confirmação |
| 4 | número deste pacote, a partir de 0; o `ACK_V1` não tem |
| resto | bytes do TLS; vazio nos resets, salvo o do gateway no `tls-crypt-v2` |

- O cliente manda o reset, o gateway responde com o dele, e só então o TLS começa. Os bytes do TLS vão em pedaços de até 1100, com até 4 pacotes sem confirmação (**inf**).
- **Janela.** Só saem números até 3 à frente do mais velho sem confirmação, porque o outro lado guarda poucos fora de ordem.
- **Reenvio, só por UDP.** O que o gateway não confirma sai de novo depois de 0,5 s, e a espera dobra a cada vez, até 8 s (**inf**). O número do pacote é o mesmo; a [proteção da chave](#chave-do-canal-de-controle) e as confirmações são as do momento (**rfc**).
- **Ordem.** Um número à frente do esperado é guardado, até 16 deles, e o TLS é entregue em ordem. O que passa da janela não é confirmado, e o gateway o manda de novo. Um repetido é confirmado de novo e não é lido outra vez.
- **Confirmações.** Todo pacote leva as últimas, da mais nova para a mais velha: até 4 com o TLS e até 8 sozinhas (**rfc**). Uma perdida não custa um reenvio. Por UDP isso é preciso: o 2.7 responde ao reset sem guardar nada e só cria a sessão com um pacote que confirme a resposta dele (**srv**).
- **Descarte.** Pacote de outra sessão é ignorado. Por UDP, também o malformado, que qualquer um pode mandar; por TCP, ele é erro.
- As confirmações do gateway podem vir num pacote só delas ou junto do TLS, e um número já confirmado pode voltar: o 2.7 repete os últimos em cada pacote, do mais novo para o mais velho, e o 2.4 manda cada um uma vez (**srv**).

## Chave do canal de controle

Com `tls-auth`, `tls-crypt` ou `tls-crypt-v2` no arquivo, todo pacote de controle leva uma autenticação feita com a chave dele. Os de dados, não. É uma camada à parte (`wrap.rs`): protege o pacote pronto, no envio, e confere o que chega antes de qualquer leitura.

A chave estática tem 256 bytes, em duas metades; cada metade, 64 bytes de cifra e 64 de autenticação, de que se usa só o começo (**srv**). Qual metade vale para cada sentido:

| Opção | Do cliente para o gateway | Do gateway para o cliente |
|---|---|---|
| `tls-auth` sem direção | primeira | primeira |
| `tls-auth` com `key-direction 0` | primeira | segunda |
| `tls-auth` com `key-direction 1` | segunda | primeira |
| `tls-crypt` e `tls-crypt-v2` | segunda | primeira |

Entre a sessão e o resto do pacote entram estes campos (**rfc**):

| Opção | Campos, na ordem | Resto do pacote |
|---|---|---|
| `tls-auth` | HMAC, número (4), horário (4) | às claras |
| `tls-crypt` | número (4), horário (4), HMAC (32) | cifrado com AES-256-CTR |

- **`tls-auth`.** O HMAC é o do `auth` do arquivo: SHA-1, que é o padrão, SHA-256, SHA-384 ou SHA-512, com uma chave do mesmo tamanho dele. Cobre número e horário, tipo e sessão, e o resto, nesta ordem (**rfc**, **srv**).
- **`tls-crypt`.** O HMAC é sempre SHA-256, sobre tipo e sessão, número e horário, e o resto ainda às claras. Os 16 primeiros bytes dele são o vetor inicial da cifra (**rfc**, **srv**). Por isso o pacote que chega só se confere depois de decifrado, e nada dele é lido antes.
- **`tls-crypt-v2`.** A chave do arquivo são os 256 bytes deste cliente, usados como no `tls-crypt`, e os mesmos embrulhados com uma chave que só o gateway tem. O cliente abre a sessão com o tipo 10 e a chave embrulhada no fim do pacote, às claras. O 2.4 não o conhece (**doc**, **srv**).
- **A chave embrulhada de novo.** O número do primeiro pacote no `tls-crypt-v2` é `0x0f000000`, e os seguintes continuam a partir dele: diz ao gateway que o cliente sabe repetir a chave. Se o conteúdo da resposta dele, uma lista de tipo (2), tamanho (2) e valor, traz a opção 1 com o bit 0, o pacote seguinte é um `CONTROL_WKC_V1` sem TLS, com a confirmação e a chave no fim (**rfc**). Por UDP o 2.7 sempre pede, com ou sem `force-cookie`; por TCP, nunca (**srv**). O reset reenviado continua a contagem, e o começo `0x0f0000` não muda (**rfc**).
- **Repetição.** O número é desta camada, separado do número do pacote de controle: começa em 1 e sobe a cada envio, e o horário, em segundos, é o do começo da conexão. Do gateway vale a mesma janela de 64 do canal de dados, que recomeça quando o horário avança (**inf**; o rascunho sugere 32).
- **Descarte.** Pacote que não confere ou é repetido é ignorado, não derruba a Sessão e não conta como sinal do gateway.
- **Chave errada.** O gateway não diz nada: por TCP, o openvpn só fecha a conexão; por UDP, se cala até o prazo (**srv**). Se o login acaba antes da primeira resposta autêntica, o motivo termina em `the tls-crypt key in the .ovpn file may be wrong`; no `tls-auth`, cita também o `key-direction` e o `auth`.

## TLS

É um TLS comum, com o Engine no papel de cliente, na versão 1.2 ou 1.3 (só a 1.3 se o arquivo tem `tls-version-min 1.3`). Não leva o nome do gateway (SNI) e não retoma sessão. O certificado do cliente vai quando o arquivo tem um.

No TLS 1.3 o cliente termina antes de o gateway conferir esse certificado. Por isso a mensagem de chaves, que leva a senha, só sai depois que o gateway confirma o último pacote do cliente no TLS.

Quando o gateway recusa o certificado, só o 2.7 por TCP diz, com o alerta do TLS, e o login termina ali. O 2.4 por TCP fecha a conexão, e por UDP os dois se calam sem confirmar o pacote que o levou (**srv**). Isso não se distingue de uma falha de rede, e a vez passa ao gateway seguinte; por UDP, o motivo cita o certificado, no prazo de 15 s.

O certificado do gateway passa por estas conferências, e cada recusa tem a sua mensagem:

- A cadeia tem de chegar à autoridade do arquivo, a única que vale, dentro da validade. O nome do host não conta.
- Um certificado que se declara só de cliente é sempre recusado. Um que não declara o uso passa, salvo com `remote-cert-tls server` no arquivo, que exige o de servidor (**doc**).
- `verify-x509-name` compara o sujeito inteiro (`C=BR, O=Example, CN=vpn.example`), o CN ou o começo do CN (**doc**).
- O sujeito leva os nomes curtos do `openssl` (`GN`, `SN`, `UID`, `street`, `emailAddress`), conferidos com o comando dele.
- RSA abaixo de 2048 bits e assinatura com SHA-1 ou MD5 são recusados. Um gateway que só fala TLS anterior ao 1.2, também.
- A assinatura do próprio certificado do gateway conta mesmo quando ele é autoassinado. Um algoritmo que o rustls não confere, como o SHA-224, é recusado.
- O certificado do gateway tem de ser X.509 versão 3. O de versão 1, que o `openssl x509 -req` antigo emite quando não recebe extensões, é recusado.
- Um certificado de autoridade (`CA:TRUE`) não serve de certificado do gateway, nem um com extensão crítica desconhecida.

## Troca de chaves e login

Dentro do TLS, cada mensagem é um registro. A primeira do cliente é a mensagem de chaves, "método 2" (**rfc**):

| Bytes | Campo |
|---|---|
| 4 | zeros |
| 1 | `2`, o método |
| 48 | segredo inicial, sorteado; só o cliente manda |
| 32 | `random1`, sorteado |
| 32 | `random2`, sorteado |
| 2 + n | linha de opções |
| 2 + n | usuário |
| 2 + n | senha |
| 2 + n | informações do cliente |

Cada texto leva antes o tamanho em 16 bits, com o NUL do fim na conta; o vazio é só o tamanho 0. No login só por certificado, usuário e senha vão vazios.

A linha de opções descreve a configuração, e o gateway só registra as diferenças (**doc**): `V4,dev-type tun,tun-mtu 1500,proto UDPv4,cipher AES-256-GCM,auth [null-digest],keysize 256,key-method 2,tls-client`, com `TCPv4_CLIENT` por TCP, e com a cifra de reserva do arquivo ou, sem uma que o Engine conheça, a que ele prefere. Em CBC, `auth` é o digest do HMAC, como `SHA1`. Com qualquer enquadramento de compressão no arquivo, entra `comp-lzo` depois do `proto`: é assim que o 2.7 com `compress migrate` sabe que deve mandar o `compress stub-v2` (**srv**). Com a mesma configuração dos dois lados, o 2.4 não vê diferença na cifra, no `auth` nem no `keysize` (**srv**). O 2.4 avisa também da falta do `link-mtu` e, com a chave dele, do `tls-auth`, que o Engine não manda (**srv**).

As informações do cliente são linhas `NOME=valor`:

| Nome | Valor |
|---|---|
| `IV_GUI_VER` | `VPN Connect <versão>` |
| `IV_PROTO` | `138`: dados com o id do par (bit 1), chaves pelo exportador do TLS (bit 3) e aviso de saída pelo canal de controle (bit 7) |
| `IV_NCP` | `2`, só se a AES-256-GCM e a AES-128-GCM são oferecidas; é como um gateway antigo sabe que pode escolher entre elas (**srv**, no 2.4) |
| `IV_CIPHERS` | as [cifras oferecidas](#canal-de-dados), como `AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305` |
| `IV_LZO_STUB`, `IV_COMP_STUB`, `IV_COMP_STUBv2` | `1`, sempre: o Engine entende os três [enquadramentos](#enquadramento-de-compressão), mesmo que o arquivo não os peça |

O `IV_SSO`, que diria quais logins por fora da senha o Engine faz, não vai, nem o bit 4 do `IV_PROTO`, do `AUTH_PENDING` com prazo: ele não faz nenhum (**doc**). Os nomes que prometem compressão (`IV_LZO`, `IV_LZ4`, `IV_LZ4v2`) nunca vão.

O endereço físico da placa (`IV_HWADDR`) nunca vai. `IV_VER` também não, porque diria a versão do openvpn, que não é o que roda aqui, nem `IV_PLAT`, o sistema, de que o login não precisa (**srv**).

A resposta do gateway tem a mesma forma, sem o segredo inicial. O Engine usa os dois `random` e, da linha de opções, só a `cipher`, para a [escolha da cifra](#configuração); um 2.7 sem `cipher` na configuração não a manda (**srv**). Depois dela o cliente manda `PUSH_REQUEST` e repete a cada 1 s (**inf**), até a configuração chegar: o gateway que ainda consulta outro servidor sobre o login não responde ao pedido, nem depois de decidir (**srv**). Toda mensagem de texto termina em NUL.

| Mensagem do gateway | O que acontece |
|---|---|
| `PUSH_REPLY,...` | a configuração, abaixo |
| `AUTH_FAILED` ou `AUTH_FAILED,<motivo>` | login recusado: `cause: login-failed` |
| `AUTH_FAILED,Data channel cipher negotiation failed...` | o gateway não fala nenhuma das cifras oferecidas, como faz o 2.7 (**srv**): erro com os nomes delas e com a da linha de opções dele, sem `cause` |
| `AUTH_FAILED,CRV1:...` | pede um [código depois da senha](#código-como-segundo-fator) |
| `AUTH_PENDING`, `INFO_PRE,...`, `INFO,...` ou `CR_TEXT...` | pede um [passo por fora da senha](#login-pelo-navegador): erro claro, sem `cause` |
| outra | só o nome dela vai para o log |

A recusa do login pode chegar antes do `PUSH_REQUEST`: o 2.7 a manda logo depois da mensagem de chaves, e o 2.4, só em resposta ao pedido (**srv**).

Falha de rede, de prazo ou de certificado nunca leva `login-failed`. Os prazos são de 15 s para a conexão e o TLS, e de 60 s para o resto, por endereço de gateway (**inf**).

### Código como segundo fator

**Junto da senha.** Com `static-challenge` no arquivo, o código vem no campo `otp` do `connect`, e a senha da mensagem de chaves é `SCRV1:<senha>:<código>`, os dois em base64 (**doc**, **srv**). Sem ele, o login termina sem nenhuma conexão. O texto e o `echo` do arquivo são da janela. Num Profile só com certificado o `static-challenge` não vale, porque não há senha.

**No meio do login.** O gateway aceita a senha e a recusa mesmo assim, com o pedido no motivo (**doc**, **srv**):

```
AUTH_FAILED,CRV1:<opções>:<state_id>:<usuário em base64>:<texto>
```

- O Engine emite `waiting-otp` com o texto em `prompt`, sem caracteres de controle e com até 200 caracteres. O código chega pelo [comando `otp`](checkpoint-protocol.md#comando-otp), como no Check Point, com o mesmo prazo de 300 s e o mesmo cancelamento.
- A resposta é outro login, numa conexão nova com o mesmo endereço do mesmo gateway: o usuário é o do pedido, e a senha, `CRV1::<state_id>::<código>`, sem base64 (**doc**, **srv**).
- Das opções, separadas por vírgula, o `R` diz que há resposta a dar. Sem ele, o texto é só o motivo da recusa, com `cause: login-failed`. O `E` deixa o código à mostra enquanto se digita; sem ele, o `waiting-otp` leva `hidden: true` (**doc**).
- Outro CRV1 em resposta ao código é mais um passo, até 5 por login (**inf**). Uma recusa comum é o código errado: `cause: login-failed`.
- Um pedido malformado, ou um `CRV1` fora desse formato, termina o login sem mostrar o conteúdo, que traz o `state_id`.
- Se a conexão nova falha, o login acaba: nenhum outro gateway conhece o pedido.

O código, a senha e o `state_id` nunca vão a log nem a evento. Um login que levou código não se refaz em silêncio, e um login em silêncio que recebe o CRV1 ou o pedido de um [passo por fora da senha](#login-pelo-navegador) encerra a reconexão com `cause: expired`.

### Login pelo navegador

Não é atendido. O gateway manda `AUTH_PENDING` e, logo depois, `INFO_PRE` com o que fazer: `WEB_AUTH:<opções>:<url>` ou `OPEN_URL:<url>` para o navegador, `CR_TEXT:<opções>:<texto>` para um código por essa mesma conexão (**doc**). A primeira delas já termina o login, na hora, com `The gateway requires another login step, such as signing in through the browser, which is not supported`. O 2.7 pede isso mesmo a um cliente sem `IV_SSO`, se quem decide o login mandar (**srv**); o 2.4 não tem esse pedido. O `NOTIFY`, que só pede para esperar, termina do mesmo jeito (**inf**).

## Chaves do canal de dados

São 256 bytes: 64 de cifra e 64 de autenticação do cliente para o gateway, e depois o mesmo para a volta. Saem de uma de duas formas:

- **Exportador do TLS** (RFC 5705), com o rótulo `EXPORTER-OpenVPN-datakeys` e sem contexto, quando o gateway manda `protocol-flags` com `tls-ekm` (**srv**, no 2.7) ou `key-derivation tls-ekm`, que o 2.7 usa com quem não anuncia o bit 7 (**srv**).
- **PRF**, nos outros casos, como no 2.4 (**srv**). É a do TLS 1.0 (RFC 2246): MD5 com a primeira metade do segredo e SHA-1 com a segunda, em XOR.

```
mestre = PRF(segredo inicial, "OpenVPN master secret", random1 do cliente + random1 do gateway)          48 bytes
chaves = PRF(mestre, "OpenVPN key expansion", random2 do cliente + random2 do gateway
                                              + sessão do cliente + sessão do gateway)                   256 bytes
```

O rascunho erra esta parte: a expansão parte do `mestre` e leva também os ids de sessão do canal de controle (**srv**).

## Configuração

`PUSH_REPLY` traz as opções separadas por vírgula. Uma configuração grande vem em várias mensagens: `push-continuation 2` diz que falta parte, e `push-continuation 1`, que é a última (**srv**). O total é limitado a 256 KiB, o que dá para milhares de rotas.

| Opção | Efeito |
|---|---|
| `ifconfig <ip> <máscara ou par>` | o endereço do túnel; sem ela o login falha |
| `route <rede> [máscara] [gateway]` | rota pelo túnel; sem máscara, um endereço só |
| `route-gateway <ip>` | o endereço que, no lugar do gateway de uma `route`, também quer dizer o túnel |
| `redirect-gateway` | Full tunnel, salvo com a opção `!ipv4` |
| `dhcp-option DNS <ip>` | servidor de DNS |
| `dhcp-option DOMAIN`, `DOMAIN-SEARCH` ou `ADAPTER_DOMAIN_SUFFIX` | sufixo do split DNS |
| `tun-mtu <n>` | o MTU, entre 576 e o teto da cifra em uso |
| `ping <s>`, `ping-restart <s>` | a sondagem e o prazo sem resposta |
| `peer-id <n>` | o id do par; com ele os dados saem em `DATA_V2` |
| `cipher <nome>` | a cifra, que tem de ser uma das oferecidas ou a de reserva |
| `key-derivation`, `protocol-flags` | de onde saem as chaves e, com `cc-exit`, por onde vai o aviso de saída |
| `reneg-sec <s>` | o prazo da [renovação das chaves](#renovação-das-chaves); 0 a deixa só com o gateway |
| `auth-token <token>`, `auth-token-user <usuário em base64>` | o [login das renovações](#login-da-renovação), no lugar da senha; nunca vão para o log |
| `explicit-exit-notify [n]` | quantos avisos de saída vão pelo canal de dados; 0 não avisa |
| `comp-lzo no`, `compress`, `compress stub`, `compress stub-v2` | o [enquadramento](#enquadramento-de-compressão), no lugar do que está no arquivo |
| `comp-lzo` e `compress` com outro valor | compressão de verdade: o login termina com `The gateway requires compression (<opção>), which is not supported` |

- **Topologia.** O segundo valor do `ifconfig` é a máscara na topologia `subnet` e o endereço do par em `net30` e ponto a ponto. O Engine decide pelo valor: máscara é o que começa com 255 (**inf**). Sem `topology` na configuração dele, o 2.7 usa `subnet` e o 2.4, `net30`, com uma `route` só para o endereço do servidor (**srv**). A rede do túnel, ou só o par, entra nas rotas.
- **Por onde a rota sai.** Vão pelo túnel a rota sem gateway, a com `default` ou `vpn_gateway`, e a que aponta para o par, para o `route-gateway` ou para a rede do túnel. As outras, por fora da VPN, são ignoradas.
- **O arquivo soma.** As rotas, o DNS e os sufixos dele entram depois dos do gateway. `tun-mtu`, `ping`, `ping-restart`, `reneg-sec` e `explicit-exit-notify` dele só valem se o gateway não mandar os seus. Com `route-nopull`, as rotas, o DNS e o `redirect-gateway` do gateway são ignorados.
- **O Profile prevalece.** As Redes pela VPN substituem as rotas, e os domínios, os sufixos; isso é da camada de rede, igual nos três Engines.
- **Cifra.** A de reserva é a `data-ciphers-fallback` do arquivo ou, sem ela, a `cipher`. A que o gateway manda tem de ser uma das oferecidas ou a de reserva; outra é erro, e o motivo cita o nome dela. Se ele não mandar nenhuma:
  - com o `IV_NCP=2`, ele não negocia, e a cifra dele é a da linha de opções, que passa pela mesma conferência. Assim um 2.4 com `ncp-disable` em BF-CBC termina com `The gateway picked the cipher BF-CBC, which is weak or not supported` (**srv**). Se a linha não disser nenhuma, vale a de reserva ou, sem ela, a da linha do cliente;
  - sem o `IV_NCP=2`, vale a da linha do cliente, que é a de reserva ou, sem uma no arquivo, a primeira oferecida: o 2.4 já usa essa cifra ou passa a ela sem avisar (**srv**). A exceção é a da linha do gateway ter sido oferecida e a do cliente não ser a AES-256-GCM nem a AES-128-GCM, as duas da lista padrão do 2.4 (**doc**): ele fica com a dele, e o Engine também (**srv**). Um 2.4 com outra lista pode desmentir essa escolha (**inf**). Uma de reserva que o Engine não fala é erro.
- **Cifra errada.** No último caso o Engine só sabe que acertou quando chega um pacote válido. Se ele já mandou algum e o túnel cai sem isso, o motivo diz qual outra cifra pode ser: `it may use the cipher AES-256-CBC instead of AES-192-GCM`. Uma queda assim também pode ser só da rede, e a Reconexão automática tenta de novo; a segunda seguida encerra a Sessão com esse motivo.
- **O que fica de fora** vai para o log numa linha por motivo: IPv6, rota por fora da VPN, DNS que não é IPv4, domínio inválido. A linha mostra até 20 opções e quantas mais houve. De uma opção sem uso aqui só o nome aparece, porque o valor pode ser segredo.
- **MTU.** O teto faz o pacote cifrado caber na rede física sem fragmentar. Por UDP, ela é a de 1492 do PPPoE: saem os 28 do IP e do UDP, e o datagrama tem até 1464 bytes. Por TCP, que se ajusta sozinho, é a de 1500: saem os 52 do IP e do TCP com as opções e os 2 do tamanho, o que dá 1446. Disso saem ainda, conforme a cifra, os bytes do [canal de dados](#canal-de-dados), e mais 1 com o enquadramento do `comp-lzo no` ou do `compress`. Isso ocupa o lugar do `mssfix`, que não tem efeito aqui. Nos dois sentidos, nenhum datagrama passou de 1464 (**srv**).

| Cifra | Por UDP | Por TCP |
|---|---|---|
| AES-GCM e ChaCha20-Poly1305 | 1440 | 1422 |
| AES-CBC com SHA-1 | 1419 | 1387 |
| AES-CBC com SHA-256 | 1403 | 1387 |
| AES-CBC com SHA-384 | 1387 | 1371 |
| AES-CBC com SHA-512 | 1371 | 1355 |

## Canal de dados

As cifras que o Engine fala, na ordem em que as oferece: `AES-256-GCM`, `AES-128-GCM`, `CHACHA20-POLY1305`, `AES-192-GCM`, `AES-256-CBC`, `AES-192-CBC` e `AES-128-CBC`. Só oferece as que o `data-ciphers` do arquivo lista. Sem a lista, oferece as três primeiras, que são o padrão do protocolo (**doc**), e a de reserva do arquivo, que num arquivo antigo é a única (**inf**).

Todo pacote começa com o tipo (6 ou 9) e o id da chave, num byte, e, no `DATA_V2`, o id do par, em 3. O número começa em 1. O que vem depois depende da cifra.

**AES-GCM e ChaCha20-Poly1305** usam o começo dos 64 bytes de cifra do sentido, do tamanho da chave, e um nonce de 12 bytes: o número do pacote e os 8 primeiros dos 64 bytes de autenticação (**rfc**, **srv**).

| Bytes | Campo |
|---|---|
| 4 | número do pacote |
| 16 | autenticação da cifra |
| resto | o conteúdo cifrado |

A autenticação cobre também o número e, no `DATA_V2`, o primeiro byte e o id do par (**rfc**).

**AES-CBC** usa a mesma parte da cifra e, para o HMAC, o começo dos 64 bytes de autenticação do sentido, do tamanho do digest (**srv**). O digest é o `auth` do arquivo: SHA-1, que é o padrão, SHA-256, SHA-384 ou SHA-512.

| Bytes | Campo |
|---|---|
| 20 a 64 | HMAC do que vem depois dele |
| 16 | vetor inicial, sorteado em cada pacote |
| resto | cifrado: o número do pacote (4), o conteúdo e de 1 a 16 bytes de preenchimento (PKCS#7) |

- O HMAC não cobre o primeiro byte nem o id do par (**rfc**, **srv**). É conferido antes de decifrar e em tempo constante.
- Um pacote autêntico que não forma blocos inteiros, ou com o preenchimento errado, é descartado como o falso.

Em todas:

- **Repetição.** Para cada chave, o Engine guarda o maior número recebido e quais dos 64 até ele já vieram. Repetido ou mais velho que isso é descartado, e também o que não passa na autenticação.
- Só IPv4 chega à interface.
- Um número nunca se repete com a mesma chave. Depois de 2²⁹ pacotes o Engine pede chaves novas, bem antes dos 2³² − 1 que cabem no campo (**inf**). Se elas não vierem até lá, a Sessão cai com `Tunnel dropped: The keys ran out of packet numbers before the gateway renewed them`.

### Enquadramento de compressão

O Engine nunca comprime, mas um gateway com uma opção de compressão espera os bytes que ela põe no pacote. Vale a que o gateway manda e, se ele não mandar nenhuma, a do arquivo. O conteúdo enquadrado é o que a cifra protege: em CBC, ele vem depois do número (**srv**). A sondagem e o aviso de saída também o levam (**srv**).

| Opção | Conteúdo de um pacote sem compressão |
|---|---|
| nenhuma | o pacote |
| `comp-lzo no` | `fa` e o pacote |
| `compress` ou `compress stub` | `fb`, o pacote sem o primeiro byte, e esse byte no fim |
| `compress stub-v2` | o pacote; só um que começasse com `50` levaria antes `50 00`, e nem IPv4 nem aviso começa assim |

Esses bytes não estão no rascunho: foram conferidos nos dois servidores (**srv**), salvo o `50 00`, que o servidor nunca precisou mandar (**inf**).

Um pacote que não serve encerra a Sessão, e a Reconexão automática não insiste, porque daria no mesmo. O gateway está vivo: por UDP, o Engine o [avisa da saída](#sondagem-queda-e-despedida).

- **Comprimido:** `Tunnel dropped: The gateway compresses packets, which is not supported`. Acontece com um 2.4 com `comp-lzo yes` ou `compress lz4` que não manda a opção ao cliente: ele comprime só os pacotes maiores que se repetem (**srv**), e descartá-los deixaria a Sessão no ar perdendo parte do tráfego. O comprimido começa com `66` (LZO), `69` (LZ4) ou `50` e um algoritmo diferente de `00`. Sem byte na frente, `66` e `69` também podem ser um IPv6, que se reconhece pelo tamanho que ele declara.
- **Com outro enquadramento**, sem compressão: `Tunnel dropped: The gateway's compression setting does not match the .ovpn file`. Acontece com um servidor com `comp-lzo` que não manda a opção, e um arquivo sem ela. Ele descarta os pacotes do cliente (**srv**, no 2.4), e a sondagem dele já mostra o enquadramento (**srv**).

## Renovação das chaves

Corre junto do túnel, na mesma sessão. Os pacotes e a sondagem não esperam por ela.

1. Quem pede manda `CONTROL_SOFT_RESET_V1` com o próximo id de chave, e o outro lado responde com o dele (**rfc**, **srv**). Os ids de sessão continuam, e os números do canal de controle recomeçam do 0 para a chave nova. O contador da [chave do canal de controle](#chave-do-canal-de-controle) não recomeça: ele é da conexão (**srv**).
2. Um TLS novo, com as mesmas conferências, e a mensagem de chaves nos dois sentidos. Não há `PUSH_REQUEST`: a cifra, o digest, o enquadramento, o id do par e de onde saem as chaves seguem os da primeira (**srv**).
3. A linha de opções e o `IV_CIPHERS` só citam a cifra em uso, e o `IV_NCP` só vai se ela é a AES-256-GCM ou a AES-128-GCM e as duas foram oferecidas, para o gateway não escolher outra (**inf**).

**Quando.** O Engine pede no prazo do `reneg-sec`, o do gateway ou, sem ele, o do arquivo; sem nenhum, 3600 s (**doc**). `0` deixa o pedido só com o gateway. Ele espera 1 s a mais, para não pedir junto de um gateway com o mesmo prazo (**inf**). Se os dois pedem ao mesmo tempo, o id é o mesmo, e cada pedido vale de resposta ao outro (**inf**).

**O pedido cedo demais.** O 2.7 ignora, sem dizer nada, um pedido do cliente enquanto ele mesmo ainda não passou à chave em uso (**srv**). Por UDP o reenvio resolve. Por TCP, o Engine manda o pedido de novo se o do gateway chega com a tentativa ainda aberta, porque o gateway espera por ele até fechar a conexão (**srv**); sem isso, vale a tentativa seguinte.

**Qual chave manda.**

- Os dois servidores seguem mandando com a anterior por um tempo depois de ter a nova: o menor entre o `hand-window`, de 60 s, e a metade do `reneg-sec` (**srv**).
- O Engine manda com a anterior até receber o primeiro pacote com a nova, porque o gateway pode ainda estar decidindo o login. Se não chega nenhum pacote dele em 60 s, passa à nova (**inf**). Ele também passa quando outra renovação começa, porque o gateway só guarda duas chaves.
- O 2.4 que deixa a decisão do login para depois passa à chave nova em até 60 s, com o `hand-window` padrão. Com um de poucos segundos, só quando a renovação seguinte começa (**srv**). Até lá, os dois lados seguem com a anterior.
- Se a renovação foi pela conta de pacotes, a anterior já passou dela e pode ir até 2³¹, a metade dos números. Ali o Engine começa outra renovação (**inf**). Com os maiores pacotes, são entre 2³⁷ e 2³⁸ blocos, acima dos 2³⁶ que a conta de 2²⁹ respeita no AES-GCM: a vantagem de quem ataca a cifra passa dos 2⁻⁵⁷ desse limite a uns 2⁻⁵⁴. Sem a folga, o tráfego se perderia com uma chave que o gateway ainda não aceita.
- Para receber valem as duas, cada uma com o contador e a janela de repetição dela.
- A anterior é apagada 3600 s depois do pedido, o `tran-window` do openvpn (**doc**), ou quando a renovação seguinte termina.

**Sem resposta.** Cada tentativa tem 60 s. Passado o prazo, sai outra, enquanto a chave em uso vale: 3600 s desde a primeira. Depois, a Sessão cai com `Tunnel dropped: Could not renew the keys: The gateway did not answer in time`. Se a senha já tinha ido, não há outra tentativa, que a repetiria a cada 60 s sem saber se ela foi recusada: a queda é na hora, e o motivo acrescenta `it may have refused the login` (**inf**). Nos dois casos é uma queda comum, e a Reconexão automática age. O silêncio costuma ser da rede, porque nenhum dos dois servidores recusa assim (**srv**), e o login dela tem resposta: se o gateway recusar a senha, ela para ali.

### Login da renovação

O gateway confere o login de novo em cada uma (**srv**). O Engine manda:

- **o token**, se o gateway mandou um `auth-token`, com o usuário do `auth-token-user` ou, sem ele, o de sempre. O 2.7 com `auth-gen-token` manda outro depois de cada renovação, num `PUSH_REPLY` avulso, e o 2.4 usa o mesmo até o fim (**srv**);
- **a senha da Sessão**, sem token. Se o login levou um código, vai só a senha: o código já foi usado, e um repetido poderia bloquear a conta (**inf**).

Token e senha ficam só na memória do Helper, e nunca vão a log nem a evento.

**Recusa.** O 2.7 responde com `AUTH_FAILED` (**srv**), e o mesmo vale para um CRV1 ou um passo por fora da senha (**inf**). O que acontece depende do que foi recusado:

- **A senha:** a Sessão termina com `cause: expired` e `Could not renew the keys: <motivo>; connect again`, com ` with a new code` no fim se o login da Sessão levou um código. A Reconexão automática não age, para não repetir em silêncio uma senha recusada.
- **O token:** ele expirou, e isso não é uma senha recusada. Num Profile com senha que conectou sem código, a Reconexão automática refaz o login em silêncio com ela (**srv**). Com código, ou com a Reconexão automática desligada, a Sessão termina com o mesmo motivo. Num Profile só com certificado, é uma queda comum.

**Falha do TLS novo**, como um certificado do gateway que não confere: nada foi recusado, e a senha nem saiu. É uma queda comum, `Tunnel dropped: Could not renew the keys: <motivo>`, e a Reconexão automática age (**inf**).

**O 2.4 não diz que recusou**: termina a troca, segue com a chave anterior e, na renovação seguinte, encerra o cliente; por UDP, só se cala (**srv**). Se, 90 s depois da renovação, o gateway ainda manda com a chave anterior e então o túnel cai, o Engine conta a queda como recusa: da senha, com `cause: expired` e `it may have refused the login when the keys were renewed; connect again` no fim do motivo, também com ` with a new code` se o login levou um código (**inf**); ou do token, com o efeito dele, acima (**srv**).

**O limite disso.** O 2.4 que [deixa a decisão do login para depois](#renovação-das-chaves) e tem um `hand-window` de poucos segundos dá o mesmo sinal com o login aceito (**srv**), e o Engine não tem como separar os dois. Nesse gateway, num Profile com senha e sem token, de 90 s depois de cada renovação até a seguinte, qualquer queda termina a Sessão assim, mesmo a que é só da rede, e a Reconexão automática não age. Com o `hand-window` padrão isso não acontece: ele passa à chave nova antes dos 90 s (**srv**). A alternativa seria repetir em silêncio uma senha que pode ter sido recusada.

**Conexão fechada.** Por TCP, o gateway também pode recusar fechando a conexão, como no [primeiro login](#gateways). Se ela se fecha depois de o login da renovação sair e antes de o gateway usar a chave nova, conta como recusa, com o mesmo fim de motivo (**inf**). O token só conta assim até a mensagem de chaves do gateway: depois dela é uma queda comum, e ele vai de novo na volta. O custo: o servidor da comunidade leva [até 60 s](#renovação-das-chaves) para usar a chave nova, e o que recomeça nesse minuto termina a Sessão que só tem a senha.

## Sondagem, queda e despedida

A sondagem é um pacote de dados com este conteúdo no lugar do IP (**rfc**): `2a 18 7b f3 64 1e b4 cb 07 ed 2d 0a 98 1f c7 48`. Não tem resposta: cada lado manda a sua.

- O Engine manda uma depois de `ping` segundos sem nada enviar, e uma logo que a [rede muda ou o sistema acorda](#troca-de-rede).
- Sem nenhum pacote válido do gateway por `ping-restart` segundos, o túnel cai com `Tunnel dropped: No response from the gateway`. Uma escrita travada tem o mesmo prazo. Se nem o gateway nem o arquivo o disserem, são 120 s; `0` o desliga (**doc**).
- Conexão fechada pelo gateway também derruba o túnel, com o motivo.

O gateway também avisa quando encerra a conexão (**doc**). O texto dele, depois da vírgula e das opções entre colchetes, entra no fim do motivo, sem caracteres de controle e cortado:

| Aviso | Motivo | O que acontece |
|---|---|---|
| `RESTART` ou `RESTART,[<opções>]<texto>` | `Tunnel dropped: The gateway asked to reconnect` | queda; a volta começa pelo mesmo gateway ou, com a opção `N`, pelo seguinte do arquivo |
| `EXIT`, pelo canal de controle ou, como o do [Engine](#sondagem-queda-e-despedida), pelo de dados | `Tunnel dropped: The gateway left the session` | queda |
| `HALT` ou `HALT,<texto>` | `Tunnel dropped: The gateway ended the session and does not want this client back` | fim da Sessão, com `cause: tunnel-dropped`, sem Reconexão automática: o cliente oficial também sai (**doc**) |

O 2.7 e o 2.4 mandam o `RESTART`, ou o `HALT`, quando o administrador derruba o cliente pela interface de gerência, e, por UDP, o `RESTART,[N]` quando saem com `explicit-exit-notify 2` (**srv**). A opção `P`, que manda guardar o login, não tem efeito (**inf**). Os mesmos avisos no meio do login: `RESTART` e `EXIT` valem como a conexão que cai, e o `HALT` termina o login (**inf**). Eles não inocentam a senha: depois de uma renovação que o gateway nunca usou, valem como [a recusa dela](#login-da-renovação).

Por TCP não há despedida: o servidor encerra o cliente assim que a conexão fecha (**srv**). Por UDP, o Engine avisa da saída no `disconnect` e quando desiste de um gateway que [comprime ou enquadra de outro jeito](#enquadramento-de-compressão), mesmo sem `explicit-exit-notify` no arquivo, e só o valor `0` o dispensa (**inf**):

- **Pelo canal de controle**, se o gateway mandou `protocol-flags` com `cc-exit`: a mensagem `EXIT`, reenviada até ele confirmar (**rfc**). O 2.7 encerra o cliente 5 s depois dela, mas só a lê com a chave mais nova: no meio de uma renovação, o aviso espera por ela (**srv**).
- **Pelo canal de dados**, nos outros: um pacote com `28 7f 34 6b d4 ef 7a 81 2d 56 b8 d3 af c5 45 9c` e o tipo `06` no lugar do IP, como no 2.4, que encerra o cliente na hora (**srv**). Não há confirmação: saem tantos quantos o `explicit-exit-notify` disser, até 5, um atrás do outro.

O aviso tem 1 s; no `disconnect`, dentro do prazo que a sessão dá ao encerramento. Gateway mudo não segura o `disconnect`. O `cancel` no meio do login não avisa.

### Troca de rede

Quando a rede muda ou o sistema acorda, a Sessão primeiro refaz a rota até o gateway por fora do túnel. Depois o Engine:

1. Por UDP e com o id do par, abre outro socket para o gateway. Se o endereço local dele é outro, a mesma sessão segue por ele; senão, fica o de antes, e uma Sessão boa não sente nada. Também fica se o endereço novo é o do próprio túnel: em Full tunnel, é o sinal de que falta a rota até o gateway. O gateway reconhece o cliente pelo id, num pacote de dados autêntico, e passa a responder ao endereço novo (**srv**).
2. Manda uma sondagem, que serve a isso, e um `CONTROL_V1` sem TLS. A sondagem não tem resposta, mas esse pacote o gateway confirma na hora (**srv**). No meio de uma renovação ele não vai, porque já há pacotes a confirmar.
3. Espera um sinal do gateway por dois intervalos de `ping`. O intervalo é o do gateway ou o do arquivo; sem nenhum, ou com `0`, 10 s, o costume do protocolo (**inf**). Sem sinal, o túnel cai com `Tunnel dropped: No response from the gateway after the network changed or the machine woke up`. O `ping-restart` segue valendo, se acabar antes.

Por TCP, ou sem o id do par, não há como mudar de endereço: só o prazo encurta. Se o endereço continua o mesmo, a resposta vem e a Sessão segue.

### Reabertura do túnel

O que vale para os três Engines está no [contrato da Reconexão automática](fortinet-protocol.md#contrato-do-helper-na-reconexão-automática). No OpenVPN não há túnel sem login: reabrir é fazer outra conexão completa, pelos [gateways do arquivo](#gateways), do primeiro em diante. Com um token, ela começa pelo gateway da Sessão, que é quem o deu, e segue pelos que vêm depois: os outros só o aceitam se o administrador repetiu neles o `auth-gen-token-secret`. De um nome com vários endereços, o da Sessão vai primeiro, se o nome ainda o devolve. A exceção é o [`RESTART,[N]`](#sondagem-queda-e-despedida): ela começa pelo `remote` seguinte, e o token que ele recuse não volta ao gateway que o deu. IP, rotas e DNS são os que ela trouxer. No lugar da senha vai:

- **o token**, o último que o gateway mandou, também num Profile que conectou com código;
- **nada além do certificado**, num Profile que só tem ele, mesmo que o gateway tenha mandado um token.

Sem token, ou com ele recusado, o login é refeito em silêncio com a senha, só num Profile que conectou sem código. Nos outros, a Sessão termina com `cause: expired`. Cada login em silêncio é uma passada pelos gateways do arquivo: como no primeiro, o que se cala depois da senha dá a vez ao seguinte, que também a recebe. O 2.7 com `auth-gen-token-secret` aceita o token depois de recomeçar; sem essa opção, e sempre no 2.4, o servidor que recomeçou o recusa (**srv**).

| Na volta | Com o token | Com a senha |
|---|---|---|
| `AUTH_FAILED` | vai a senha | fim, com `cause: expired` |
| pedido de código ou passo por fora da senha | vai a senha | fim, com `cause: expired` |
| `HALT` | fim, com `cause: tunnel-dropped` e o texto do gateway | o mesmo |
| o gateway fecha a conexão TCP depois das credenciais | vai a senha | fim, com `cause: expired` e `The gateway may have refused the saved password; connect again` |
| gateway fora do ar ou falha da rede antes das credenciais | tenta de novo | tenta de novo, até o fim da janela |
| `RESTART`, falha da rede, silêncio ou configuração que não serve, depois das credenciais | tenta de novo | tenta de novo, até 3 logins na janela, com os que deram certo |

A conexão fechada pode ser a recusa da senha, e por isso não se repete; a que se perde por erro da rede, não (**inf**). O Windows dá o mesmo erro nos dois casos: se o endereço local da conexão já não existe, foi a rede.

**Espera.** A volta com o token ou só com o certificado é um login no gateway e não conta no teto dos três. Para um túnel que volta assim e logo cai não girar no ritmo da rede, a primeira tentativa de cada queda seguinte espera 1 s, dobrando até 15 s, ou uma troca de rede, até o túnel ficar 1 minuto de pé. A espera nunca passa da metade do que resta da janela: toda queda nela tem ao menos uma tentativa. Com a senha, e nos outros Engines, a primeira sai sempre na hora.

## Conferido com o openvpn da comunidade

`rust/helper/src/openvpn/tests/interop.rs` leva o Engine ao servidor openvpn 2.7.10 e ao 2.4.12, em contêineres; o `AGENTS.md` diz como rodar. Passam nos dois, com um ICMP echo de ida e volta pelo túnel e com o do maior pacote do MTU, cada um por TCP e por UDP:

- o login por certificado, por senha e pelos dois, e a senha errada;
- o código do `static-challenge`, comparado pelo servidor com a senha já no formato do protocolo, e o do CRV1, certo e errado, pedido pela interface de gerência dele; e, só no 2.7, o fim do login que pede o navegador;
- TLS 1.3 e 1.2, as chaves pelo exportador do TLS (2.7) e pela PRF (2.4);
- as AES-GCM de 128, 192 e 256 bits, as AES-CBC dos três tamanhos, com cada digest em ao menos uma delas, o ChaCha20-Poly1305 (só no 2.7) e um 2.4 que não negocia a cifra, em GCM e em CBC;
- `comp-lzo no`, `compress` e `compress stub-v2`, mandados pelo servidor, em GCM e em CBC, ou só escritos dos dois lados; o `compress migrate` do 2.7; a recusa de `comp-lzo yes` e `compress lz4` mandados por ele; e o fim da Sessão quando o 2.4 comprime em LZO ou em LZ4, ou quando só o servidor tem o `comp-lzo`;
- a cifra fora do arquivo: recusada pelo 2.7, mandada pelo 2.4 ou só na linha de opções de um 2.4 que não negocia;
- o arquivo sem reserva diante do 2.4: a cifra do cliente, com ou sem negociação, e a do servidor; o arquivo com uma de reserva diante de um 2.4 que usa outra da lista; e o fim da Sessão com a cifra errada, na segunda queda;
- o `DATA_V2` com o id do par, nos dois sentidos;
- o `tls-auth` sem direção e com cada uma, com SHA-1, SHA-256, SHA-384 e SHA-512, o `tls-crypt` e, só no 2.7, o `tls-crypt-v2`, com o pedido da chave embrulhada por UDP; e a recusa de uma chave ou direção errada;
- quatro renovações seguidas, com um ICMP echo a cada 5 ms e nenhum perdido: pedidas pelo servidor, só pelo Engine e pelos dois, em AES-GCM e em AES-CBC, com `tls-auth` e com `tls-crypt-v2` (só no 2.7), por certificado, por senha, com `auth-gen-token` e com ele junto do `static-challenge`; as pedidas pelo Engine pela conta de pacotes, com o servidor levando 2 s para decidir cada login; e o fim da Sessão quando a senha muda no servidor ou o código não pode se repetir;
- a volta da Sessão quando o servidor recomeça: só com certificado, com a senha, com o token que ele ainda aceita (só no 2.7), também depois de um `static-challenge`, e com a senha no lugar do token recusado; o token que expira com o túnel no ar; o fim da Sessão quando o token é recusado e o login levou código; a passagem ao segundo gateway quando o primeiro sai; e o `RESTART` e o `HALT` da interface de gerência;
- a troca do endereço do cliente com a Sessão no ar, sem chave de controle e com cada uma, e a confirmação do pacote de controle vazio;
- uma configuração em várias mensagens, as topologias `subnet` e `net30`, a sondagem dos dois lados, o fim da conexão por TCP e o aviso de saída por UDP.

Os dois servidores sempre dão o id do par: o `DATA_V1` só foi visto no gateway falso. O mesmo vale para perda, repetição e troca de ordem de pacotes, mais de um CRV1 no mesmo login, o CRV1 sem `R`, sem `E` ou malformado, o código sem resposta, a renovação sem resposta, o `EXIT` do gateway, o texto nos avisos dele, o fim dos números, o descarte da chave anterior no fim da transição e o descarte de pacote de controle falso ou repetido, que o servidor nunca manda.

## O que ainda não está aqui

Login pelo navegador e IPv6.
