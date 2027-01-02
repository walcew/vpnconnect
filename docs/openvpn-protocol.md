# Protocolo OpenVPN no Engine

O que o Engine OpenVPN do Helper (`rust/helper/src/openvpn/`) implementa hoje: a conexão por TCP, o canal de controle, com a chave do `tls-auth`, do `tls-crypt` ou do `tls-crypt-v2` ou sem ela, o TLS e o login dentro dele, a configuração que o gateway manda e o canal de dados com AES-GCM. Escrito a partir do rascunho público do protocolo ([openvpn-rfc](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html)) e da documentação do openvpn, que tem uma parte só do [tls-crypt-v2](https://github.com/OpenVPN/openvpn/blob/master/doc/tls-crypt-v2.txt). Nenhum código do openvpn, do openvpn3 ou de outro cliente foi copiado, traduzido ou linkado, como manda o [ADR 0011](adr/0011-openvpn-engine-and-ovpn-import.md).

Marcas: **rfc** = do rascunho; **doc** = da documentação do openvpn; **srv** = visto no servidor openvpn da comunidade, nas versões 2.7.10 e 2.4.12; **inf** = entendimento ou escolha nossa, ainda sem prova contra um servidor. O que o gateway falso dos testes (`rust/helper/src/testing/fake_openvpn.rs`) aceita não é prova: ele saiu da mesma leitura. A prova é o teste de [interoperabilidade](#conferido-com-o-openvpn-da-comunidade).

Os números são big-endian. O login e o túnel são a mesma conexão: não há cookie, e fechar a conexão encerra a sessão.

## Antes de conectar

O Profile traz o que a importação entendeu do Arquivo .ovpn, e o `connect` leva no corpo esse bloco (`profile.openvpn`), a senha (`password`) e as duas chaves em base64: `private_key`, a do certificado, e `control_key`, a do canal de controle.

O gateway é o primeiro `remote` do arquivo com TCP, que pode não ser o que o Profile mostra; o log diz qual é. O que ainda não é atendido é recusado na resposta do `connect`, sem nenhuma conexão, e também um bloco com rota, domínio, certificado, chave ou versão de TLS inválidos:

| O arquivo pede | Motivo |
|---|---|
| só gateways UDP | `This gateway only takes UDP, which is not supported yet` |
| `static-challenge` | `This gateway asks for a code along with the password, which is not supported yet` |
| compressão, mesmo vazia | `This gateway uses compression framing, which is not supported yet` |
| nenhuma cifra AES-GCM de 128 ou 256 bits em `data-ciphers` | `None of the Profile's ciphers is supported yet: <lista>` |

O `static-challenge` o app e a CLI já recusam antes, com o mesmo texto, para não pedir um código à toa.

## Ligação por TCP

Cada pacote do protocolo vai atrás do tamanho dele, em 16 bits, que não conta os próprios 2 bytes (**rfc**). A ligação sai sem o algoritmo de Nagle, porque cada pacote é uma escrita.

Só por IPv4: a rota até o gateway por fora do túnel não leva IPv6. De um nome com os dois endereços, o Engine usa o IPv4; sem nenhum, é erro.

## Canal de controle

O primeiro byte de todo pacote tem o tipo nos 5 bits altos e o id da chave nos 3 baixos (**rfc**). O Engine só usa a chave 0.

| Tipo | Nome | Uso |
|---|---|---|
| 3 | `CONTROL_SOFT_RESET_V1` | pede chaves novas; derruba a Sessão com um motivo claro |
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

- O cliente manda o reset, o gateway responde com o dele, e só então o TLS começa. Os bytes do TLS vão em pedaços de até 1100, com até 4 pacotes sem confirmação e até 8 confirmações por pacote (**rfc** para os tetos; os 1100 são **inf**).
- Pacote de outra sessão é ignorado. Um número repetido é confirmado de novo e não é lido outra vez. Como o TCP não perde nem troca a ordem, não há reenvio.
- As confirmações podem vir num pacote só delas ou junto do TLS, e um número já confirmado pode voltar: o 2.7 repete os últimos em cada pacote, do mais novo para o mais velho, e o 2.4 manda cada um uma vez (**srv**).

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
- **A chave embrulhada de novo.** O número do primeiro pacote no `tls-crypt-v2` é `0x0f000000`, e os seguintes continuam a partir dele: diz ao gateway que o cliente sabe repetir a chave. Se o conteúdo da resposta dele, uma lista de tipo (2), tamanho (2) e valor, traz a opção 1 com o bit 0, o pacote seguinte é um `CONTROL_WKC_V1` sem TLS, com a confirmação e a chave no fim (**rfc**). Por TCP o 2.7 não pede, nem com `force-cookie` (**srv**): o pedido só foi visto no gateway falso.
- **Repetição.** O número é desta camada, separado do número do pacote de controle: começa em 1 e sobe a cada envio, e o horário, em segundos, é o do começo da conexão. Do gateway vale a mesma janela de 64 do canal de dados, que recomeça quando o horário avança (**inf**; o rascunho sugere 32).
- **Descarte.** Pacote que não confere ou é repetido é ignorado, não derruba a Sessão e não conta como sinal do gateway.
- **Chave errada.** O gateway não diz nada: por TCP, o openvpn só fecha a conexão (**srv**); outro pode se calar até o prazo. Se o login acaba antes da primeira resposta autêntica, o motivo termina em `the tls-crypt key in the .ovpn file may be wrong`; no `tls-auth`, cita também o `key-direction` e o `auth`.

## TLS

É um TLS comum, com o Engine no papel de cliente, na versão 1.2 ou 1.3 (só a 1.3 se o arquivo tem `tls-version-min 1.3`). Não leva o nome do gateway (SNI) e não retoma sessão. O certificado do cliente vai quando o arquivo tem um.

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

A linha de opções descreve a configuração, e o gateway só registra as diferenças (**doc**): `V4,dev-type tun,tun-mtu 1500,proto TCPv4_CLIENT,cipher AES-256-GCM,auth [null-digest],keysize 256,key-method 2,tls-client`, com a cifra de reserva do arquivo ou, sem uma que o Engine conheça, a que ele prefere. O 2.4 avisa também da falta do `link-mtu` e, com a chave dele, do `tls-auth`, que o Engine não manda (**srv**).

As informações do cliente são linhas `NOME=valor`:

| Nome | Valor |
|---|---|
| `IV_GUI_VER` | `VPN Connect <versão>` |
| `IV_PROTO` | `10`: dados com o id do par (bit 1) e chaves pelo exportador do TLS (bit 3) |
| `IV_NCP` | `2`, só se as duas cifras AES-GCM são oferecidas; é como um gateway antigo sabe que pode escolher entre elas (**srv**, no 2.4) |
| `IV_CIPHERS` | as cifras oferecidas, na ordem: `AES-256-GCM:AES-128-GCM` |

O endereço físico da placa (`IV_HWADDR`) nunca vai. `IV_VER` também não, porque diria a versão do openvpn, que não é o que roda aqui, nem `IV_PLAT`, o sistema, de que o login não precisa (**srv**).

A resposta do gateway tem a mesma forma, sem o segredo inicial; o Engine só usa os dois `random`. Depois dela o cliente manda `PUSH_REQUEST` e repete a cada 5 s, até a configuração chegar. Toda mensagem de texto termina em NUL.

| Mensagem do gateway | O que acontece |
|---|---|
| `PUSH_REPLY,...` | a configuração, abaixo |
| `AUTH_FAILED` ou `AUTH_FAILED,<motivo>` | login recusado: `cause: login-failed` |
| `AUTH_FAILED,CRV1:...` | pede um código depois da senha: erro claro, sem `cause` |
| `INFO,...` ou `INFO_PRE,...` | pede outro passo, como o navegador: erro claro, sem `cause` |
| outra | só o nome dela vai para o log |

A recusa do login pode chegar antes do `PUSH_REQUEST`: o 2.7 a manda logo depois da mensagem de chaves, e o 2.4, só em resposta ao pedido (**srv**).

Falha de rede, de prazo ou de certificado nunca leva `login-failed`. Os prazos são de 15 s para a conexão e o TLS, e de 60 s para o resto (**inf**).

## Chaves do canal de dados

São 256 bytes: 64 de cifra e 64 de autenticação do cliente para o gateway, e depois o mesmo para a volta. Saem de uma de duas formas:

- **Exportador do TLS** (RFC 5705), com o rótulo `EXPORTER-OpenVPN-datakeys` e sem contexto, quando o gateway manda `key-derivation tls-ekm` (**srv**, no 2.7) ou `protocol-flags` com `tls-ekm` (**rfc**).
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
| `tun-mtu <n>` | o MTU, entre 576 e 1422 |
| `ping <s>`, `ping-restart <s>` | a sondagem e o prazo sem resposta |
| `peer-id <n>` | o id do par; com ele os dados saem em `DATA_V2` |
| `cipher <nome>` | a cifra, que tem de ser uma das oferecidas |
| `key-derivation`, `protocol-flags` | de onde saem as chaves |
| `compress`, `comp-lzo` | erro claro |

- **Topologia.** O segundo valor do `ifconfig` é a máscara na topologia `subnet` e o endereço do par em `net30` e ponto a ponto. O Engine decide pelo valor: máscara é o que começa com 255 (**inf**). Sem `topology` na configuração dele, o 2.7 usa `subnet` e o 2.4, `net30`, com uma `route` só para o endereço do servidor (**srv**). A rede do túnel, ou só o par, entra nas rotas.
- **Por onde a rota sai.** Vão pelo túnel a rota sem gateway, a com `default` ou `vpn_gateway`, e a que aponta para o par, para o `route-gateway` ou para a rede do túnel. As outras, por fora da VPN, são ignoradas.
- **O arquivo soma.** As rotas, o DNS e os sufixos dele entram depois dos do gateway. `tun-mtu`, `ping` e `ping-restart` dele só valem se o gateway não mandar os seus. Com `route-nopull`, as rotas, o DNS e o `redirect-gateway` do gateway são ignorados.
- **O Profile prevalece.** As Redes pela VPN substituem as rotas, e os domínios, os sufixos; isso é da camada de rede, igual nos três Engines.
- **Cifra.** Se o gateway não mandar nenhuma, vale a `data-ciphers-fallback` do arquivo ou, sem ela, a `cipher`. Se não for AES-GCM, é erro.
- **O que fica de fora** vai para o log numa linha por motivo: IPv6, rota por fora da VPN, DNS que não é IPv4, domínio inválido. A linha mostra até 20 opções e quantas mais houve. De uma opção sem uso aqui só o nome aparece, porque o valor pode ser segredo, como o de `auth-token`.
- O MTU de 1422 faz o pacote cifrado caber num segmento TCP de uma rede de 1500 (**inf**).

## Canal de dados

Só AES-GCM, com a chave do sentido (16 ou 32 dos 64 bytes de cifra) e um nonce de 12 bytes: o número do pacote e os 8 primeiros dos 64 bytes de autenticação (**rfc**).

| Bytes | Campo |
|---|---|
| 1 | tipo (6 ou 9) e id da chave |
| 3 | id do par, só no `DATA_V2` |
| 4 | número do pacote, a partir de 1 |
| 16 | autenticação do GCM |
| resto | o pacote IP cifrado |

- O GCM autentica também o número e, no `DATA_V2`, o primeiro byte e o id do par (**rfc**).
- **Repetição.** O Engine guarda o maior número recebido e quais dos 64 até ele já vieram. Repetido ou mais velho que isso é descartado, e também o que não passa na autenticação.
- Só IPv4 chega à interface.
- Um número nunca se repete: depois de 2³² − 1 pacotes a Sessão cai com um motivo claro, porque ainda não há renovação de chaves.

## Sondagem e queda

A sondagem é um pacote de dados com este conteúdo no lugar do IP (**rfc**): `2a 18 7b f3 64 1e b4 cb 07 ed 2d 0a 98 1f c7 48`. Não tem resposta: cada lado manda a sua.

- O Engine manda uma depois de `ping` segundos sem nada enviar, e uma logo que a rede muda ou o sistema acorda.
- Sem nenhum pacote válido do gateway por `ping-restart` segundos, o túnel cai com `Tunnel dropped: No response from the gateway`. Uma escrita travada tem o mesmo prazo. Se nem o gateway nem o arquivo o disserem, são 120 s; `0` o desliga (**doc**).
- Conexão fechada pelo gateway e pedido de chaves novas também derrubam o túnel, com o motivo. As mensagens `RESTART`, `HALT` e `EXIT` só vão para o log.

`disconnect` e `cancel` fecham a conexão. Por TCP não há despedida: o servidor encerra o cliente assim que ela fecha (**srv**).

Na [Reconexão automática](fortinet-protocol.md#contrato-do-helper-na-reconexão-automática), o Engine não reabre o túnel sozinho, porque cada conexão é um login: com senha, o Helper faz o login em silêncio; só com certificado, a Sessão termina com `cause: expired`.

## Conferido com o openvpn da comunidade

`rust/helper/src/openvpn/tests/interop.rs` leva o Engine ao servidor openvpn 2.7.10 e ao 2.4.12, em contêineres; o `AGENTS.md` diz como rodar. Passam nos dois, com um ICMP echo de ida e volta pelo túnel e com o do maior pacote do MTU:

- o login por certificado, por senha e pelos dois, e a senha errada;
- TLS 1.3 e 1.2, AES-256-GCM e AES-128-GCM, as chaves pelo exportador do TLS (2.7) e pela PRF (2.4), e um 2.4 que não negocia a cifra;
- o `DATA_V2` com o id do par, nos dois sentidos;
- o `tls-auth` sem direção e com cada uma, com SHA-1, SHA-256, SHA-384 e SHA-512, o `tls-crypt` e, só no 2.7, o `tls-crypt-v2`; e a recusa de uma chave ou direção errada;
- uma configuração em várias mensagens, as topologias `subnet` e `net30`, a sondagem dos dois lados e o fim da conexão.

Os dois servidores sempre dão o id do par: o `DATA_V1` só foi visto no gateway falso. O mesmo vale para `protocol-flags`, o CRV1, o pedido de outro passo e o descarte de pacote de controle falso ou repetido, que o servidor nunca manda.

## O que ainda não está aqui

UDP, mais de um gateway, ChaCha20, AES-192-GCM, AES-CBC, compressão, renovação de chaves, reabertura com `auth-token` ou certificado, `static-challenge`, CRV1, login pelo navegador e IPv6.
