# A Reconexão automática reabre o túnel e, sem isso, refaz o login em silêncio só com senha

**Status:** aceito em 2026-12-22. Substitui, no [ADR 0002](0002-own-engine-replaces-openfortivpn.md), o trecho do escopo do MVP que deixava de fora a reconexão automática; o resto do 0002 continua valendo.

Quando o túnel de uma Sessão caía (troca de rede, wake, perda de sinal) ou a autenticação dela expirava, a Sessão terminava e o usuário conectava de novo. Decidimos que o Helper a traz de volta sozinho. O princípio: reconectar em silêncio quando dá; quando precisa de gente, ficar desconectado com o motivo, sem abrir nada sozinho.

Medimos em gateways reais antes de decidir, em 2026-12-22: dois FortiGate e dois Check Point, com login por senha e por SSO, e o Helper fechando o túnel sem avisar o gateway.

| Gateway | Reabrir o túnel com a autenticação do login |
|---|---|
| FortiGate (os dois) | recusa já aos 2 s, com HTTP 302 no pedido da configuração do túnel |
| Check Point (os dois) | aceita aos 2 s e aos 45 s; recusa aos 150 s, com `code 201: Authentication failed` |

O método de login não mudou o resultado. No FortiOS, a opção que guardaria a autenticação depois da queda (`tunnel-connect-without-reauth`) vem desligada. Só reabrir o túnel, portanto, não entregaria nada no FortiGate.

- **Primeiro o túnel, depois o login.** Nos dois Engines, o Helper tenta reabrir o túnel com a autenticação que já tem. Se o gateway a recusa, refaz o login.
- **Login em silêncio só com senha.** Vale para o Profile com senha que conectou sem OTP. O Helper usa as credenciais que recebeu no `connect`, que já ficam em memória enquanto a Sessão existe; nada vai para disco. SSO, OTP e push nunca refazem o login sozinhos.
- **Se precisa de gente, desiste.** No Profile sem login silencioso, ou quando o gateway pede navegador, código ou aprovação no meio dele, a Sessão termina com `cause: expired` e o motivo. O Helper não abre o navegador nem espera código.
- **Login recusado não se repete.** A recusa do gateway encerra a reconexão na hora, para não bloquear a conta. São no máximo três logins silenciosos por janela. No OpenVPN conta também o que falha depois de a senha sair, e cada um é uma passada pelos gateways do arquivo: se um se cala depois da senha, ela vai ao seguinte.
- **Queda do túnel e expiração disparam**, numa Sessão que chegou a `connected`. Desconexão pedida e falha do primeiro login ficam como estavam. Desde o Engine OpenVPN ([ADR 0011](0011-openvpn-engine-and-ovpn-import.md)) há duas exceções, em que a Sessão termina na hora, com o motivo. Se o Engine mostra que outra conexão cairia do mesmo jeito, como com um gateway que comprime, ou se o gateway diz que não quer o cliente de volta (`HALT`), com o túnel no ar ou na volta, ela termina com `tunnel-dropped`. Se o gateway recusa a senha ao renovar as chaves, ou o túnel cai depois de uma renovação que ele nunca usou, o que no openvpn 2.4 é o sinal da recusa, ela termina com `expired`, também no Profile com senha: senha recusada não se repete. O custo é um falso positivo raro: o 2.4 que deixa a decisão do login para depois, com um `hand-window` de poucos segundos no lugar dos 60 do padrão, dá o mesmo sinal com o login aceito, e nele uma queda comum de rede entre duas renovações também termina a Sessão. Sem como separar os dois casos, vale não repetir a senha.
- **No OpenVPN, o túnel reabre com o token do gateway ou com o certificado.** Ali cada conexão é um login, e os dois dispensam a senha. A volta com o token começa pelo gateway que o deu, no mesmo endereço, porque outro pode recusá-lo. A exceção é o gateway que se despede mandando ir ao seguinte (`RESTART` com `[N]`): a volta obedece, e um token que o seguinte recuse acaba ali. Um token recusado, na volta ou ao renovar as chaves, é autenticação que expirou, e não senha recusada: vale o login em silêncio, só no Profile com senha que conectou sem código.
- **A senha que pode ter sido recusada também não se repete em silêncio.** Há gateways OpenVPN que recusam a senha fechando a conexão, sem dizer nada. No login em silêncio e ao renovar as chaves, essa queda depois de a senha sair termina a Sessão com `expired`. Uma falha da rede, ou um gateway que só se cala, segue a espera, dentro dos três logins da janela. Na renovação, a dúvida só acaba quando o gateway usa a chave nova, o que no openvpn da comunidade leva até 1 minuto; outra renovação não a apaga. O custo é que um servidor que feche a conexão TCP nesse minuto, mesmo só para recomeçar, também termina a Sessão que só tem a senha.
- **Janela de 5 minutos de Mac acordado.** A primeira tentativa sai na hora, as seguintes esperam de 1 s a 15 s, e uma troca de rede dispara outra de imediato. Sem alcançar o gateway na janela, a Sessão termina com `tunnel-dropped`. A janela só recomeça depois de o túnel ficar 1 minuto de pé, para um túnel que volta e cai não girar para sempre. No OpenVPN, em que voltar sem a senha também é um login no gateway, e sem o teto dos três, o túnel que volta assim e logo cai espera esse mesmo tempo já antes da primeira tentativa.
- **A rede é desfeita no intervalo.** Rotas e DNS saem na queda, como antes, e voltam com o túnel. O usuário continua com internet enquanto o Helper tenta.
- **O estado é `connecting` com `resuming: true`**, sem estado novo no contrato: os clientes já desenham `connecting`. O nome evita `reconnecting`, que no `vpnconnect watch` é o socket do Helper fora do ar.
- **É uma configuração do app, `auto_reconnect`, ligada por padrão**, entregue ao Helper no `connect`, como o DNS fallback. A GUI só notifica quando a reconexão desiste.

## Considered Options

- **Só reabrir o túnel, nunca refazer o login** (a primeira versão desta decisão): os testes mostraram que não entregaria nada no FortiGate e só cobriria quedas de 1 a 2 minutos no Check Point.
- **Abrir o navegador sozinho no Profile com SSO**: o navegador abrindo sem ninguém pedir, depois de um wake, assusta. Quem precisa do navegador decide quando conectar.
- **O cliente reenviar a senha do Keychain**: não funciona com a janela fechada nem numa Sessão aberta pela CLI.
- **Manter rotas e DNS durante a reconexão**: nada sairia por fora da VPN, mas em Full tunnel o Mac ficaria sem internet por até 5 minutos. Isso é um kill switch, outra feature.
- **Tentar sem limite**: cobre ficar muito tempo sem rede, mas deixa o app em `connecting` para sempre com o gateway fora do ar e religa a VPN sozinha horas depois.
- **Sempre ligado, sem configuração**: nem todo mundo quer a VPN voltando sozinha. **Opção por Profile**: granularidade que ninguém pediu.
- **Estado `reconnecting` no contrato**: mais explícito, mas mexe na GUI React, congelada pelo [ADR 0006](0006-native-swiftui-shell.md), e colide com o evento do `watch`.

## Consequences

- No intervalo da reconexão, o tráfego das redes da VPN (todo o tráfego, em Full tunnel) sai pela rede local, como já saía numa queda.
- O login silencioso é uma autenticação nova: o gateway registra um login a cada reconexão desse tipo, e o `expires_at` recomeça.
- A senha continua em memória no Helper enquanto a Sessão existe, como já ficava, e passa a ser usada de novo depois do primeiro login.
- `cause: expired` passa a dizer "precisa de um login que o Helper não faz sozinho": a autenticação expirou ou foi recusada num Profile sem login silencioso, ou o gateway recusou a senha salva. `tunnel-dropped` fica para a janela que estourou sem alcançar o gateway.
- O Engine passa a distinguir, na abertura do túnel, a recusa do gateway da falha de rede.
- Os testes fecharam o túnel pelo lado do cliente. A perda silenciosa de rede, em que o gateway não vê o túnel fechar, não foi medida, e a decisão não depende dela: se a autenticação ainda valer, o túnel reabre; se não, vale o login.
