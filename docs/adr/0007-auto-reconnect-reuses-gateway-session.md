# A Reconexão automática reabre o túnel com a sessão do gateway, sem login novo

**Status:** aceito em 2026-12-22. Substitui, no [ADR 0002](0002-own-engine-replaces-openfortivpn.md), o trecho do escopo do MVP que deixava de fora a reconexão automática; o resto do 0002 continua valendo.

Quando o túnel de uma sessão conectada caía (troca de rede, wake, perda curta de sinal), a sessão terminava com `tunnel-dropped` e o usuário conectava de novo, com o login completo. Nos dois Engines, abrir o túnel só precisa da sessão que o gateway deu no login, qualquer que seja o método. Decidimos que o Helper reabre o túnel sozinho com essa sessão. O princípio: reconectar em silêncio quando dá; quando precisa de gente, ficar desconectado com o motivo, sem abrir nada sozinho.

- **Nunca refaz o login.** A Reconexão automática só abre o túnel de novo, com a sessão do login original. Vale para senha, IdP, OTP e push, porque ninguém precisa agir, e o Helper não guarda a senha.
- **Se o gateway recusa a sessão, desiste.** A sessão termina com `cause: expired` e o usuário decide se faz o login pelo Connect. O Helper não abre o navegador nem pede OTP por conta própria.
- **Só a queda do túnel dispara**, numa sessão que chegou a `connected`. Expiração, desconexão pedida e falha de login ficam como estavam.
- **Janela de 5 minutos de Mac acordado.** A primeira tentativa sai na queda, as seguintes esperam de 1 s a 15 s, e uma troca de rede dispara outra na hora. Sem alcançar o gateway na janela, a sessão termina com `tunnel-dropped`. A janela só recomeça depois de o túnel ficar 1 minuto de pé, para um túnel que volta e cai não girar para sempre.
- **A rede é desfeita no intervalo.** Rotas e DNS saem na queda, como antes, e voltam com o túnel. O usuário continua com internet enquanto o Helper tenta.
- **O estado é `connecting` com `resuming: true`**, sem estado novo no contrato: os clientes já desenham `connecting`. O nome evita `reconnecting`, que no `vpnconnect watch` é o socket do Helper fora do ar.
- **É uma configuração do app, `auto_reconnect`, ligada por padrão**, entregue ao Helper no `connect`, como o DNS fallback. A GUI só notifica quando a reconexão desiste.

## Considered Options

- **Login novo quando o gateway recusa a sessão** (com a senha do Keychain, ou abrindo o navegador no SSO): o navegador abrindo sozinho depois de um wake assusta, e a senha passaria a ser reenviada sem o usuário pedir. Para o Profile com senha e sem segundo fator, pode virar evolução se os gateways costumarem recusar a sessão.
- **Manter rotas e DNS durante a reconexão**: nada sairia por fora da VPN, mas em Full tunnel o Mac ficaria sem internet por até 5 minutos. Isso é um kill switch, outra feature.
- **Tentar sem limite enquanto a sessão puder valer**: cobre ficar muito tempo sem rede, mas deixa o app em `connecting` para sempre com o gateway fora do ar e religa a VPN sozinha horas depois.
- **Sempre ligado, sem configuração**: nem todo mundo quer o túnel voltando sozinho. **Opção por Profile**: granularidade que ninguém pediu.
- **Estado `reconnecting` no contrato**: mais explícito, mas mexe na GUI React, congelada pelo [ADR 0006](0006-native-swiftui-shell.md), e colide com o evento do `watch`.

## Consequences

- No intervalo da reconexão, o tráfego das redes da VPN (todo o tráfego, em Full tunnel) sai pela rede local, como já saía numa queda.
- `cause: expired` passa a cobrir também a sessão que o gateway não aceita mais na reabertura do túnel, além do `expires_at`. Quem lê o `cause` sabe se precisa de login novo (`expired`) ou se basta conectar de novo (`tunnel-dropped`).
- O Engine passa a distinguir, na abertura do túnel, a recusa da sessão pelo gateway da falha de rede.
- Que o FortiGate e o Check Point aceitam reabrir o túnel com a mesma sessão depois de uma queda é inferência até o aceite manual num gateway real, que confirma ou corrige os docs de protocolo.
