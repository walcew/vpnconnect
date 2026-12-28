# O app do macOS é assinado com o Developer ID da NUVEM.ONLINE LTDA

**Status:** aceito em 2026-12-28. Em vigor desde a 1.2.1.

Com a assinatura ad hoc, o macOS identifica o app pelo hash do executável, que muda a cada versão. A permissão de ler uma senha do Keychain se perdia em toda atualização: o macOS pedia de novo, uma vez por senha, e um agente que usasse a CLI ficava parado diante do diálogo. O DMG baixado também era bloqueado na primeira abertura. Decidimos assinar o app e o Helper com o **Developer ID da NUVEM.ONLINE LTDA** e notarizá-los na Apple.

- **A permissão passa a ser do time, e não da versão.** Conferido com dois builds diferentes do mesmo programa num keychain à parte: com Developer ID, o segundo lê sem diálogo a senha que o primeiro gravou; com assinatura ad hoc, não. Não precisa de entitlement nem de keychain access group.
- **A assinatura é feita num Mac, pelo `macos/release.sh`, e não no GitHub.** O repositório é público e o certificado também assina outros produtos da empresa: ele fica no `pass` e só entra num keychain temporário durante o build.
- **A tag é o último passo.** O script deixa os DMGs num rascunho da release e envia a tag; o workflow monta os MSIs, confere que os DMGs estão lá, publica e atualiza o Homebrew.
- **Quem compila sem o certificado continua com a assinatura ad hoc**, no `macos/build.sh`.

## Considered Options

- **Continuar ad hoc**: não custa nada, mas mantém o diálogo a cada versão.
- **Certificado nos secrets do GitHub**: a release sairia inteira do workflow, mas um repositório público passaria a guardar o certificado da empresa, e a release dependeria dos runners macOS, que já faltaram na 1.2.0.

## Consequences

- A NUVEM.ONLINE LTDA aparece como desenvolvedora do app. Se a Apple revogar o certificado, os outros produtos assinados com ele são afetados.
- Na primeira versão assinada, o macOS ainda pede uma vez por senha salva, porque quem a gravou foi um app com assinatura ad hoc.
- O instalador copia o Helper sem a marca de download. Com ela, o macOS segura até um executável notarizado na primeira partida, à espera de um clique, e o Helper não responde.
- Trocar de time ou voltar à assinatura ad hoc traz o diálogo de volta.
- Lançar uma versão exige um Mac com acesso ao certificado e à chave de notarização.
- O instalador continua conferindo o Helper só pelo SHA-256 ([ADR 0002](0002-own-engine-replaces-openfortivpn.md)), e não pela assinatura.
- O MSI do Windows continua sem assinatura.
