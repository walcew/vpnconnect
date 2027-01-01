# Engine OpenVPN próprio, com o Profile criado só a partir de um Arquivo .ovpn

**Status:** proposto em 2027-01-01. Passa a aceito com o PR que traz o Engine. Amplia o [ADR 0010](0010-profile-file.md), que deixava a importação dos arquivos de outros clientes para quando alguém precisasse; o resto do 0010 continua valendo.

Quem usa uma VPN OpenVPN recebe do administrador um `.ovpn` e precisa de outro cliente para ele. Decidimos hospedar no Helper um terceiro **Engine**, o OpenVPN, e criar o Profile dele importando o **Arquivo .ovpn**.

- **Implementação limpa em Rust, sob MIT**, atrás da trait do [ADR 0004](0004-engine-trait-and-checkpoint-engine.md), sem mudar a trait. openvpn 2 (GPLv2) e openvpn3 (AGPL-3.0 ou MPL-2.0) servem só como referência do protocolo: não se copia, não se traduz, não se linka e não se roda nenhum deles. O protocolo é documentado no repositório.
- **O Profile nasce só do arquivo.** O gateway, a autoridade certificadora e as chaves vêm dele e não se editam. Um arquivo novo vira um Profile novo, pela regra do ADR 0010: a senha salva nunca passa a valer para outro endereço.
- **O arquivo é entrada de fora, lido uma vez.** O app o interpreta na importação e guarda só o que entendeu. O Helper recebe campos, nunca o texto. Script e plugin nunca rodam, porque o Helper tem privilégio. Diretiva que muda a conexão e não é atendida, ou que é desconhecida, recusa o arquivo e é citada no motivo.
- **Arquivo apontado pelo `.ovpn` só vale se estiver ao lado dele.** O de `auth-user-pass` nunca é lido: um arquivo malicioso mandaria ao gateway, como senha, o conteúdo de qualquer arquivo da pessoa.
- **As chaves ficam no cofre**, uma por item e em binário, porque o do Windows aceita 2.560 bytes por item. O resto vai para o arquivo de Profiles.
- **Só vale a autoridade certificadora do arquivo.** Não há Auto-trust nem certificado confiado por digest, e um arquivo sem ela é recusado.
- **Um Profile OpenVPN não se exporta.** Sem as chaves, quem o recebesse não conectaria, e o Arquivo de Profile nunca leva segredo. Quem quer passá-lo adiante envia o `.ovpn`.
- **Sem modo inseguro.** TLS anterior a 1.2, RSA abaixo de 2048 bits e assinatura SHA-1 são recusados, como já faz o rustls.

## Considered Options

- **Embutir o núcleo do openvpn3**: a licença deixou de impedir, com a MPL-2.0 desde a 3.11, e a compatibilidade viria pronta. Em troca, entrariam C++, CMake e o gerador de bindings nos builds do macOS e do Windows (este feito em contêiner Linux), e os bindings Rust que existem são recentes e de um só mantenedor. Ele também traz a própria camada de interface, rotas e DNS, que aqui é do Helper.
- **Rodar o openvpn 2 como processo**: repete o problema do openfortivpn que o [ADR 0002](0002-own-engine-replaces-openfortivpn.md) resolveu.
- **Guardar o texto do `.ovpn` e interpretá-lo no Helper**: uma versão nova entenderia mais do mesmo arquivo sem importá-lo de novo, mas poria um parser de entrada de fora no processo com privilégio.
- **Formulário para criar o Profile à mão**: ninguém digita uma autoridade certificadora e duas chaves.
- **Comando para migrar do OpenVPN Connect**: dependeria do formato interno de outro app. A skill diz onde ficam os arquivos dele, e o agente importa um por um.

## Consequences

- O Helper ganha os canais de controle e de dados do OpenVPN para manter, e crates do RustCrypto para o que o `ring` não tem: AES-CBC, AES-CTR e MD5, este exigido pela derivação de chaves do protocolo.
- O login e o túnel são a mesma conexão no OpenVPN. O Engine guarda a conexão do `login` e a usa no primeiro `open_tunnel`; nas reaberturas, abre outra com o token do gateway ou com o certificado e, sem nenhum dos dois, pede um login novo à sessão.
- Um gateway falso escrito a partir da mesma leitura do protocolo repetiria os erros do Engine. Um teste de interoperabilidade contra o openvpn oficial, em contêiner, cobre isso.
- Ficam fora, com erro claro: `dev tap`, chave estática, proxy, compressão real, cifras de bloco de 64 bits, chave privada cifrada por senha e login pelo navegador.
