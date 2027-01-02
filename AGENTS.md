# VPN Connect

Cliente para macOS e Windows de VPNs FortiGate SSL-VPN, Check Point (túnel SSL, com o login pelo IdP no navegador ou por senha) e OpenVPN (a partir de um arquivo `.ovpn`). A GUI (uma casca nativa sobre o Rust: SwiftUI no macOS, WinUI 3 no Windows) e a CLI `vpnconnect` são clientes iguais do Helper, o processo privilegiado (daemon root no macOS, serviço no Windows) que hospeda os três Engines próprios, Fortinet, Check Point e OpenVPN. O Profile escolhe o Engine na criação e ele não muda depois. No macOS a CLI é um modo do mesmo executável: com argumentos roda a CLI, sem argumentos abre a GUI. No Windows ela é um executável próprio, `vpnconnect.exe`, ao lado do da janela.

## Estrutura

- `macos/`: a casca SwiftUI ([ADR 0006](docs/adr/0006-native-swiftui-shell.md)), um pacote SwiftPM, e o `build.sh`, que monta o app. O ícone é o `AppIcon.icon`, em camadas; `Assets.car` e `AppIcon.icns` são ele compilado. Para compilá-lo de novo, veja "Testes e build".
- `rust/`: o workspace. `core` tem o estado e os textos da GUI, a CLI e a ponte UniFFI; `helper`, o Helper com os três Engines; `fake-helper`, o Helper falso dos testes.
- `windows/`: o que é do Windows fora do Rust. `app/` é a casca WinUI 3 em C# ([ADR 0008](docs/adr/0008-windows-port-winui-shell.md)); `build.sh` a monta, com o que roda no contêiner em `container/`; `vm.sh` e `vm/` são a VM de validação.
- Regra nova vai para o `rust/core`, para servir à CLI e à casca.

## Portabilidade

O macOS e o Windows ([ADR 0008](docs/adr/0008-windows-port-winui-shell.md)) saem na mesma release, o Windows a partir da primeira que levar os MSIs. Num PC com regras de DNS de política de grupo o split DNS não é aplicado: a Sessão sobe sem o DNS da VPN, com um aviso no log. O Linux vem depois. O código novo mantém esse caminho aberto:

- **O comum não conhece o sistema.** Engines, protocolo do Helper, Profiles, estado da GUI, validação e textos usam só Rust portável. Caminho, comando ou API de um sistema fica atrás de uma interface.
- **O que é do sistema fica num módulo próprio**, no molde da trait `Os` (`rust/helper/src/net.rs`), com a implementação do macOS em `net/system.rs` e a falsa nos testes. O canal do Helper, o cofre de senhas, os diretórios, os sinais, a entrada do processo do Helper, o navegador, a skill, a saída da CLI no console, o DNS, a observação da rede, o instalador e as expressões da GUI e da CLI que citam o sistema (`wording`) seguem o mesmo par: a interface em `x.rs`, o macOS em `x/system.rs` e o Windows em `x/windows.rs`. Quem escolhe é uma linha só em `x.rs`, `#[cfg_attr(windows, path = "x/windows.rs")] mod system;`; o resto do código não leva `cfg` de sistema.
- **Cada sistema tem a sua casca nativa** sobre o mesmo Rust. O contrato da ponte (snapshot e ações) fala do domínio; tipo ou conceito de SwiftUI e AppKit fica na casca.
- **Mudou a interface, mudam os dois sistemas**, no mesmo PR: o CI roda os testes no macOS e no Windows. O que um sistema não faz falha com um erro claro, sem fingir que deu certo.
- **O Linux entra com o port dele**, junto de quem o compile e teste. Até lá, basta a separação: nada de `cfg` ou implementação vazia para ele.

## Padrão da casca SwiftUI

- **A casca não decide.** Ela desenha o snapshot que vem do Rust e devolve ações. Estado, validação e textos ficam no Rust, com teste lá.
- **Compila só com as Command Line Tools, para macOS 13.** O estado da casca fica em `ObservableObject` com `@Published`, lido por `@StateObject` ou `@ObservedObject`. `@State` e `@Observable` são macros que essa combinação não compila.
- **Controle do sistema primeiro.** Use o componente do SwiftUI; onde ele falhar, desça ao AppKit. Desenho próprio só para o que o sistema não tem, como o gráfico de banda.
- **Cor e material do sistema.** Use as cores semânticas, para valer no claro, no escuro e no contraste alto. Cor nunca é o único sinal de um estado: acompanhe com texto ou símbolo.
- **Teclado e VoiceOver alcançam tudo.** Botão só com ícone leva rótulo de acessibilidade.
- **Movimento curto e com propósito**, respeitando a opção Reduzir Movimento do sistema.
- **Teste a tela com dados extremos**: nome longo, nenhum Profile, muitos Profiles, erro comprido do gateway.

## Padrão da casca WinUI

A casca não decide e controle do sistema vem primeiro, como na do macOS. O que é próprio dela:

- **Sem arquivo `.xaml`.** O compilador de XAML só roda no Windows, e o app é montado em Linux. As telas são C#.
- **Cor só por estilo.** Um pincel buscado em C# não acompanha a troca de tema. A cor entra num estilo do `Styles.cs`, com `{ThemeResource}`, que troca sozinho entre claro, escuro e contraste alto. O texto de lá é lido na execução, sem o compilador. Num pincel próprio, por tema, a cor também entra com `{ThemeResource}`: com `{StaticResource}`, ela fica na do tema em que o app abriu.
- **`As<T>()` no lugar do cast** para o que uma API do WinRT devolve com um tipo mais geral (`Resources[…]`, `AppWindow.Presenter`): no Native AOT, o cast lança `InvalidCastException` e o `is` pode dar falso. Classe que herda de uma do WinUI é `partial`.
- **Lista que vai para o WinRT é `new List<T> { … }`**, e não uma expressão de coleção (`[x]`): no Native AOT, ela compila e lança `InvalidCastException` ao rodar.
- **Herde só dos controles básicos** (`Grid`, `Button`, `ListViewItem`, `MenuFlyoutItem`). Os que têm `TargetType="controls:…"` no `generic.xaml` do pacote (`InfoBar`, `NavigationView`, `Expander`) recusam o próprio estilo numa classe derivada, e o app cai quando o controle aparece: ponha o controle dentro da classe.
- **Janela nova sai do `WindowFrame.cs`** (`DressUp`, `Place`, `KeepMinimumSize`). Não ligue o `AppWindow.TitleBar.PreferredTheme`: ele repinta os botões numa thread do pool e derruba o app numa troca do contraste alto. O `DressUp` os pinta na thread da interface.
- **O snapshot chega pela fila da thread da interface** (`DispatcherQueue`), e só redesenha o que mudou, para a lista não perder o foco nem a rolagem. Uma exceção ali, ou no `OnLaunched`, derruba o app com `0xc000027b`, sem a mensagem; para lê-la, grave num arquivo, por um momento, o `Message` do `Application.UnhandledException`.
- **Diálogo só pela vaga da janela** (`DialogSlot`): um segundo `ContentDialog` aberto na janela lança uma exceção. Ninguém mais chama `ShowAsync`.
- **Leia o campo na hora de usar.** O `TextChanged` chega depois da tecla: guardar o texto por ele perde a última letra de quem digita e tecla Enter. O redesenho não escreve no que a pessoa edita.
- **A janela principal nunca fecha, só se esconde**, e o app sai apenas pelo `Leave` do `MainWindow`, que tira o ícone da área de notificação. O que tem que acontecer quando a pessoa a vê de novo vai no `Open`, e não no construtor.
- **Atalho novo entra no `Shortcuts.cs`**, na raiz da janela, e o botão ou item de menu o mostra com o `Describe`. Num controle, ele ainda dispararia com a página escondida. Nenhum age com um diálogo ou o menu de uma linha abertos.
- **No contraste alto não há tarja atrás do texto** (`HighContrastAdjustment`, no `Program.cs`): toda cor tem de ser a do par do tema, com o texto na cor que o fundo daquele estado pede.
- **Sem as animações do Windows, nada se move.** O `ContentDialog` e os menus já obedecem; o `Expander` e o `ProgressRing`, não, e a casca os para. Uma animação do modelo de um controle se corta com `SkipToFill`: mudá-la derruba o app.
- **Recurso novo é arquivo ao lado do executável**, aberto por caminho. Sem o MakePri, que só roda no Windows, `ms-appx` não funciona.

## Skills de agente

As skills são opcionais e ficam fora do git; o `skills-lock.json` versionado registra a origem, o commit e o hash de cada uma. Para instalá-las, rode `npx skills install` na raiz (acrescente `-a <agente>` para escolher o agente). Para incluir ou atualizar uma, use `npx skills add` ou `npx skills update` e faça commit só do lock.

| Situação | Skill |
|---|---|
| Escrever ou revisar SwiftUI | `swiftui-pro`, com `write-swift` |
| Janela, menu, barra de menus, atalhos, Ajustes | `macos-design-guidelines` |
| Polimento de uma tela | `emil-design-eng` |
| Criar movimento; com gesto, mola ou material, também `apple-design` | `emil-design-eng` |
| Revisar um diff com movimento | `improve-animations`, modo `review` |
| Tela pronta, antes do PR | `break-ui` |
| Escrever a casca do Windows (WinUI 3) | `winui-design` |
| Revisar a casca do Windows | `winui-code-review` |

Onde uma skill divergir deste arquivo ou de um ADR, vale o projeto. Várias trazem exemplos em CSS ou para versões mais novas do macOS: aproveite o princípio e escreva em SwiftUI para o macOS 13. A casca do Windows é WinUI 3 sem XAML ([ADR 0008](docs/adr/0008-windows-port-winui-shell.md)): das skills `winui-*`, o que fala de `x:Bind`, de MVVM com XAML e da CLI `winapp` não se aplica.

## Testes e build

- Toolchain: o stable do rustup. Rode com `PATH=$HOME/.cargo/bin:$PATH`: um cargo de outra origem não tem os alvos do rustup.
- Testes: `cd rust && cargo test --workspace`. Os e2e da CLI rodam `core/src/bin/vpnconnect.rs`, a mesma entrada da CLI do app, com `VPNCONNECT_TEST_HOME` (só vale em debug), e os da fachada chamam a API que a casca consome; os dois diante do Helper falso de `rust/fake-helper`. O que um teste pede ao sistema (Ctrl-C, tirar a escrita de uma pasta, o texto esperado em cada um) fica no `host` dele.
- Testes no Windows: o mesmo comando, no CI (x64) e na VM (ARM64). O Helper falso escuta num named pipe com o nome tirado do diretório de teste. Do Mac, `cargo xwin build --workspace --all-targets --target x86_64-pc-windows-msvc` mostra se compila, com o LLVM do brew no `PATH`. Um executável com `install`, `setup` ou `update` no nome pede administrador no Windows: não dê esses nomes a arquivos de `tests/`.
- Wintun: `windows/wintun.sh aarch64|x86_64 <pasta>` baixa a `wintun.dll` oficial, na versão e no SHA-256 fixados nele. O Helper do Windows só a carrega da pasta do próprio executável: para o do cargo e para os testes, ela fica em `rust/target/debug`.
- Rede real no Windows: `cargo test -p vpnconnect-helper -- --ignored real_network`, como administrador e com a `wintun.dll` em `rust/target/debug`. Os testes criam o adaptador e mexem nas rotas e no DNS da máquina, um por vez, e desfazem tudo. Se a execução for morta no meio, apague as chaves `VPNConnect-*` de `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig` e rode `sc.exe control Dnscache paramchange`: em full tunnel, elas deixam a máquina sem DNS. Rodam na VM, pelo `ssh`, e no CI.
- Interoperabilidade do OpenVPN: `cargo test -p vpnconnect-helper -- --ignored interop`, obrigatório antes do merge do que mexe no Engine OpenVPN, porque o CI não o roda. Ele leva o Engine, com a camada de SO falsa, ao openvpn da comunidade (a estável atual e uma 2.4) em contêineres Linux, com certificados feitos na hora. Pede um docker, o do contexto em uso ou o de `DOCKER_CONTEXT`, com o `/dev/net/tun`; não pede administrador nem mexe na rede da máquina. Na primeira vez compila os servidores, o que leva alguns minutos. Os contêineres somem no fim, mesmo com o teste morto no meio; só um que ainda não tinha iniciado fica parado, e sai com `docker rm` pelo label `vpnconnect=openvpn-interop`. Ficam também as imagens `vpnconnect-openvpn-interop`. Cenário novo é uma entrada em `SCENARIOS`, no `rust/helper/src/openvpn/tests/interop.rs`, e roda por TCP e por UDP. Os datagramas vão pelo `docker exec`, e não por uma porta publicada, porque o docker numa VM nem sempre encaminha UDP.
- App: `macos/build.sh debug` gera os bindings e monta `macos/.build/app/debug/VPN Connect.app`. O `release` monta também o DMG e o `.app.tar.gz`. A assinatura é ad hoc; a do Developer ID entra só pelo `macos/release.sh`. O segundo argumento é a arquitetura (`aarch64` ou `x86_64`).
- App do Windows: `windows/build.sh debug` monta em contêiner Linux a pasta `windows/.build/app/debug/<arquitetura>`, com o `VPN Connect.exe` e tudo o que ele pede, a CLI, o Helper e a `wintun.dll`. O `release` monta também o MSI, ao lado da pasta, com o `wixl` do msitools. O segundo argumento é a arquitetura, como no do macOS; as duas saem do mesmo contêiner. Pede um docker com uns 6 GB de memória. O SDK do Windows, os crates e o NuGet ficam em `~/.cache/vpnconnect-windows`.
- A versão do `uniffi-bindgen-cs`, no `windows/container/Dockerfile`, acompanha a do UniFFI no `rust/core/Cargo.toml`: as duas mudam juntas.
- Para abrir o app com Profiles fictícios, crie-os com a CLI do bundle de debug e rode o `Contents/MacOS/vpnconnect` dele com `VPNCONNECT_TEST_HOME` num diretório temporário; sem a variável, ele abre os seus Profiles. No Windows, a mesma variável vale para o `VPN Connect.exe` de debug, aberto na VM.
- O `macos/build.sh` assina o Helper antes de compilar o `core` e lhe passa o SHA-256 dele em `VPNCONNECT_HELPER_SHA256`; o instalador só aceita esse Helper ([ADR 0002](docs/adr/0002-own-engine-replaces-openfortivpn.md)). Um executável feito só pelo cargo não tem o hash e não instala o Helper.
- A versão do app, do Helper e da CLI sai do `rust/Cargo.toml`. A tag da release é `v` mais ela, e o workflow recusa outra.
- A release sai do `macos/release.sh <notas.md>`, num Mac, na `main` limpa e atualizada ([ADR 0009](docs/adr/0009-developer-id-signing.md)). Ele monta, assina e notariza o app das duas arquiteturas, deixa os DMGs e os `.app.tar.gz` num rascunho e envia a tag. O workflow (`.github/workflows/release.yml`) junta os MSIs, publica e atualiza o Homebrew. Não envie a tag à mão: sem o rascunho, o workflow falha. As credenciais vêm do `pass`, pelas entradas em `CODESIGN_ENTRY` e `NOTARY_ENTRY`.
- Para ensaiar a release sem publicar nada: `macos/release.sh --dry-run` e `gh workflow run release.yml --ref <branch>`, que deixa os MSIs como artefato da execução.
- Ícone: o `macos/AppIcon.icon` é um documento do Icon Composer. O fundo fica no `icon.json` e o escudo em `Assets/`, cada um na versão clara e na escura; o sistema troca entre elas e tira delas o ícone transparente e o tingido. Compilar o ícone é o único passo que pede o Xcode (26 ou mais novo). Por isso o resultado é versionado e o `build.sh` só o copia. Depois de mudar o ícone, compile-o a partir da raiz:

  ```sh
  out=$(mktemp -d)
  DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer xcrun actool macos/AppIcon.icon \
    --compile "$out" --app-icon AppIcon --platform macosx --target-device mac \
    --minimum-deployment-target 13.0 --output-partial-info-plist "$out/partial.plist" \
    --errors --warnings
  cp "$out/Assets.car" "$out/AppIcon.icns" macos/
  ```

  Confira cada aparência antes do commit. O `ictool`, em `Contents/Executables` do Icon Composer que vem no Xcode, desenha uma por vez (`--rendition Default`, `Dark`, `ClearLight`, `ClearDark`, `TintedLight` ou `TintedDark`).

  O ícone do Windows é o `windows/app/AppIcon.svg`, com o mesmo escudo; o `windows/build.sh` faz o `.ico` a cada build. Se o fundo mudar no `icon.json`, mude-o lá também. Os da área de notificação são os `windows/app/Tray*.svg`, em `currentColor`: o build faz de cada um a versão da barra clara e a da escura.

## VM do Windows

Teste que derruba a rede ou sobe uma VPN no Windows roda só dentro da VM `vpnconnect-windows`, nunca na máquina de desenvolvimento. Ela é um Windows 11 ARM64 sob QEMU, com rede NAT, o toolchain stable do Rust e o Build Tools da Microsoft.

- Precisa de `qemu` 11 ou mais novo (brew), `jq`, `pass` e da chave `~/.ssh/id_ed25519`. `windows/vm.sh create` baixa a ISO da Microsoft, gera a senha em `vpnconnect/windows-vm` no `pass` e instala tudo sem cliques. Disco, ISOs e sockets ficam em `~/VMs/vpnconnect-windows`, fora do git.
- `start` e `stop` ligam e desligam. `ssh '<comando>'` roda em PowerShell como administrador; `put` e `get` copiam arquivos e pastas.
- Programa de janela só abre na sessão do usuário: `windows/vm.sh open <programa> [argumentos]`, seguido de `shot <arquivo.png>` para a captura. Na VM, o Mac responde em `10.0.2.2`.
- Para os testes, copie a árvore sem `rust/target`, `macos/.build` e `windows/.build` e rode o `cargo` pelo `open`, com a saída num arquivo: `windows/vm.sh open cmd.exe '/c cd /d C:\Users\vpn\vpnconnect\rust && cargo test --workspace > C:\Users\vpn\test.log 2>&1'`. Pelo `ssh`, o teste do cofre de senhas falha, porque o logon por chave não tem acesso ao Credential Manager.
- Queda e volta da rede: `windows/network-drop.sh`, com a VM ligada, sobe uma Sessão dentro dela contra um gateway falso no Mac, o Fortinet ou, com `windows/network-drop.sh openvpn`, o OpenVPN por UDP, ou por TCP com `openvpn-tcp`, e tira e devolve o endereço da placa. Uma tarefa do Windows religa a rede mesmo que o teste morra. Não use `Disable-NetAdapter` na VM: na vez em que foi usado, o Windows caiu com `BAD_POOL_HEADER` e o reinício travou no firmware. A causa não foi investigada.
- `helper install` só registra o serviço a partir de `Program Files`: instale o MSI, ou copie o `vpnconnect.exe`, o `vpnconnect-helper.exe` e a `wintun.dll` para `C:\Program Files\VPN Connect` antes.
- `windows/e2e.sh` percorre a CLI na VM, com o serviço real em Program Files e um usuário comum que ele cria e apaga; com `--shutdown`, também desliga e liga a VM com uma Sessão no ar.
- `windows/vm/profiles.ps1 -Cli <vpnconnect.exe>` cria os Profiles fictícios das capturas da casca; fora da VM ele exige `VPNCONNECT_TEST_HOME`, e com o executável de debug os Profiles ficam fora dos seus.
- Para refazer do zero, rode `stop`, apague o `.qcow2` e rode `create` de novo.

## Idioma

- **Inglês:** identificadores, nomes de arquivo e de branch, textos da GUI e da CLI, logs, mensagens de erro e o `README.md`.
- **PT-BR:** comentários, `docs/`, `GLOSSARY.md`, commits, issues e PRs. Os termos do glossário ficam como estão lá.

## Contribuição

- Trabalhe numa branch e abra um PR para a `main`. O CI roda `cargo test --workspace` no macOS e no Windows e monta os dois apps; tudo precisa passar.
- Um PR trata de um assunto só. Comportamento novo ou corrigido leva teste.
- Commit: prefixo Conventional Commits e título em PT-BR no presente, com até 72 caracteres (`feat: Adiciona login por senha com OTP no Check Point`). No corpo, um item `-` por mudança.
- Decisão que muda a arquitetura entra como ADR em `docs/adr/`, no mesmo PR.
- O `cargo fmt` ainda não é aplicado ao repositório: siga o estilo do arquivo e formate só o que você mudou.
- Endereço de gateway, usuário, senha, cookie de sessão e log de uma VPN real ficam fora do código, dos testes, das issues e dos PRs. Use os gateways falsos da suíte.

## Onde ler

- `GLOSSARY.md`: a linguagem do domínio (Profile, Helper, Engine, CLI). Use esses termos no código, nos testes e nos commits.
- `docs/adr/`: decisões de arquitetura. Leia antes de mexer na área que cada uma cobre.
- `docs/fortinet-protocol.md`: o protocolo Fortinet que o Engine fala.
- `docs/checkpoint-protocol.md`: o protocolo Check Point que o Engine fala (túnel SSL e login pelo IdP ou por senha).
- `docs/openvpn-protocol.md`: o protocolo OpenVPN que o Engine fala, e o que ele ainda recusa.

## CLI em paridade com a GUI (OBRIGATÓRIO)

Uma feature da GUI só está pronta quando a CLI a cobre. Toda feature que mexe em Profiles, sessão, settings ou Helper entrega, no mesmo PR:

1. o comando em `rust/core/src/cli/`, com a flag `--json` e o help em `args.rs` explicando como as flags se combinam;
2. o código de saída e o `code` de cada erro novo na tabela de `rust/core/src/cli/output.rs`;
3. o teste e2e em `rust/core/tests/cli.rs`;
4. a skill atualizada em `rust/core/src/cli/skill/SKILL.md`: o comando, o que é decisão humana e os códigos de erro novos.

Fica de fora da CLI só o que existe por ser janela: menu da barra de menus, notificações nativas e preferências visuais. `rust/core/tests/skill.rs` falha se a skill citar comando ou flag que não existe, ou esquecer um código da tabela de saída.
