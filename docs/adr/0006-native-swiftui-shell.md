# A GUI passa a ser uma casca nativa sobre o Rust, em SwiftUI no macOS

**Status:** aceito em 2026-12-22 e em vigor desde a 1.0.0, a primeira versão com a casca SwiftUI no lugar da GUI em Tauri e React.

A janela desenhava os próprios controles em HTML sobre uma webview. Foco, teclado, acessibilidade, menus e materiais do macOS precisavam ser imitados um a um. Decidimos que **cada sistema tem a sua casca nativa** sobre o mesmo Rust. A primeira, e a única por enquanto, é a do macOS: **SwiftUI**, com AppKit onde o SwiftUI não chega, no **macOS 13 ou mais novo**. O mesmo cliente deve chegar depois ao Windows e ao Linux, e as fronteiras já são desenhadas para isso.

- **A casca não decide.** Ela desenha o snapshot do estado e devolve ações. Estado, validação e textos ficam no Rust, onde os testes alcançam.
- **A ponte é o UniFFI**, que gera os bindings Swift a partir do Rust. Os bindings são gerados no build e não são versionados.
- **A CLI continua sendo um modo do mesmo executável** ([ADR 0003](0003-cli-as-app-executable-mode.md)): o Keychain libera as senhas pelo binário que as gravou. O executável decide entre CLI e GUI antes de criar o `NSApplication`.
- **A ponte fala do domínio**, sem nada de SwiftUI ou AppKit, para servir às próximas cascas.
- **O Helper e o protocolo dele não mudam.** A GUI continua sendo um cliente do socket, igual à CLI.
- **O build da casca usa só as Command Line Tools**, sem exigir o Xcode de quem contribui.

## Considered Options

- **Manter Tauri e React e refazer as telas**: muda menos e uma GUI só serviria aos três sistemas, mas os controles continuariam sendo imitações nos três.
- **Casca SwiftUI com a lógica em Swift**: duplicaria no Swift o que a CLI já usa do Rust.

## Consequences

- Cada sistema novo pede uma casca própria. O comportamento é escrito e testado uma vez, no Rust; o desenho das telas se repete. O toolkit do Windows e o do Linux ficam para um ADR do port.
- O port também precisa cobrir o que hoje só existe para o macOS: a trait `Os` e a observação da rede (`net/system.rs`, `net/watch.rs`), o socket do Helper e a regra de quem pode usá-lo (`server.rs`, `helper_client.rs`), a instalação do Helper (`helper_installer.rs`), a leitura do DNS (`dns_manager.rs`) e o cofre de senhas (`keychain.rs`).
- O mínimo sobe do macOS 12 para o 13, a versão que traz o `MenuBarExtra`.
- Sem o Xcode, as macros do SwiftUI não compilam: `@State` falha com o SDK do macOS 27. O estado da casca fica em `ObservableObject`. O `@Observable` também fica de fora, porque exige o macOS 14.
- Saíram o Tauri, o React e o npm. Barra de menus, notificações, ícone no Dock, empacotamento, assinatura ad-hoc e a release passaram a ser do projeto (`macos/build.sh`).
- O bundle id, o diretório de dados e o service do Keychain continuam os mesmos, para preservar os Profiles e as senhas de quem atualiza.
