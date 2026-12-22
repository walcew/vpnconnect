# A GUI passa a ser uma casca SwiftUI sobre o Rust

**Status:** aceito em 2026-12-22, migração ainda não iniciada. Até ela terminar, a GUI publicada é a de Tauri e React em `src/`.

A janela desenha os próprios controles em HTML sobre uma webview. Foco, teclado, acessibilidade, menus e materiais do macOS precisam ser imitados um a um, e o app só existe para macOS. Decidimos refazer a GUI em **SwiftUI**, com AppKit onde o SwiftUI não chega, no **macOS 13 ou mais novo**.

- **A casca não decide.** Ela desenha o snapshot do estado e devolve ações. Estado, validação e textos ficam no Rust, onde os testes alcançam.
- **A ponte é o UniFFI**, que gera os bindings Swift a partir do Rust. Os bindings são gerados no build e não são versionados.
- **A CLI continua sendo um modo do mesmo executável** ([ADR 0003](0003-cli-as-app-executable-mode.md)): o Keychain libera as senhas pelo binário que as gravou. O executável decide entre CLI e GUI antes de criar o `NSApplication`.
- **O Helper e o protocolo dele não mudam.** A GUI continua sendo um cliente do socket, igual à CLI.
- **O build da casca usa só as Command Line Tools**, sem exigir o Xcode de quem contribui.

## Considered Options

- **Manter Tauri e React e refazer as telas**: muda menos, mas os controles continuam sendo imitações dos do sistema.
- **Casca SwiftUI com a lógica em Swift**: duplicaria no Swift o que a CLI já usa do Rust.

## Consequences

- O mínimo sobe do macOS 12 para o 13, a versão que traz o `MenuBarExtra`.
- Sem o Xcode, as macros do SwiftUI não compilam: `@State` falha com o SDK do macOS 27. O estado da casca fica em `ObservableObject`. O `@Observable` também fica de fora, porque exige o macOS 14.
- Saem o Tauri, o React e o npm. Tray, notificações, ícone no Dock, empacotamento, assinatura ad-hoc e a release passam a ser do projeto.
- O bundle id, o diretório de dados e o service do Keychain continuam os mesmos, para preservar os Profiles e as senhas de quem atualiza.
