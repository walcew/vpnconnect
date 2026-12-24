# O port para Windows: casca WinUI 3, Helper como serviço e Wintun

**Status:** aceito em 2026-12-23. Entra em vigor com a primeira versão para Windows.

O [ADR 0006](0006-native-swiftui-shell.md) deixou o toolkit do Windows para o ADR do port. Decidimos que o cliente chega ao **Windows 11, em x64 e em ARM64**, com tudo o que a versão 1.0.1 do macOS faz, numa versão só. O Rust comum continua dono dos Engines, do protocolo do Helper, dos Profiles, do estado, da validação e dos textos. O que é do Windows entra atrás das mesmas interfaces que hoje só têm a implementação do macOS.

- **A casca é C# com WinUI 3, sem XAML**, compilada com Native AOT, com o Windows App SDK embutido e sem pacote MSIX. É a receita do nuvemworks desktop. Sem XAML, o app inteiro compila em contêiner Linux (`cargo-xwin` para o Rust, `dotnet publish` para a casca), como o do macOS compila só com as Command Line Tools.
- **A ponte continua sendo o UniFFI**, com o `uniffi-bindgen-cs` gerando os bindings C# no build. A casca do Windows desenha o mesmo snapshot e devolve as mesmas ações.
- **No Windows a CLI é um executável próprio**, `vpnconnect.exe`, ao lado do `VPN Connect.exe` da janela. O [ADR 0003](0003-cli-as-app-executable-mode.md) vale só para o macOS: o motivo dele é o Keychain liberar a senha pelo binário que a gravou, e o Windows Credential Manager não tem essa regra.
- **O Helper é um serviço do Windows que roda como LocalSystem**, registrado por um MSI por máquina, com um pedido de elevação só. O MSI chama `vpnconnect-helper.exe install`, o mesmo caminho que `helper install` e `helper uninstall` usam pela CLI e pela GUI. O binário fica em `Program Files`, onde só um administrador escreve, e por isso dispensa a conferência de SHA-256 que o macOS faz.
- **O canal do Helper é um named pipe**, `\\.\pipe\vpnconnect-helper`. Podem usá-lo o SYSTEM, um administrador elevado e o Usuário presente: o de um logon interativo ativo, no console ou por Área de Trabalho Remota.
- **O túnel usa o Wintun**, com a DLL oficial assinada distribuída sem alteração no MSI. As rotas vão pela IP Helper API, o split DNS pela NRPT e o DNS global pelo adaptador do túnel, com uma regra da NRPT para todos os nomes: sem ela, o Windows aceita a resposta de outra interface para o nome que a VPN diz não existir. Nada lê a saída de `route` ou `netsh`, que muda com o idioma do sistema.
- **As senhas ficam no Windows Credential Manager**, um item por Profile. Os Profiles ficam em `%APPDATA%\VPN Connect` e o estado do Helper em `%ProgramData%\VPN Connect`.
- **O editor de Profile e Settings são páginas da janela**, o editor com a lista de Profiles travada. O WinUI aceita um diálogo por vez, e o gateway pode pedir um código ou a confiança num certificado com o editor aberto. O diálogo fica para os pedidos de login e as confirmações, com o pedido de login na frente.
- **Os textos que citam o sistema são escolhidos no `core`**, por sistema: no Windows, "this PC", "Windows Credential Manager", "the notification area" e "administrator permission".
- **As notificações são as do Windows App SDK** (`AppNotificationManager`), que funciona no app sem pacote, com Native AOT e autocontido: o clique traz a janela do app aberto e abre o app fechado. Por isso a outra opção, o balão do ícone na área de notificação, não foi usada. O Rust diz o texto e a hora, e a casca entrega. Para isso o app grava em HKCU, para cada usuário que o abre, o nome, o ícone e o que o clique executa; na remoção, o MSI apaga o registro de quem a pede.
- **A distribuição é um MSI por arquitetura** na mesma release do GitHub, com a mesma versão e a mesma tag do macOS. Assinatura Authenticode, winget, Store e atualização automática ficam de fora por enquanto.

## Considered Options

- **WinUI 3 com XAML**: é o caminho que as skills e a documentação da Microsoft descrevem, mas o compilador de XAML só roda no Windows e o build deixaria de caber num contêiner Linux.
- **Um executável só, como no macOS**: o Windows fixa em cada executável se ele é de console ou de janela. Um de janela devolve o prompt antes da saída e do código de saída; um de console abre uma janela de console junto com a GUI.
- **Elevar a cada conexão, sem serviço**: pediria elevação em todo Connect, e a Sessão acabaria com o processo que a abriu. O Helper é o dono da Sessão nos dois sistemas.
- **TAP-Windows**: exige instalar um driver à parte. O Wintun é uma DLL assinada que instala o driver e cria o adaptador sob demanda.

## Consequences

- Cada tela passa a ser desenhada duas vezes, em SwiftUI e em WinUI. O comportamento continua escrito e testado uma vez, no Rust.
- O port implementa para o Windows o que o ADR 0006 listou: a trait `Os` e a observação da rede, o canal do Helper e a regra de quem pode usá-lo, a instalação do Helper, a leitura do DNS e o cofre de senhas. Os sinais do processo, a abertura do navegador e a instalação da skill da CLI também ganham uma versão por sistema.
- O CI ganha um job no Windows, em x64, que roda `cargo test --workspace`. O ARM64 é validado numa VM. Não há máquina x64 física de teste.
- Com o app aberto como administrador, o Windows não mostra as notificações.
- Depois de desinstalar ficam as preferências de notificação que o Windows guarda de qualquer app, os avisos que já estavam na Central de Notificações e, num PC com vários usuários, o registro dos que não pediram a remoção, que aponta para um executável que não existe mais.
- Sem assinatura Authenticode, o Windows avisa que o instalador é de um fornecedor desconhecido.
- O `uniffi-bindgen-cs` acompanha uma versão exata do UniFFI: subir o UniFFI passa a depender dele.
- O código do projeto continua sob a licença MIT. A DLL do Wintun vai sem alteração, sob a licença dos binários prontos dela.
- O Windows 10 não é bloqueado, mas não é testado nem prometido.
- O identificador `com.openvpngui.app` continua só no macOS. O Linux fica para outro ADR.
