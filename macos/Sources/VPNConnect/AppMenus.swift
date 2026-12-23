import SwiftUI
import VPNConnectCore

/// Os comandos da janela nos menus do app. Rótulo, comando e disponibilidade vêm do Rust; o atalho é da casca.
struct AppMenus: Commands {
    @ObservedObject var model: AppModel
    @ObservedObject var sidebar: SidebarModel
    /// Fora do snapshot: estes itens já existem antes do primeiro.
    private let texts = appMenuTexts()
    /// Só com a janela principal recebendo o teclado há um Profile selecionado à vista para se agir nele.
    @FocusedValue(\.isMainWindow) private var isMainWindow

    var body: some Commands {
        CommandGroup(replacing: .newItem) {
            if let commands = model.snapshot?.commands {
                // Vale de qualquer janela do app: a sheet é da principal, que vem para a frente.
                CommandButton(button: commands.newProfile) {
                    AppWindows.showMain()
                    model.perform($0)
                }
                .keyboardShortcut("n")
                Divider()
                onSelection(commands.connect).keyboardShortcut("k")
                CommandButton(button: commands.disconnect, perform: model.perform)
                    .keyboardShortcut("k", modifiers: [.command, .shift])
                Divider()
                onSelection(commands.edit).keyboardShortcut("i")
                onSelection(commands.delete).keyboardShortcut(.delete)
            }
        }
        // O SwiftUI não põe o Close num app sem janelas repetíveis. Também é este item, que não espera o
        // primeiro snapshot, que faz o menu File existir: menu que nasce vazio não é criado.
        CommandGroup(replacing: .saveItem) {
            Button(texts.closeWindow) { NSApp.keyWindow?.performClose(nil) }.keyboardShortcut("w")
        }
        // No lugar do `SidebarCommands`, cujo item não troca de Show para Hide. Antes do grupo, e não no
        // lugar dele, que levaria o Enter Full Screen junto.
        CommandGroup(before: .sidebar) {
            Button(sidebar.isHidden ? texts.showSidebar : texts.hideSidebar, action: sidebar.toggle)
                .keyboardShortcut("s", modifiers: [.command, .control])
                .disabled(isMainWindow == nil)
        }
        // O app não tem livro de ajuda: o item padrão só abriria um aviso de que ele falta.
        CommandGroup(replacing: .help) {
            Button(texts.help) {
                if let url = URL(string: texts.helpUrl) { NSWorkspace.shared.open(url) }
            }
        }
        // No lugar do item que a cena de Log poria, sem atalho e com outro nome.
        CommandGroup(before: .windowList) {
            if let commands = model.snapshot?.commands {
                CommandButton(button: commands.showLog, perform: model.perform).keyboardShortcut("l")
                Divider()
            }
        }
    }

    private func onSelection(_ button: PanelButton) -> some View {
        CommandButton(button: button, perform: model.perform).disabled(isMainWindow == nil)
    }
}

/// Um comando do Rust como item de menu.
struct CommandButton: View {
    let button: PanelButton
    let perform: (Command) -> Void

    var body: some View {
        Button(button.label) { perform(button.command) }.disabled(!button.enabled)
    }
}

private struct MainWindowKey: FocusedValueKey {
    typealias Value = Bool
}

extension FocusedValues {
    var isMainWindow: Bool? {
        get { self[MainWindowKey.self] }
        set { self[MainWindowKey.self] = newValue }
    }
}
