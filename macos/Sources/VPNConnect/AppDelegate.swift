import AppKit
import VPNConnectCore

/// Um segundo `terminate`, com o primeiro à espera da resposta, sairia na hora, sem perguntar.
final class Application: NSApplication {
    fileprivate var isQuitting = false
    private var mayLeave = false

    override func terminate(_ sender: Any?) {
        if !isQuitting || mayLeave { super.terminate(sender) }
    }

    /// A resposta ao `.terminateLater`. No Quit por evento (Dock, logout), o AppKit ainda chama `terminate`
    /// depois dela para sair.
    func leave() {
        mayLeave = true
        reply(toApplicationShouldTerminate: true)
    }
}

/// O ciclo de vida do app, que segue na barra de menus sem janela nenhuma. É dono do modelo, que por isso
/// começa antes delas.
final class AppDelegate: NSObject, NSApplicationDelegate {
    let model = AppModel()

    func applicationDidFinishLaunching(_ notification: Notification) {
        AppWindows.watch()
        // O sistema pode restaurar o app como ele saiu, sem janela.
        DispatchQueue.main.async {
            if !AppWindows.mainIsVisible { AppWindows.showMain() }
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    /// O clique no Dock, ou abrir o app de novo: a principal volta, mesmo com Log ou Settings no ar.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if AppWindows.mainIsVisible { return true }
        AppWindows.showMain()
        return false
    }

    /// Todo Quit passa por aqui, o do logout inclusive. O Rust encerra a Sessão e diz quando sair.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let application = sender as? Application
        // Antes da pergunta: um segundo Quit com ela aberta não abre outra nem sai.
        application?.isQuitting = true
        guard mayDiscardProfile() else {
            application?.isQuitting = false
            return .terminateCancel
        }
        guard model.quit() else {
            // Fachada parada. No Quit por evento o AppKit ainda chama `terminate` para sair.
            application?.isQuitting = false
            return .terminateNow
        }
        Notifications.shared.isQuitting = true
        return .terminateLater
    }

    /// `false` se a pessoa preferiu voltar à sheet de Profile, com o que ainda não salvou. Sem resposta no
    /// logout, quem decide é o macOS.
    private func mayDiscardProfile() -> Bool {
        guard let editor = model.snapshot?.editor, let typed = model.typedProfile?(),
              let question = quitConfirmation(editor: editor, draft: typed.draft, password: typed.password)
        else { return true }
        // O Quit pode vir do Dock ou da barra de menus, com o app escondido ou atrás de outro. A janela fica
        // como está até a resposta.
        AppWindows.activate()
        let alert = NSAlert(question)
        if ask(alert) == .alertSecondButtonReturn { return true }
        // A sheet volta à vista, mesmo minimizada.
        AppWindows.showMain()
        return false
    }

    /// O `runModal` com o teclado garantido no alerta: o `runModal` não o tira da sheet aberta, e um pedido
    /// de login que chegue depois o levaria. Sem isto, o Return cairia no Save.
    private func ask(_ alert: NSAlert) -> NSApplication.ModalResponse {
        let takeKeyboard = {
            // Só de dentro do laço modal o alerta consegue ser a janela do teclado.
            RunLoop.main.perform(inModes: [.modalPanel]) {
                // O que sobra na fila roda na próxima pergunta, e não pode trazer esta de volta.
                guard NSApp.modalWindow === alert.window else { return }
                // Escondido com ⌘H, o app só fica ativo depois que o `unhide` termina.
                NSApp.activate(ignoringOtherApps: true)
                alert.window.makeKeyAndOrderFront(nil)
            }
        }
        takeKeyboard()
        let observer = NotificationCenter.default.addObserver(forName: NSWindow.didBecomeKeyNotification, object: nil, queue: nil) { note in
            if note.object as? NSWindow !== alert.window { takeKeyboard() }
        }
        defer { NotificationCenter.default.removeObserver(observer) }
        return alert.runModal()
    }
}
