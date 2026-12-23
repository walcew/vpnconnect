import AppKit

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
        guard model.quit() else { return .terminateNow }
        (sender as? Application)?.isQuitting = true
        Notifications.shared.isQuitting = true
        return .terminateLater
    }
}
