import AppKit

/// Um segundo `terminate`, com o primeiro à espera da resposta, sairia na hora, sem perguntar.
final class Application: NSApplication {
    fileprivate var isQuitting = false

    override func terminate(_ sender: Any?) {
        if !isQuitting { super.terminate(sender) }
    }
}

/// O ciclo de vida do app. É dono do modelo, que por isso começa antes das janelas.
final class AppDelegate: NSObject, NSApplicationDelegate {
    let model = AppModel()

    /// Todo Quit passa por aqui, o do logout inclusive. O Rust encerra a Sessão e diz quando sair.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard model.quit() else { return .terminateNow }
        (sender as? Application)?.isQuitting = true
        return .terminateLater
    }
}
