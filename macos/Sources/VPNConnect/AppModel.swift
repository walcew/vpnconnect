import AppKit
import VPNConnectCore

/// O snapshot que a casca desenha e as ações que ela devolve ao Rust.
final class AppModel: ObservableObject {
    @Published private(set) var snapshot: Snapshot? {
        // Sem o foco no texto, o VoiceOver não diria o que aconteceu com a instalação ou o ajuste.
        didSet {
            announce(snapshot?.settings.helper.announcement, was: oldValue?.settings.helper.announcement)
            announce(snapshot?.settings.helper.error, was: oldValue?.settings.helper.error)
            announce(snapshot?.settings.dnsFallback.error, was: oldValue?.settings.dnsFallback.error)
        }
    }
    /// Fora do `@Published` de cima: uma amostra de banda só redesenha quem a mostra.
    let throughput = ThroughputModel()
    let log = LogModel()
    private var facade: Facade?

    init() {
        facade = Facade(observer: Observer(model: self))
        log.facade = facade
    }

    func select(_ id: String) { facade?.selectProfile(id: id) }
    func perform(_ command: Command) { facade?.perform(command: command) }
    func submitCode(_ id: UInt64, _ code: String) { facade?.submitCode(id: id, code: code) }
    func trustCertificate(_ id: UInt64) { facade?.trustCertificate(id: id) }
    func cancelRequest(_ id: UInt64) { facade?.cancelRequest(id: id) }
    func saveProfile(_ id: UInt64, _ draft: ProfileDraft, _ password: String) { facade?.saveProfile(id: id, draft: draft, password: password) }
    func closeEditor(_ id: UInt64) { facade?.closeEditor(id: id) }
    func askDeleteProfile(_ id: UInt64) { facade?.askDeleteProfile(id: id) }
    func cancelDeleteProfile(_ id: UInt64) { facade?.cancelDeleteProfile(id: id) }
    func deleteProfile(_ id: UInt64) { facade?.deleteProfile(id: id) }
    func reload() { facade?.reload() }
    /// `false` se não há quem responda.
    func quit() -> Bool { facade?.quit() ?? false }

    /// Recebe os snapshots na thread do Rust e os leva, na ordem, para a principal. `Sendable` sem
    /// checagem porque `model` só é lido na principal.
    private final class Observer: FacadeObserver, @unchecked Sendable {
        private weak var model: AppModel?

        init(model: AppModel) { self.model = model }

        func onSnapshot(snapshot: Snapshot) {
            DispatchQueue.main.async { self.model?.snapshot = snapshot }
        }

        func onThroughput(throughput: Throughput) {
            DispatchQueue.main.async { self.model?.throughput.value = throughput }
        }

        func onLogChanged() {
            DispatchQueue.main.async { self.model?.log.changed() }
        }

        /// Antes do snapshot com o pedido: a sheet precisa da janela à vista.
        func onShowWindow() {
            DispatchQueue.main.async { showMainWindow() }
        }

        /// Fora da fila principal: se o Quit veio de um bloco dela, ela só volta a andar depois dele.
        func onReadyToQuit() {
            RunLoop.main.perform(inModes: [.common, .modalPanel]) { NSApp.reply(toApplicationShouldTerminate: true) }
            CFRunLoopWakeUp(CFRunLoopGetMain())
        }

        func onNotify(title: String, body: String) {
            Notifications.shared.post(title: title, body: body)
        }

        /// O Rust decide quando e só manda http ou https. Se não abrir, fica o Open Browser Again.
        func onOpenUrl(url: String) {
            DispatchQueue.main.async {
                if let url = URL(string: url) { NSWorkspace.shared.open(url) }
            }
        }
    }
}

/// Faz o VoiceOver dizer o que mudou longe do foco.
func announce(_ text: String?, was old: String? = nil) {
    guard let text, text != old else { return }
    NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested, userInfo: [
        .announcement: text,
        .priority: NSAccessibilityPriorityLevel.high.rawValue,
    ])
}

/// Traz a janela principal para a frente, na thread principal.
// shortcut: conta com a janela fechada seguir em `NSApp.windows` (com duas cenas `Window`, fechá-la não
// encerra o app) e com o identificador que o SwiftUI dá à cena começar pelo id `main`; a #86 usa `openWindow`.
func showMainWindow() {
    NSApp.unhide(nil)
    // Pelo id da cena: a de Settings ou a de Log também podem ser a principal.
    if let window = NSApp.windows.first(where: { $0.identifier?.rawValue.hasPrefix("main") == true }) {
        window.deminiaturize(nil)
        window.makeKeyAndOrderFront(nil)
    }
    NSApp.activate(ignoringOtherApps: true)
}

final class ThroughputModel: ObservableObject {
    @Published fileprivate(set) var value: Throughput?
}
