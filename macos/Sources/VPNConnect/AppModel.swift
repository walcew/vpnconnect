import AppKit
import VPNConnectCore

/// O snapshot que a casca desenha e as ações que ela devolve ao Rust.
final class AppModel: ObservableObject {
    @Published private(set) var snapshot: Snapshot? {
        // Sem o foco no texto, o VoiceOver não diria o que aconteceu com a instalação ou o ajuste.
        didSet {
            announce(snapshot?.settings.helper.announcement, was: oldValue?.settings.helper.announcement)
            announce(snapshot?.settings.helper.error, was: oldValue?.settings.helper.error)
            announce(snapshot?.settings.generalError, was: oldValue?.settings.generalError)
        }
    }
    /// Fora do `@Published` de cima: uma amostra de banda só redesenha quem a mostra.
    let throughput = ThroughputModel()
    let log = LogModel()
    let sidebar = SidebarModel()
    /// O que está digitado na última sheet de Profile. Só vale com um editor no snapshot.
    weak var typedProfile: ProfileSheet.Typed?
    private var facade: Facade?

    init() {
        facade = Facade(observer: Observer(model: self))
        log.facade = facade
    }

    func select(_ id: String) { facade?.selectProfile(id: id) }
    func perform(_ command: Command) {
        switch command {
        // A janela de Log e os seletores de arquivo são da casca: o Rust só diz quando os comandos deles valem.
        case .showLog: AppWindows.show(LogView.id)
        case .importProfile: ProfileFiles.choose { self.facade?.importProfile(path: $0) }
        case .exportProfile(let id, let name): ProfileFiles.save(as: name) { self.facade?.exportProfile(profileId: id, path: $0) }
        default: facade?.perform(command: command)
        }
    }
    func submitCode(_ id: UInt64, _ code: String) { facade?.submitCode(id: id, code: code) }
    func trustCertificate(_ id: UInt64) { facade?.trustCertificate(id: id) }
    func chooseLoginOption(_ id: UInt64, _ option: String) { facade?.chooseLoginOption(id: id, option: option) }
    func cancelRequest(_ id: UInt64) { facade?.cancelRequest(id: id) }
    func saveProfile(_ id: UInt64, _ draft: ProfileDraft, _ password: String) { facade?.saveProfile(id: id, draft: draft, password: password) }
    func closeEditor(_ id: UInt64) { facade?.closeEditor(id: id) }
    func askDeleteProfile(_ id: UInt64) { facade?.askDeleteProfile(id: id) }
    func cancelDeleteProfile(_ id: UInt64) { facade?.cancelDeleteProfile(id: id) }
    func deleteProfile(_ id: UInt64) { facade?.deleteProfile(id: id) }
    func reload() { facade?.reload() }
    func windowOpened() { facade?.windowOpened() }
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
            DispatchQueue.main.async { AppWindows.showMain() }
        }

        /// Fora da fila principal: se o Quit veio de um bloco dela, ela só volta a andar depois dele.
        func onReadyToQuit() {
            Notifications.shared.whenHandedOver {
                RunLoop.main.perform(inModes: [.common, .modalPanel]) { (NSApp as? Application)?.leave() }
                CFRunLoopWakeUp(CFRunLoopGetMain())
            }
        }

        func onAlert(alert: Alert) {
            DispatchQueue.main.async {
                let shown = NSAlert()
                shown.messageText = alert.title
                shown.informativeText = alert.message
                shown.addButton(withTitle: alert.close)
                if let window = AppWindows.front { shown.beginSheetModal(for: window) } else { shown.runModal() }
            }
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

final class ThroughputModel: ObservableObject {
    @Published fileprivate(set) var value: Throughput?
}
