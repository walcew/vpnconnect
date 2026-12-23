import AppKit
import UserNotifications

/// As notificações do sistema que o Rust pede.
final class Notifications: NSObject, UNUserNotificationCenterDelegate {
    static let shared = Notifications()
    /// Sem bundle (o executável solto do SwiftPM) não há centro, e pedi-lo derruba o processo.
    private var center: UNUserNotificationCenter? { Bundle.main.bundleIdentifier == nil ? nil : .current() }

    /// As que o sistema ainda não recebeu.
    private let pending = DispatchGroup()
    /// Encerrando, o app à frente some logo: o aviso precisa do banner.
    var isQuitting = false

    /// Antes de o app terminar de abrir, para o clique que o abriu chegar aqui.
    func start() { center?.delegate = self }

    /// Pede a permissão no primeiro aviso; depois o sistema responde sozinho. Sem ela, nada acontece.
    func post(title: String, body: String) {
        guard let center else { return }
        pending.enter()
        center.requestAuthorization(options: [.alert]) { [pending] granted, error in
            if let error { NSLog("Couldn’t ask to show notifications: %@", "\(error)") }
            guard granted else { return pending.leave() }
            let content = UNMutableNotificationContent()
            content.title = title
            content.body = body
            let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
            UNUserNotificationCenter.current().add(request) { error in
                if let error { NSLog("Couldn’t show a notification: %@", "\(error)") }
                pending.leave()
            }
        }
    }

    /// Chama `done` quando o sistema tiver recebido os avisos já pedidos. O pedido de permissão pode ficar
    /// sem resposta, e o Quit não espera por ele além do limite.
    func whenHandedOver(_ done: @escaping @Sendable () -> Void) {
        DispatchQueue.global(qos: .userInitiated).async { [pending] in
            _ = pending.wait(timeout: .now() + 2)
            done()
        }
    }

    /// Como na GUI em Tauri, o app à frente não mostra banner. O sistema chama isto também com o app atrás
    /// de outro, e aí o banner tem de sair.
    func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        // A fila principal pode estar parada à espera do Quit.
        if isQuitting { return completionHandler([.banner, .list]) }
        DispatchQueue.main.async {
            completionHandler(NSApp.isActive ? .list : [.banner, .list])
        }
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        DispatchQueue.main.async {
            AppWindows.showMain()
            completionHandler()
        }
    }
}
