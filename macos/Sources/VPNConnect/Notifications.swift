import AppKit
import UserNotifications

/// As notificações do sistema que o Rust pede.
final class Notifications: NSObject, UNUserNotificationCenterDelegate {
    static let shared = Notifications()
    /// Sem bundle (o executável solto do SwiftPM) não há centro, e pedi-lo derruba o processo.
    private var center: UNUserNotificationCenter? { Bundle.main.bundleIdentifier == nil ? nil : .current() }

    /// Antes de o app terminar de abrir, para o clique que o abriu chegar aqui.
    func start() { center?.delegate = self }

    /// Pede a permissão no primeiro aviso; depois o sistema responde sozinho. Sem ela, nada acontece.
    func post(title: String, body: String) {
        center?.requestAuthorization(options: [.alert]) { granted, error in
            if let error { NSLog("Couldn’t ask to show notifications: %@", "\(error)") }
            guard granted else { return }
            let content = UNMutableNotificationContent()
            content.title = title
            content.body = body
            let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
            UNUserNotificationCenter.current().add(request) { error in
                if let error { NSLog("Couldn’t show a notification: %@", "\(error)") }
            }
        }
    }

    /// Como na GUI em Tauri, o app à frente não mostra banner. O sistema chama isto também com o app atrás
    /// de outro, e aí o banner tem de sair.
    func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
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
