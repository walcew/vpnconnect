import AppKit
import SwiftUI

/// Abre as janelas, com ou sem outra no ar, e mantém o ícone no Dock só enquanto há alguma.
enum AppWindows {
    /// Guardado pelo ícone da barra de menus, que existe sem janela nenhuma, e pela janela principal.
    static var open: OpenWindowAction?

    /// A principal, para a frente. Só na thread principal, como tudo aqui.
    static func showMain() { show(MainView.id) }

    /// O app à frente, sem mexer nas janelas.
    static func activate() { present {} }

    static func show(_ id: String) {
        present {
            open?(id: id)
            window(id)?.deminiaturize(nil)
        }
    }

    static func showSettings() {
        // O item que a cena de Settings põe no menu do app: o `openSettings` só existe do macOS 14 em diante.
        present {
            guard let menu = NSApp.mainMenu?.items.first?.submenu,
                  let index = menu.items.firstIndex(where: { $0.keyEquivalent == "," }) else {
                NSLog("Couldn’t find the Settings item in the app menu")
                return
            }
            menu.performActionForItem(at: index)
        }
    }

    private static func present(_ show: () -> Void) {
        // Antes de a janela aparecer: ativado sem Dock, o app ficaria sem a barra de menus dele.
        NSApp.setActivationPolicy(.regular)
        NSApp.unhide(nil)
        show()
        NSApp.activate(ignoringOtherApps: true)
    }

    /// Ao fechar a última janela, o app fica só na barra de menus.
    static func watch() {
        NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: nil, queue: .main) { _ in
            // Depois do aviso, quando a janela já saiu.
            DispatchQueue.main.async {
                if !anyOpen { NSApp.setActivationPolicy(.accessory) }
            }
        }
        // O AppKit não encerra o app com uma sheet aberta, e o Quit e o logout parariam num pedido de código.
        NotificationCenter.default.addObserver(forName: NSWindow.willBeginSheetNotification, object: nil, queue: .main) { note in
            DispatchQueue.main.async {
                (note.object as? NSWindow)?.attachedSheet?.preventsApplicationTerminationWhenModal = false
            }
        }
    }

    /// Qualquer janela com barra de título: a principal, a de Log, a de Settings e a About. Escondido com ⌘H, o
    /// app não tem janela à vista, mas elas continuam abertas.
    private static var anyOpen: Bool {
        NSApp.isHidden || NSApp.windows.contains { $0.styleMask.contains(.titled) && ($0.isVisible || $0.isMiniaturized) }
    }

    /// Onde se prende um seletor de arquivo ou um aviso: a sheet aberta na principal, ou ela.
    static var front: NSWindow? {
        guard let main = window(MainView.id), main.isVisible else { return nil }
        return main.attachedSheet ?? main
    }

    static var mainIsVisible: Bool { window(MainView.id)?.isVisible == true }

    /// O SwiftUI começa o identificador da janela pelo id da cena.
    private static func window(_ id: String) -> NSWindow? {
        NSApp.windows.first { $0.identifier?.rawValue.hasPrefix(id) == true }
    }
}
