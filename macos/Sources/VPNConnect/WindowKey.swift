import AppKit
import SwiftUI

extension View {
    /// Chama `action` quando a janela desta view passa a receber o teclado; o foco das outras não conta.
    func onWindowKey(_ action: @escaping () -> Void) -> some View {
        background(WindowKeyWatcher(action: action))
    }
}

private struct WindowKeyWatcher: NSViewRepresentable {
    let action: () -> Void

    func makeNSView(context: Context) -> Watcher { Watcher() }

    func updateNSView(_ view: Watcher, context: Context) { view.action = action }

    final class Watcher: NSView {
        var action: () -> Void = {}
        private var token: NSObjectProtocol?

        override func viewDidMoveToWindow() {
            if let token { NotificationCenter.default.removeObserver(token) }
            token = nil
            // Sem janela, um observador sem objeto ouviria todas.
            guard let window else { return }
            token = NotificationCenter.default.addObserver(forName: NSWindow.didBecomeKeyNotification, object: window, queue: .main) { [weak self] _ in
                self?.action()
            }
        }

        deinit {
            if let token { NotificationCenter.default.removeObserver(token) }
        }
    }
}
