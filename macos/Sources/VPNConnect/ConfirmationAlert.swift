import AppKit
import SwiftUI
import VPNConnectCore

/// O alerta do sistema sobre a janela desta view, enquanto o Rust tiver algo a confirmar. É o `NSAlert`
/// porque o `.alert` do SwiftUI, com um botão destrutivo, não dá ao Cancel o Return e o Esc juntos.
struct ConfirmationAlert: NSViewRepresentable {
    let confirmation: Confirmation?
    let onCancel: () -> Void
    let onConfirm: () -> Void

    final class Coordinator {
        var alert: NSAlert?
        /// Já respondido: não reabre enquanto o Rust não o retira.
        var answered = false

        func dismiss() {
            guard let window = alert?.window else { return }
            alert = nil
            window.sheetParent?.endSheet(window, returnCode: .abort)
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    final class Anchor: NSView {
        var update: () -> Void = {}

        /// A sheet que já nasce com a confirmação ainda não tem janela quando o SwiftUI atualiza a view.
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            // Na volta seguinte do run loop, com a sheet já no ar.
            if window != nil { DispatchQueue.main.async { [weak self] in self?.update() } }
        }
    }

    func makeNSView(context: Context) -> Anchor { Anchor() }

    func updateNSView(_ view: Anchor, context: Context) {
        view.update = { [weak view, coordinator = context.coordinator] in
            if let view { show(in: view, coordinator) }
        }
        view.update()
    }

    private func show(in view: NSView, _ coordinator: Coordinator) {
        guard let confirmation else {
            coordinator.answered = false
            coordinator.dismiss()
            return
        }
        // Já aberto, acompanha o texto, que muda se a CLI renomear o Profile.
        if let alert = coordinator.alert {
            if alert.messageText != confirmation.title || alert.informativeText != confirmation.message {
                alert.messageText = confirmation.title
                alert.informativeText = confirmation.message
                alert.layout()
            }
            return
        }
        guard !coordinator.answered, let window = view.window else { return }
        let alert = NSAlert()
        alert.messageText = confirmation.title
        alert.informativeText = confirmation.message
        let cancel = alert.addButton(withTitle: confirmation.cancel)
        alert.addButton(withTitle: confirmation.confirm).hasDestructiveAction = true
        // Um botão só tem um atalho, e o Cancel precisa do Return e do Esc: o Esc vai num invisível.
        cancel.keyEquivalent = "\r"
        let escape = NSButton(frame: .zero)
        escape.keyEquivalent = "\u{1b}"
        escape.target = cancel
        escape.action = #selector(NSButton.performClick(_:))
        escape.refusesFirstResponder = true
        escape.isTransparent = true
        escape.cell?.setAccessibilityElement(false)
        alert.accessoryView = escape
        coordinator.alert = alert
        alert.beginSheetModal(for: window) { response in
            guard response == .alertFirstButtonReturn || response == .alertSecondButtonReturn else { return }
            coordinator.alert = nil
            coordinator.answered = true
            response == .alertSecondButtonReturn ? onConfirm() : onCancel()
        }
    }

    static func dismantleNSView(_ view: Anchor, coordinator: Coordinator) {
        coordinator.dismiss()
    }
}
