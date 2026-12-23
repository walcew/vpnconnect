import AppKit
import SwiftUI
import VPNConnectCore

/// O ícone na barra de menus. Fica vivo com todas as janelas fechadas: é dele que elas abrem.
struct MenuBarIcon: View {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Image(nsImage: Self.image((model.snapshot?.menu.icon ?? .off).symbol))
            .accessibilityLabel(model.snapshot?.menu.spokenLabel ?? "VPN Connect")
            .onAppear { AppWindows.open = openWindow }
            // Sem janela para voltar a ficar ativa, é ao abrir o menu que se relê o que a CLI gravou.
            // Vale para qualquer menu do app: reler a mais não custa.
            .onReceive(NotificationCenter.default.publisher(for: NSMenu.didBeginTrackingNotification)) { _ in model.reload() }
    }

    /// O `MenuBarExtra` ignora `font` no rótulo e desenha o símbolo em 13 pt, menor que os ícones do
    /// sistema. O tamanho vai no próprio símbolo.
    private static func image(_ symbol: String) -> NSImage {
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil)?
            .withSymbolConfiguration(.init(pointSize: 16, weight: .medium)) ?? NSImage()
        image.isTemplate = true
        return image
    }
}

struct MenuBarMenu: View {
    @ObservedObject var model: AppModel

    var body: some View {
        if let menu = model.snapshot?.menu {
            Text(menu.state)
            ForEach(menu.details, id: \.self) { Text($0) }
            // A seção já vem entre divisórias.
            Section(menu.profilesTitle) {
                ForEach(menu.profiles, id: \.id) { profile in
                    // A marca é sempre a do Rust: o clique só pede.
                    Toggle(profile.label, isOn: Binding(get: { profile.checked }, set: { _ in model.perform(profile.command) }))
                        .disabled(!profile.enabled)
                }
                if let empty = menu.empty {
                    Text(empty)
                }
            }
            Button(menu.disconnect.label) { model.perform(menu.disconnect.command) }
                .disabled(!menu.disconnect.enabled)
            Divider()
            Button(menu.open, action: AppWindows.showMain)
            Button(menu.settings, action: AppWindows.showSettings).keyboardShortcut(",")
            Divider()
            Button(menu.quit) { NSApp.terminate(nil) }.keyboardShortcut("q")
        }
    }
}
