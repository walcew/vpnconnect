import AppKit
import SwiftUI
import VPNConnectCore

/// O ícone na barra de menus. Fica vivo com todas as janelas fechadas: é dele que elas abrem.
struct MenuBarIcon: View {
    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        // Em full tunnel o globo, como na GUI anterior: nota-se com o menu fechado.
        Image(systemName: model.snapshot?.menu.fullTunnel == true ? "globe" : (model.snapshot?.menu.tone ?? .off).menuBarSymbol)
            .accessibilityLabel(model.snapshot?.menu.spokenLabel ?? "VPN Connect")
            .onAppear { AppWindows.open = openWindow }
            // Sem janela para voltar a ficar ativa, é ao abrir o menu que se relê o que a CLI gravou.
            // Vale para qualquer menu do app: reler a mais não custa.
            .onReceive(NotificationCenter.default.publisher(for: NSMenu.didBeginTrackingNotification)) { _ in model.reload() }
    }
}

struct MenuBarMenu: View {
    @ObservedObject var model: AppModel

    var body: some View {
        if let menu = model.snapshot?.menu {
            Text(menu.state)
            if let detail = menu.detail {
                Text(detail)
            }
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
