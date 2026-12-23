import SwiftUI
import VPNConnectCore

struct VPNConnectApp: App {
    @NSApplicationDelegateAdaptor private var delegate: AppDelegate
    private var model: AppModel { delegate.model }

    var body: some Scene {
        Window("VPN Connect", id: MainView.id) {
            MainView(model: model, sidebar: model.sidebar)
                .frame(minWidth: 720, minHeight: 430)
        }
        .defaultSize(width: 900, height: 640)
        .windowResizability(.contentMinSize)
        .commands {
            // O Find do menu Edit, que a janela de Log atende.
            TextEditingCommands()
            AppMenus(model: model, sidebar: model.sidebar)
        }

        // Uma janela só, ao lado da principal.
        Window(logTexts().title, id: LogView.id) {
            LogView(model: model.log)
                .frame(minWidth: 520, minHeight: 240)
        }
        .defaultSize(width: 720, height: 420)
        .windowResizability(.contentMinSize)
        .commandsRemoved()

        // Dá o item Settings… no menu do app, com ⌘,.
        Settings {
            SettingsView(model: model)
        }

        MenuBarExtra {
            MenuBarMenu(model: model)
        } label: {
            MenuBarIcon(model: model)
        }
    }
}
