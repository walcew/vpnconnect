import SwiftUI

struct VPNConnectApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        Window("VPN Connect", id: "main") {
            MainView(model: model)
                .frame(minWidth: 720, minHeight: 430)
        }
        .defaultSize(width: 900, height: 640)
        .windowResizability(.contentMinSize)
        .commands {
            SidebarCommands()
            // O app não tem livro de ajuda: o item padrão só abriria um aviso de que ele falta.
            CommandGroup(replacing: .help) {}
        }

        // Dá o item Settings… no menu do app, com ⌘,.
        Settings {
            SettingsView(model: model)
        }
    }
}
