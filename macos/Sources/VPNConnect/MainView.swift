import SwiftUI
import VPNConnectCore

struct MainView: View {
    static let id = "main"

    @ObservedObject var model: AppModel
    @ObservedObject var sidebar: SidebarModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        NavigationSplitView(columnVisibility: $sidebar.visibility) {
            if let snapshot = model.snapshot {
                Sidebar(snapshot: snapshot, hidden: sidebar.isHidden, onSelect: model.select, onConnect: { model.perform(.connect(profileId: $0)) }, onPerform: model.perform)
                    .navigationSplitViewColumnWidth(min: 200, ideal: 232, max: 360)
            }
        } detail: {
            if let snapshot = model.snapshot {
                detail(snapshot.panel)
                    .navigationTitle(snapshot.title)
                    .toolbar {
                        ToolbarItem {
                            Button { model.perform(.showLog) } label: {
                                Label(logTexts().title, systemImage: "text.alignleft")
                            }
                            .help(logTexts().title)
                        }
                        // Sem o espaço, o macOS 26 junta os dois botões numa cápsula só.
                        if #available(macOS 26, *) {
                            ToolbarSpacer(.fixed)
                        }
                        ToolbarItem {
                            Button { model.perform(snapshot.edit.command) } label: {
                                Label(snapshot.edit.label, systemImage: "pencil")
                            }
                            .disabled(!snapshot.edit.enabled)
                            .help(snapshot.edit.label)
                        }
                    }
            }
        }
        .loginSheet(model, shown: model.snapshot?.editor == nil)
        // Como o pedido, só muda pelo Rust.
        .sheet(item: Binding(get: { model.snapshot?.editor }, set: { _ in })) { editor in
            ProfileSheet(
                editor: editor,
                onSave: { model.saveProfile(editor.id, $0, $1) },
                onCancel: { model.closeEditor(editor.id) },
                onAskDelete: { model.askDeleteProfile(editor.id) },
                onCancelDelete: { model.cancelDeleteProfile(editor.id) },
                onDelete: { model.deleteProfile(editor.id) },
                onPerform: model.perform,
                onShow: { model.typedProfile = $0 }
            )
            // Um arquivo importado recomeça a sheet, e o que estava digitado vai embora com a anterior.
            .id([editor.id, editor.fills])
            // A janela mostra uma sheet por vez: com esta aberta, o pedido de um login vai sobre ela.
            .loginSheet(model, shown: true)
        }
        .focusedSceneValue(\.isMainWindow, true)
        .onAppear {
            AppWindows.open = openWindow
            model.windowOpened()
        }
        // A CLI também grava Profiles: relê quando a janela volta a ficar ativa.
        .onWindowKey { model.reload() }
    }

    @ViewBuilder
    private func detail(_ panel: Panel) -> some View {
        switch panel {
        case .profile(let header, let session, let section):
            ProfilePanel(header: header, helperNotice: model.snapshot?.helperNotice, session: session, section: section, throughput: model.throughput, onPerform: model.perform)
        case .message(let title, let text, let button):
            MessagePanel(title: title, text: text, button: button, helperNotice: model.snapshot?.helperNotice, onPerform: model.perform)
        }
    }
}

private extension View {
    /// O pedido só muda pelo Rust: a sheet não se fecha sozinha.
    func loginSheet(_ model: AppModel, shown: Bool) -> some View {
        sheet(item: Binding(get: { shown ? model.snapshot?.request : nil }, set: { _ in })) { request in
            LoginSheet(
                request: request,
                onSubmit: { model.submitCode(request.id, $0) },
                onTrust: { model.trustCertificate(request.id) },
                onChoose: { model.chooseLoginOption(request.id, $0) },
                onCancel: { model.cancelRequest(request.id) }
            )
            // Outro pedido é outra sheet, com o campo vazio.
            .id(request.id)
        }
    }
}
