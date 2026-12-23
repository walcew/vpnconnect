import SwiftUI
import VPNConnectCore

struct MainView: View {
    static let id = "main"

    @ObservedObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        NavigationSplitView {
            if let snapshot = model.snapshot {
                Sidebar(snapshot: snapshot, onSelect: model.select, onConnect: { model.perform(.connect(profileId: $0)) }, onPerform: model.perform)
                    .navigationSplitViewColumnWidth(min: 200, ideal: 232, max: 360)
            }
        } detail: {
            if let snapshot = model.snapshot {
                detail(snapshot.panel)
                    .navigationTitle(snapshot.title)
                    .toolbar {
                        Button { openWindow(id: LogView.id) } label: {
                            Label(logTexts().title, systemImage: "text.alignleft").labelStyle(.titleAndIcon)
                        }
                        Button { model.perform(snapshot.edit.command) } label: {
                            Label(snapshot.edit.label, systemImage: "pencil").labelStyle(.titleAndIcon)
                        }
                        .disabled(!snapshot.edit.enabled)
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
                onDelete: { model.deleteProfile(editor.id) }
            )
            .id(editor.id)
            // A janela mostra uma sheet por vez: com esta aberta, o pedido de um login vai sobre ela.
            .loginSheet(model, shown: true)
        }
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
            ProfilePanel(header: header, helperNotice: model.snapshot?.helperNotice, session: session, section: section, throughput: model.throughput, onPerform: perform)
        case .message(let title, let text, let button):
            MessagePanel(title: title, text: text, button: button, helperNotice: model.snapshot?.helperNotice, onPerform: perform)
        }
    }

    /// A janela de Log é da casca: o Rust só diz quando o botão dela vale.
    private func perform(_ command: Command) {
        if case .showLog = command {
            openWindow(id: LogView.id)
        } else {
            model.perform(command)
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
                onCancel: { model.cancelRequest(request.id) }
            )
            // Outro pedido é outra sheet, com o campo vazio.
            .id(request.id)
        }
    }
}
