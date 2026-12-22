import SwiftUI
import VPNConnectCore

struct MainView: View {
    @ObservedObject var model: AppModel

    var body: some View {
        NavigationSplitView {
            if let snapshot = model.snapshot {
                Sidebar(snapshot: snapshot, onSelect: model.select, onConnect: { model.perform(.connect(profileId: $0)) })
                    .navigationSplitViewColumnWidth(min: 200, ideal: 232, max: 360)
            }
        } detail: {
            if let snapshot = model.snapshot {
                detail(snapshot.panel)
                    .navigationTitle(snapshot.title)
            }
        }
        // O pedido só muda pelo Rust: a sheet não se fecha sozinha.
        .sheet(item: Binding(get: { model.snapshot?.request }, set: { _ in })) { request in
            LoginSheet(
                request: request,
                onSubmit: { model.submitCode(request.id, $0) },
                onTrust: { model.trustCertificate(request.id) },
                onCancel: { model.cancelRequest(request.id) }
            )
            // Outro pedido é outra sheet, com o campo vazio.
            .id(request.id)
        }
        // A CLI também grava Profiles: relê quando a janela volta a ficar ativa.
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            model.reload()
        }
    }

    @ViewBuilder
    private func detail(_ panel: Panel) -> some View {
        switch panel {
        case .profile(let header, let session, let section):
            ProfilePanel(header: header, session: session, section: section, throughput: model.throughput, onPerform: model.perform)
        case .message(let title, let text): MessagePanel(title: title, text: text)
        }
    }
}
