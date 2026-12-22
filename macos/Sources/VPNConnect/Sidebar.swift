import SwiftUI
import VPNConnectCore

struct Sidebar: View {
    let snapshot: Snapshot
    let onSelect: (String) -> Void
    /// Duplo clique ou Return numa linha.
    let onConnect: (String) -> Void
    @FocusState private var focused: Bool

    var body: some View {
        // Clicar no vazio tira a seleção da lista: escolher de novo a atual traz o realce de volta.
        List(selection: Binding(get: { snapshot.selectedId }, set: { if let id = $0 ?? snapshot.selectedId { onSelect(id) } })) {
            Section(snapshot.sidebarTitle) {
                ForEach(snapshot.profiles, id: \.id) { ProfileRowView(row: $0) }
            }
        }
        .listStyle(.sidebar)
        // A ação primária da lista: duplo clique, ou Return com o foco nela. O clique simples segue
        // selecionando na hora. O menu de contexto fica vazio.
        .contextMenu(forSelectionType: String.self) { _ in } primaryAction: { ids in
            if let id = ids.first { onConnect(id) }
        }
        // As setas percorrem os Profiles assim que a janela abre.
        .focused($focused)
        .onAppear { focused = true }
    }
}

private struct ProfileRowView: View {
    let row: ProfileRow

    var body: some View {
        HStack(spacing: 10) {
            EngineTile(engine: row.engine, connected: row.status?.tone == .connected)
            VStack(alignment: .leading, spacing: 1) {
                Text(row.name).fontWeight(.medium)
                // O `.secondary` fica em 3:1 de contraste sobre o material da barra, pouco para esta letra.
                HStack(spacing: 5) {
                    if let status = row.status {
                        Circle().fill(status.tone.color).frame(width: 7, height: 7)
                    }
                    Text(row.status?.text ?? row.host).foregroundStyle(Color.primary.opacity(0.7))
                }
                .font(.subheadline)
            }
            .lineLimit(1)
            .truncationMode(.tail)
        }
        .padding(.vertical, 4)
        // O nome e o host podem estar cortados na linha.
        .help("\(row.name)\n\(row.host)")
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(row.spokenLabel)
        .accessibilityAddTraits(.isStaticText)
    }
}
