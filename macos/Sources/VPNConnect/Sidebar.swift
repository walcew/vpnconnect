import SwiftUI
import VPNConnectCore

/// Se a barra lateral está à vista: estado visual, que fica na casca. O botão da toolbar e o arrasto da
/// divisória também o escrevem.
final class SidebarModel: ObservableObject {
    @Published var visibility = NavigationSplitViewVisibility.all
    var isHidden: Bool { visibility == .detailOnly }

    func toggle() {
        let still = NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
        withAnimation(still ? nil : .default) { visibility = isHidden ? .all : .detailOnly }
    }
}

struct Sidebar: View {
    let snapshot: Snapshot
    let hidden: Bool
    let onSelect: (String) -> Void
    /// Duplo clique ou Return numa linha.
    let onConnect: (String) -> Void
    let onPerform: (Command) -> Void
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 0) {
            list
            // Fora da lista: com muitos Profiles, ela rola e o botão fica.
            Divider()
            Button { onPerform(snapshot.newProfile.command) } label: {
                Label(snapshot.newProfile.label, systemImage: "plus")
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .disabled(!snapshot.newProfile.enabled)
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
        }
    }

    private var list: some View {
        // Clicar no vazio tira a seleção da lista: escolher de novo a atual traz o realce de volta.
        List(selection: Binding(get: { snapshot.selectedId }, set: { if let id = $0 ?? snapshot.selectedId { onSelect(id) } })) {
            Section(snapshot.sidebarTitle) {
                ForEach(snapshot.profiles, id: \.id) { ProfileRowView(row: $0) }
            }
        }
        .listStyle(.sidebar)
        // O menu age sobre a linha clicada, selecionada ou não. O `primaryAction` é o caminho do sistema
        // para a ação primária da lista no macOS 13.
        .contextMenu(forSelectionType: String.self) { ids in
            if let menu = row(ids.first)?.menu {
                CommandButton(button: menu.session, perform: onPerform)
                Divider()
                CommandButton(button: menu.edit, perform: onPerform)
                CommandButton(button: menu.export, perform: onPerform)
                CommandButton(button: menu.delete, perform: onPerform)
            }
        } primaryAction: { ids in
            if let id = ids.first { onConnect(id) }
        }
        // A tecla Delete e o Edit > Delete, só com o foco na lista.
        .onDeleteCommand(perform: deleteSelected)
        // As setas percorrem os Profiles assim que a janela abre, e de novo quando a barra volta.
        .focused($focused)
        .onAppear { focused = true }
        .onChange(of: hidden) { hidden in
            // Na volta seguinte do run loop, com a lista já de volta à janela.
            DispatchQueue.main.async { focused = !hidden }
        }
    }

    private func row(_ id: String?) -> ProfileRow? {
        snapshot.profiles.first { $0.id == id }
    }

    /// Sem o que excluir, a tecla fica com o sistema, que avisa com o som de sempre.
    private var deleteSelected: (() -> Void)? {
        let delete = snapshot.commands.delete
        return delete.enabled ? { onPerform(delete.command) } : nil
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
