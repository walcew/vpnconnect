import SwiftUI
import VPNConnectCore

/// O estado do Profile selecionado e o que dá para fazer agora.
struct PanelHeaderView: View {
    let header: PanelHeader
    let onPerform: (Command) -> Void

    var body: some View {
        // Pelo topo: com um motivo longo, o ícone e os botões ficam junto do título.
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: header.tone.symbol)
                .font(.title2.weight(.semibold))
                .foregroundStyle(header.tone == .busy ? .black.opacity(0.75) : .white)
                .frame(width: 40, height: 40)
                .background(header.tone.color, in: Circle())
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(header.title).font(.title2.weight(.semibold))
                // O motivo do gateway pode ser longo: quebra linha em vez de cortar.
                LiveText(value: header.subtitle, time: header.subtitleTime)
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, minHeight: 40, alignment: .leading)
            ForEach(header.buttons, id: \.label) { button in
                commandButton(button)
                    .controlSize(.large)
                    .disabled(!button.enabled)
                    .fixedSize()
                    .frame(height: 40)
            }
        }
    }

    @ViewBuilder
    private func commandButton(_ button: PanelButton) -> some View {
        let label = Button(button.label) { perform(button.command) }
        if case .connect = button.command {
            label.buttonStyle(.borderedProminent)
        } else {
            label.buttonStyle(.bordered)
        }
    }

    private func perform(_ command: Command) {
        // O segundo clique de um duplo clique em Connect cairia no Cancel que toma o lugar dele.
        if let event = NSApp.currentEvent, event.type == .leftMouseUp, event.clickCount > 1 { return }
        onPerform(command)
    }
}
