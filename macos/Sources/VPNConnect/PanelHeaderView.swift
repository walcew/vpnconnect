import SwiftUI
import VPNConnectCore

/// O estado do Profile selecionado e o que dá para fazer agora.
struct PanelHeaderView: View {
    let header: PanelHeader
    let onPerform: (Command) -> Void

    var body: some View {
        // Sem largura para o texto ao lado dos botões, eles descem: senão ele vira uma coluna fina.
        ViewThatFits(in: .horizontal) {
            // Pelo topo: com um motivo longo, o ícone e os botões ficam junto do título.
            HStack(alignment: .top, spacing: 14) {
                icon
                texts
                buttons
            }
            HStack(alignment: .top, spacing: 14) {
                icon
                VStack(alignment: .leading, spacing: 8) {
                    texts
                    HStack(spacing: 14) { buttons }
                }
            }
        }
    }

    private var icon: some View {
        Image(systemName: header.tone.symbol)
            .font(.title2.weight(.semibold))
            .foregroundStyle(header.tone == .busy ? .black.opacity(0.75) : .white)
            .frame(width: 40, height: 40)
            .background(header.tone.color, in: Circle())
            .accessibilityHidden(true)
    }

    private var texts: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(header.title).font(.title2.weight(.semibold))
            // O motivo do gateway pode ser longo: quebra linha em vez de cortar.
            LiveText(value: header.subtitle, time: header.subtitleTime)
                .font(.body)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
            if let error = header.error {
                Text(error)
                    .font(.body)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        // O `idealWidth` é a largura mínima para os botões ficarem ao lado.
        .frame(idealWidth: 220, maxWidth: .infinity, minHeight: 40, alignment: .leading)
    }

    private var buttons: some View {
        ForEach(header.buttons, id: \.label) { button in
            commandButton(button)
                .controlSize(.large)
                .disabled(!button.enabled)
                .fixedSize()
                .frame(height: 40)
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
