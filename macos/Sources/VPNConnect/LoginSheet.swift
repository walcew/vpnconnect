import SwiftUI
import VPNConnectCore

extension LoginRequest: Identifiable {}

/// O que um login pede à pessoa. Cada pedido abre a sua, com o campo vazio.
struct LoginSheet: View {
    let request: LoginRequest
    let onSubmit: (String) -> Void
    let onCancel: () -> Void
    @StateObject private var draft = Draft()
    @FocusState private var focused: Bool

    /// O que a pessoa digita fica aqui até o envio, e some com a sheet.
    private final class Draft: ObservableObject {
        @Published var code = ""
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 6) {
                Text(request.title)
                    .font(.title3.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                ScrollingText(text: request.message)
            }
            switch request.input {
            case .code(let label, let placeholder):
                let check = checkCode(code: draft.code)
                VStack(alignment: .leading, spacing: 4) {
                    Text(label).font(.caption.weight(.semibold)).foregroundStyle(.secondary).accessibilityHidden(true)
                    TextField(label, text: $draft.code, prompt: Text(placeholder))
                        .labelsHidden()
                        .textFieldStyle(.roundedBorder)
                        .font(.title3.monospaced())
                        .disableAutocorrection(true)
                        .focused($focused)
                    if let problem = check.problem ?? request.error {
                        Label(problem, systemImage: "exclamationmark.triangle.fill")
                            .font(.subheadline)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                buttons {
                    Button(request.cancel, role: .cancel, action: onCancel)
                        .keyboardShortcut(.cancelAction)
                    Button(request.confirm) { onSubmit(draft.code) }
                        .keyboardShortcut(.defaultAction)
                        .disabled(!check.ready)
                }
            }
        }
        .controlSize(.large)
        .padding(20)
        .frame(width: 420)
        // Só o Cancel fecha sem responder: assim o Rust sempre sabe.
        .interactiveDismissDisabled()
        .onAppear { focused = true }
    }

    private func buttons(@ViewBuilder _ content: () -> some View) -> some View {
        HStack(spacing: 8) {
            Spacer()
            content()
        }
        .padding(.top, 4)
    }
}

/// Um texto que pode vir longo do gateway: acima da altura máxima, rola em vez de esticar a sheet.
private struct ScrollingText: View {
    let text: String

    var body: some View {
        content
            .hidden()
            .frame(maxHeight: 144, alignment: .top)
            .overlay(ScrollView { content.textSelection(.enabled) })
            .accessibilityElement(children: .contain)
    }

    private var content: some View {
        Text(text)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}
