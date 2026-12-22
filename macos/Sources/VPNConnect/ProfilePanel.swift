import SwiftUI
import VPNConnectCore

/// Os dados do Profile selecionado.
struct ProfilePanel: View {
    let section: InfoSection

    var body: some View {
        Form {
            Section(section.title) {
                ForEach(section.fields, id: \.label) { field in
                    LabeledContent(field.label) {
                        Text(field.value).textSelection(.enabled)
                    }
                }
            }
        }
        .formStyle(.grouped)
    }
}

/// O painel sem Profile: por que, e o que fazer.
struct MessagePanel: View {
    let title: String
    let text: String

    var body: some View {
        VStack(spacing: 4) {
            Image(systemName: "shield")
                .font(.system(size: 28))
                .foregroundStyle(.secondary)
                .frame(width: 56, height: 56)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                .padding(.bottom, 10)
                .accessibilityHidden(true)
            Text(title).font(.title2.weight(.semibold))
            Text(text)
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
                .frame(maxWidth: 340)
        }
        .multilineTextAlignment(.center)
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
