import AppKit
import SwiftUI
import VPNConnectCore

/// A janela de Settings (⌘,): cada ajuste vale na hora, sem Save.
struct SettingsView: View {
    @ObservedObject var model: AppModel

    var body: some View {
        Form {
            if let settings = model.snapshot?.settings {
                Section(settings.generalTitle) { dnsFallback(settings.dnsFallback) }
                HelperSection(helper: settings.helper, onPerform: model.perform)
            }
        }
        .formStyle(.grouped)
        .frame(width: 540, height: 440)
        .navigationTitle(model.snapshot?.settings.title ?? "")
        // Ao abrir e ao voltar para ela: a CLI também grava os ajustes e troca o Helper.
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { _ in
            model.reload()
        }
    }

    @ViewBuilder
    private func dnsFallback(_ row: Switch) -> some View {
        // O valor é sempre o do Rust: uma gravação recusada devolve o switch.
        Toggle(isOn: Binding(get: { row.on }, set: { model.perform(.setDnsFallback(on: $0)) })) {
            Text(row.label)
            Text(row.help)
        }
        .toggleStyle(.switch)
        if let error = row.error {
            ErrorLine(text: error)
        }
    }
}

private struct HelperSection: View {
    let helper: HelperPanel
    let onPerform: (Command) -> Void

    var body: some View {
        Section(helper.title) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Circle().fill(helper.tone.color).frame(width: 9, height: 9).accessibilityHidden(true)
                Text(helper.state).fontWeight(.medium).fixedSize()
                if let detail = helper.detail {
                    Text(detail)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.trailing)
                        .frame(maxWidth: .infinity, alignment: .trailing)
                }
            }
            .accessibilityElement(children: .combine)
            VStack(alignment: .leading, spacing: 10) {
                Text(helper.help).font(.subheadline).foregroundStyle(.secondary)
                HStack(spacing: 8) {
                    ForEach(helper.buttons, id: \.label) { button in
                        commandButton(button, prominent: helper.attention && button == helper.buttons.first)
                    }
                    if let progress = helper.progress {
                        ProgressView().controlSize(.small).accessibilityHidden(true)
                        Text(progress).foregroundStyle(.secondary)
                    }
                }
                if let hint = helper.hint {
                    Text(hint).font(.subheadline).foregroundStyle(.secondary)
                }
                if let error = helper.error {
                    ErrorLine(text: error)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            .background(ConfirmationAlert(
                confirmation: helper.confirmation,
                onCancel: { onPerform(.cancelUninstallHelper) },
                onConfirm: { onPerform(.uninstallHelper) }
            ))
        }
    }

    @ViewBuilder
    private func commandButton(_ button: PanelButton, prominent: Bool) -> some View {
        let label = Button(button.label) { onPerform(button.command) }.disabled(!button.enabled)
        if prominent {
            label.buttonStyle(.borderedProminent)
        } else {
            label.buttonStyle(.bordered)
        }
    }
}

/// Um motivo de falha, que pode ser longo: quebra linha e dá para copiar.
private struct ErrorLine: View {
    let text: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(Color(nsColor: .systemRed))
                .accessibilityHidden(true)
            Text(text)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}
