import SwiftUI
import VPNConnectCore

/// O Profile selecionado: o estado, a Sessão dele, se está no ar, e os dados.
struct ProfilePanel: View {
    let header: PanelHeader
    /// Por que o Connect está desligado pelo Helper.
    let helperNotice: Notice?
    let session: SessionPanel?
    let section: InfoSection
    /// Só repassado: quem observa é a seção da banda.
    let throughput: ThroughputModel
    let onPerform: (Command) -> Void

    var body: some View {
        // O cabeçalho vai sempre na primeira seção, a da Sessão ou a do Profile.
        let first = session?.section ?? section
        Form {
            Section {
                FieldRows(fields: first.fields)
            } header: {
                VStack(alignment: .leading, spacing: 18) {
                    if let helperNotice {
                        NoticeBanner(notice: helperNotice, onPerform: onPerform)
                    }
                    PanelHeaderView(header: header, onPerform: onPerform)
                    if let notice = session?.notice {
                        NoticeBanner(notice: notice, onPerform: onPerform)
                    }
                    Text(first.title)
                }
            }
            if session != nil {
                ThroughputSection(model: throughput)
                Section(section.title) {
                    FieldRows(fields: section.fields)
                }
            }
        }
        .formStyle(.grouped)
    }
}

private struct FieldRows: View {
    let fields: [InfoField]

    var body: some View {
        ForEach(fields, id: \.label) { field in
            LabeledContent(field.label) {
                LiveText(value: field.value, time: field.time).textSelection(.enabled)
            }
        }
    }
}

/// Um texto do Rust, pedido de novo de tempos em tempos quando envelhece.
struct LiveText: View {
    let value: String
    let time: TimeText?

    var body: some View {
        // Só este texto é refeito a cada volta do relógio, não a janela.
        if case .since(let at) = time, let time {
            DurationText(time: time, start: Date(timeIntervalSince1970: TimeInterval(at)))
        } else if let time {
            TimelineView(.periodic(from: .now, by: 15)) { _ in Text(timeText(time: time)) }
        } else {
            Text(value)
        }
    }
}

/// Um texto que vai até o segundo. O VoiceOver o lê quando chega nele, sem anunciar cada mudança.
private struct DurationText: View {
    let time: TimeText
    let start: Date
    @StateObject private var window = MainWindowShown()

    var body: some View {
        Group {
            if window.isShown {
                // As voltas saem do começo da Sessão, para virarem junto com a duração.
                TimelineView(.periodic(from: start, by: 1)) { _ in Text(timeText(time: time)) }
            } else {
                Text(timeText(time: time))
            }
        }
        .monospacedDigit()
        .accessibilityAddTraits(.updatesFrequently)
        // Com a janela fechada, minimizada ou escondida o SwiftUI mantém a view, e o relógio acordaria o app a
        // cada segundo.
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didChangeOcclusionStateNotification)) { _ in window.update() }
        .onAppear(perform: window.update)
    }
}

private final class MainWindowShown: ObservableObject {
    @Published private(set) var isShown = AppWindows.mainIsVisible

    func update() {
        if isShown != AppWindows.mainIsVisible { isShown.toggle() }
    }
}

private struct NoticeBanner: View {
    let notice: Notice
    let onPerform: (Command) -> Void

    var body: some View {
        WarningBanner(title: notice.title, text: notice.text) {
            Button(notice.button.label) { onPerform(notice.button.command) }
                .disabled(!notice.button.enabled)
                .fixedSize()
        }
    }
}

/// Um aviso destacado: o símbolo, o texto e, ao lado, o que fazer.
struct WarningBanner<Action: View>: View {
    let title: String
    let text: String
    @ViewBuilder let action: Action

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 9, style: .continuous)
        HStack(alignment: .center, spacing: 10) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(Color(nsColor: .systemOrange))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).fontWeight(.semibold)
                    Text(text).fontWeight(.regular)
                }
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .accessibilityElement(children: .combine)
            action
        }
        .font(.body)
        .padding(10)
        .background(Color(nsColor: .systemOrange).opacity(0.15), in: shape)
        .overlay(shape.strokeBorder(Color(nsColor: .systemOrange).opacity(0.6)))
    }
}

/// O painel sem Profile: por que, e o que fazer.
struct MessagePanel: View {
    let title: String
    let text: String
    let button: PanelButton?
    let helperNotice: Notice?
    let onPerform: (Command) -> Void

    var body: some View {
        // Rola: fora de um scroll, o texto que quebra linha é medido na largura mínima e a janela estica.
        GeometryReader { area in
            ScrollView {
                VStack(spacing: 0) {
                    if let helperNotice {
                        NoticeBanner(notice: helperNotice, onPerform: onPerform).padding([.horizontal, .top], 20)
                    }
                    message
                }
                .frame(minHeight: area.size.height)
            }
        }
    }

    private var message: some View {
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
            if let button {
                Button(button.label) { onPerform(button.command) }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(!button.enabled)
                    .padding(.top, 12)
            }
        }
        .multilineTextAlignment(.center)
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
