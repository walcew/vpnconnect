import SwiftUI
import VPNConnectCore

extension ProfileEditor: Identifiable {}

/// Criar ou editar um Profile. Os campos que valem e os textos vêm do Rust.
struct ProfileSheet: View {
    let editor: ProfileEditor
    let onSave: (ProfileDraft, String) -> Void
    let onCancel: () -> Void
    let onAskDelete: () -> Void
    let onCancelDelete: () -> Void
    let onDelete: () -> Void
    @StateObject private var typed: Typed
    @FocusState private var focused: Field?

    init(
        editor: ProfileEditor,
        onSave: @escaping (ProfileDraft, String) -> Void,
        onCancel: @escaping () -> Void,
        onAskDelete: @escaping () -> Void,
        onCancelDelete: @escaping () -> Void,
        onDelete: @escaping () -> Void
    ) {
        self.editor = editor
        self.onSave = onSave
        self.onCancel = onCancel
        self.onAskDelete = onAskDelete
        self.onCancelDelete = onCancelDelete
        self.onDelete = onDelete
        _typed = StateObject(wrappedValue: Typed(editor))
    }

    /// O que a pessoa digita fica aqui até o Save, e some com a sheet.
    private final class Typed: ObservableObject {
        @Published var draft: ProfileDraft
        @Published var password = ""
        @Published var advanced: Bool
        /// O último campo com o foco, que se perde enquanto a sheet espera o Keychain.
        var lastFocused: Field?

        init(_ editor: ProfileEditor) {
            draft = editor.draft
            advanced = editor.focusNetworks
        }
    }

    private enum Field { case name, host, port, username, password, loginOption, dnsDomains, networks }

    /// Cabe a forma de login mais comprida ao lado do rótulo mais comprido.
    private static let width: CGFloat = 510

    var body: some View {
        let form = profileForm(engine: typed.draft.engine, authType: typed.draft.authType, savedAuthType: editor.savedAuthType)
        VStack(alignment: .leading, spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                Text(editor.title)
                    .font(.title3.weight(.semibold))
                    .accessibilityAddTraits(.isHeader)
                if let notice = editor.notice {
                    Text(notice).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.horizontal, 20)
            // Com o Advanced aberto, os campos rolam e os botões seguem à vista.
            ScrollViewReader { scroll in
                ScrollView {
                    Form {
                        fields(form)
                        advanced(form)
                    }
                    .formStyle(.columns)
                    .padding(.horizontal, 20)
                }
                .frame(width: Self.width)
                .frame(maxHeight: 380)
                .fixedSize(horizontal: false, vertical: true)
                .onChange(of: focused) { field in
                    guard let field else { return }
                    typed.lastFocused = field
                    // O Tab leva o foco a um campo fora da vista sem rolar até ele.
                    scroll.scrollTo(field)
                }
            }
            // Durante um Save ou uma exclusão, os campos não mudam.
            .disabled(editor.busy)
            if let error = editor.error?.reason {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    // Uma lista colada com outro separador vira um erro enorme: os botões seguem à vista.
                    .lineLimit(5)
                    .truncationMode(.middle)
                    .help(error)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 20)
            }
            HStack(spacing: 8) {
                if let delete = editor.delete {
                    Button(delete.label, role: .destructive, action: onAskDelete)
                        .foregroundStyle(.red)
                        .disabled(!delete.enabled)
                        .accessibilityHint(delete.hint ?? "")
                    if let hint = delete.hint {
                        // O VoiceOver já o lê como a dica do botão.
                        Text(hint).font(.subheadline).foregroundStyle(.secondary).accessibilityHidden(true)
                    }
                }
                Spacer()
                Button(editor.cancel, role: .cancel, action: onCancel)
                    .keyboardShortcut(.cancelAction)
                    .disabled(!editor.canCancel)
                Button(editor.save) { onSave(typed.draft, typed.password) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(editor.busy)
            }
            .padding(.horizontal, 20)
        }
        .padding(.vertical, 20)
        .frame(width: Self.width)
        // Fora do Rust, a sheet não se fecha: só o Cancel a fecha sem gravar.
        .interactiveDismissDisabled()
        .background(ConfirmationAlert(confirmation: editor.deleteConfirmation, onCancel: onCancelDelete, onConfirm: onDelete))
        .onAppear { focused = editor.focusNetworks ? .networks : .name }
        // O valor vem do parâmetro: aqui, `editor` ainda é o de antes.
        .onChange(of: editor.error) { error in
            guard let error else { return }
            focused = typed.lastFocused
            // Com o foco no campo, o VoiceOver não diria que o Save ou a exclusão foram recusados.
            NSAccessibility.post(element: NSApp as Any, notification: .announcementRequested, userInfo: [
                .announcement: error.reason,
                .priority: NSAccessibilityPriorityLevel.high.rawValue,
            ])
        }
    }

    @ViewBuilder
    private func fields(_ form: ProfileForm) -> some View {
        switch form.engine {
        case .fixed(let text):
            LabeledContent(form.engineLabel) { Text(text) }
        case .choice(let options):
            Picker(form.engineLabel, selection: Binding(
                get: { typed.draft.engine },
                set: { typed.draft = changeEngine(draft: typed.draft, engine: $0) }
            )) {
                ForEach(options, id: \.engine) { Text($0.label).tag($0.engine) }
            }
            .pickerStyle(.segmented)
        }
        text(form.name, $typed.draft.name, .name)
        LabeledContent(form.host.label) {
            HStack(spacing: 8) {
                text(form.host, $typed.draft.host, .host).labelsHidden()
                text(form.port, $typed.draft.port, .port).labelsHidden().frame(width: 68)
            }
        }
        Picker(form.signInLabel, selection: $typed.draft.authType) {
            ForEach(form.signIns, id: \.authType) { Text($0.label).tag($0.authType) }
        }
        .pickerStyle(.segmented)
        help(form.signInHelp)
        if let username = form.username {
            text(username, $typed.draft.username, .username)
        }
        if let password = form.password {
            SecureField(password.label, text: $typed.password, prompt: Text(password.placeholder))
                .focused($focused, equals: .password)
                .id(Field.password)
        }
        if let otp = form.otp {
            Toggle(otp, isOn: $typed.draft.otpRequired)
        }
    }

    @ViewBuilder
    private func advanced(_ form: ProfileForm) -> some View {
        Button {
            typed.advanced.toggle()
        } label: {
            Label(form.advanced, systemImage: typed.advanced ? "chevron.down" : "chevron.right")
        }
        .buttonStyle(.link)
        // Para o VoiceOver dizer se está aberto.
        .accessibilityRepresentation { Toggle(form.advanced, isOn: $typed.advanced) }
        if typed.advanced {
            text(form.loginOption, $typed.draft.loginOption, .loginOption)
            help(form.loginOption.help)
            text(form.dnsDomains, $typed.draft.dnsDomains, .dnsDomains, lines: 5)
            help(form.dnsDomains.help)
            text(form.networks, $typed.draft.networks, .networks, lines: 5)
            help(form.networks.help)
            certificates(form)
            Toggle(form.autoTrust.label, isOn: $typed.draft.autoTrust)
            help(form.autoTrust.help)
        }
    }

    private func certificates(_ form: ProfileForm) -> some View {
        let kept = editor.certificates.filter { !typed.draft.removedCerts.contains($0.digest) }
        return LabeledContent(form.certificatesLabel) {
            VStack(alignment: .leading, spacing: 6) {
                if kept.isEmpty {
                    Text(form.noCertificates).foregroundStyle(.secondary)
                }
                ForEach(kept, id: \.digest) { cert in
                    HStack(spacing: 8) {
                        Text(cert.short)
                            .font(.callout.monospaced())
                            .lineLimit(1)
                            .help(cert.fingerprint)
                        Spacer(minLength: 0)
                        Button {
                            typed.draft.removedCerts.append(cert.digest)
                        } label: {
                            Image(systemName: "minus.circle")
                        }
                        .buttonStyle(.borderless)
                        .help(form.removeCertificate)
                        .accessibilityLabel("\(form.removeCertificate) \(cert.short)")
                    }
                }
            }
        }
    }

    /// Com mais de uma linha, um valor comprido quebra em vez de sumir pela borda.
    private func text(_ field: FormField, _ value: Binding<String>, _ id: Field, lines: Int = 1) -> some View {
        TextField(field.label, text: value, prompt: Text(field.placeholder), axis: lines > 1 ? .vertical : .horizontal)
            .lineLimit(1...lines)
            .disableAutocorrection(true)
            .focused($focused, equals: id)
            .id(id)
    }

    @ViewBuilder
    private func help(_ text: String?) -> some View {
        if let text {
            Text(text)
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
