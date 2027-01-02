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
    let onPerform: (Command) -> Void
    /// Entrega onde fica o que se digita, para a pergunta do Quit. Quem recebe o guarda por referência
    /// fraca: nada se apaga na saída de uma sheet, que assim não apaga o da seguinte.
    let onShow: (Typed) -> Void
    @StateObject private var typed: Typed
    @FocusState private var focused: Field?

    init(
        editor: ProfileEditor,
        onSave: @escaping (ProfileDraft, String) -> Void,
        onCancel: @escaping () -> Void,
        onAskDelete: @escaping () -> Void,
        onCancelDelete: @escaping () -> Void,
        onDelete: @escaping () -> Void,
        onPerform: @escaping (Command) -> Void,
        onShow: @escaping (Typed) -> Void
    ) {
        self.editor = editor
        self.onSave = onSave
        self.onCancel = onCancel
        self.onAskDelete = onAskDelete
        self.onCancelDelete = onCancelDelete
        self.onDelete = onDelete
        self.onPerform = onPerform
        self.onShow = onShow
        _typed = StateObject(wrappedValue: Typed(editor))
    }

    /// O que a pessoa digita fica aqui até o Save, e some com a sheet.
    final class Typed: ObservableObject {
        @Published var draft: ProfileDraft
        @Published var password = ""
        @Published var advanced: Bool
        /// Por que o digest do campo não entrou.
        @Published var certificateError: String?
        /// Sobe a cada recusa: o motivo é sempre o mesmo, e a sheet precisa rolar até ele de novo.
        @Published var certificateRefusals = 0
        /// O último campo com o foco, que se perde enquanto a sheet espera o Keychain.
        fileprivate var lastFocused: Field?

        init(_ editor: ProfileEditor) {
            draft = editor.draft
            advanced = editor.advanced
        }
    }

    fileprivate enum Field { case name, host, port, username, password, loginOption, dnsDomains, networks, certificate }

    /// O campo de um certificado novo, com o botão e o motivo.
    private static let certificateEntry = "certificateEntry"

    /// Cabe a forma de login mais comprida ao lado do rótulo mais comprido.
    private static let width: CGFloat = 510

    var body: some View {
        let form = profileForm(editor: editor, draft: typed.draft)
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
                    VStack(alignment: .leading, spacing: 14) {
                        if let scripts = editor.fromFile?.scripts {
                            WarningBanner(title: scripts.title, text: scripts.text) {}
                        }
                        Form {
                            engine(form)
                            if form.filePrompt == nil {
                                fields(form)
                                advanced(form)
                            }
                        }
                        .formStyle(.columns)
                        if let prompt = form.filePrompt {
                            filePrompt(prompt)
                        }
                    }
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
                // O campo cresce com o texto colado, desce a cada certificado, e o motivo nasce abaixo dele.
                .onChange(of: typed.draft.certificate) { _ in
                    typed.certificateError = nil
                    scroll.scrollTo(Self.certificateEntry)
                }
                .onChange(of: typed.certificateRefusals) { _ in scroll.scrollTo(Self.certificateEntry) }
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
                if let button = editor.import, form.filePrompt == nil {
                    CommandButton(button: button, perform: onPerform)
                }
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
                Button(editor.save, action: save)
                    // No campo do certificado, o Return é do Add. No macOS 27 o campo de várias linhas já o
                    // segura; isto garante o mesmo nos anteriores. Sem o arquivo, é do que o pede.
                    .keyboardShortcut(focused == .certificate || form.filePrompt != nil ? nil : .defaultAction)
                    .disabled(editor.busy || form.filePrompt != nil)
            }
            .padding(.horizontal, 20)
        }
        .padding(.vertical, 20)
        .frame(width: Self.width)
        // Fora do Rust, a sheet não se fecha: só o Cancel a fecha sem gravar.
        .interactiveDismissDisabled()
        .background(ConfirmationAlert(confirmation: editor.deleteConfirmation, onCancel: onCancelDelete, onConfirm: onDelete))
        .onAppear {
            onShow(typed)
            guard editor.fills > 0 else {
                focused = editor.focusNetworks ? .networks : .name
                return
            }
            // Na volta seguinte do run loop: numa sheet já aberta, o campo de antes leva o foco embora ao sair.
            DispatchQueue.main.async { focused = .name }
            // Com o foco no campo, o VoiceOver não diria de onde veio o que o preencheu.
            let scripts = editor.fromFile?.scripts
            announce([editor.notice, scripts?.title, scripts?.text].compactMap { $0 }.joined(separator: " "))
        }
        // O valor vem do parâmetro: aqui, `editor` ainda é o de antes.
        .onChange(of: editor.error) { error in
            guard let error else { return }
            focused = typed.lastFocused
            // Com o foco no campo, o VoiceOver não diria que o Save ou a exclusão foram recusados.
            announce(error.reason)
        }
    }

    @ViewBuilder
    private func engine(_ form: ProfileForm) -> some View {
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
    }

    /// O que fazer no lugar dos campos, com um Engine que só nasce de um arquivo.
    private func filePrompt(_ prompt: FilePrompt) -> some View {
        VStack(spacing: 4) {
            LargeEngineMark(engine: typed.draft.engine).padding(.bottom, 10)
            Text(prompt.title).font(.headline)
            Text(prompt.text)
                .foregroundStyle(.secondary)
                .frame(maxWidth: 340)
                .fixedSize(horizontal: false, vertical: true)
            Button(prompt.button.label) { onPerform(prompt.button.command) }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .keyboardShortcut(.defaultAction)
                .disabled(!prompt.button.enabled)
                .padding(.top, 12)
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: .infinity)
        .padding(.vertical, 20)
    }

    @ViewBuilder
    private func fields(_ form: ProfileForm) -> some View {
        text(form.name, $typed.draft.name, .name)
        if let file = editor.fromFile {
            fixed(file.gateway)
            fixed(file.authority)
            fixed(file.signIn)
        }
        if let host = form.host, let port = form.port {
            LabeledContent(host.label) {
                HStack(spacing: 8) {
                    text(host, $typed.draft.host, .host).labelsHidden()
                    text(port, $typed.draft.port, .port).labelsHidden().frame(width: 68)
                }
            }
        }
        if !form.signIns.isEmpty {
            Picker(form.signInLabel, selection: $typed.draft.authType) {
                ForEach(form.signIns, id: \.authType) { Text($0.label).tag($0.authType) }
            }
            .pickerStyle(.segmented)
            help(form.signInHelp)
        }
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
            if let loginOption = form.loginOption {
                text(loginOption, $typed.draft.loginOption, .loginOption)
                help(loginOption.help)
            }
            text(form.dnsDomains, $typed.draft.dnsDomains, .dnsDomains, lines: 5)
            help(form.dnsDomains.help)
            text(form.networks, $typed.draft.networks, .networks, lines: 5)
            help(form.networks.help)
            if let certificate = form.certificate {
                certificates(form, certificate)
            }
            if let autoTrust = form.autoTrust {
                Toggle(autoTrust.label, isOn: $typed.draft.autoTrust)
                help(autoTrust.help)
            }
        }
        help(editor.fromFile?.unused)
    }

    private func certificates(_ form: ProfileForm, _ certificate: FormField) -> some View {
        let listed = draftCertificates(draft: typed.draft, saved: editor.certificates)
        return LabeledContent(form.certificatesLabel) {
            VStack(alignment: .leading, spacing: 6) {
                if listed.isEmpty {
                    Text(form.noCertificates).foregroundStyle(.secondary)
                }
                ForEach(listed, id: \.digest) { cert in
                    HStack(spacing: 8) {
                        Text(cert.short)
                            .font(.callout.monospaced())
                            .lineLimit(1)
                            .help(cert.fingerprint)
                        Spacer(minLength: 0)
                        Button {
                            typed.draft = removeCertificate(draft: typed.draft, saved: editor.certificates, digest: cert.digest)
                        } label: {
                            Image(systemName: "minus.circle")
                        }
                        .buttonStyle(.borderless)
                        .help(form.removeCertificate)
                        .accessibilityLabel("\(form.removeCertificate) \(cert.short)")
                    }
                }
                VStack(alignment: .leading, spacing: 6) {
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        // Quatro linhas, como a impressão digital é mostrada: o digest inteiro fica à vista.
                        text(certificate, $typed.draft.certificate, .certificate, lines: 4)
                            .labelsHidden()
                            .font(.callout.monospaced())
                            .onSubmit(addTyped)
                        Button(form.addCertificate, action: addTyped)
                            .accessibilityLabel("\(form.addCertificate) \(certificate.label)")
                    }
                    if let error = typed.certificateError {
                        Label(error, systemImage: "exclamationmark.triangle.fill")
                            .font(.subheadline)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .id(Self.certificateEntry)
            }
        }
    }

    /// O que ficou no campo entra antes do Save. Recusado, o motivo aparece junto dele e nada é salvo.
    private func save() {
        addTyped()
        if typed.certificateError == nil {
            onSave(typed.draft, typed.password)
        } else {
            typed.advanced = true
        }
    }

    private func addTyped() {
        let add = addCertificate(draft: typed.draft)
        typed.draft = add.draft
        typed.certificateError = add.error
        if add.error != nil { typed.certificateRefusals += 1 }
        announce(add.error)
    }

    /// Com mais de uma linha, um valor comprido quebra em vez de sumir pela borda.
    private func text(_ field: FormField, _ value: Binding<String>, _ id: Field, lines: Int = 1) -> some View {
        TextField(field.label, text: value, prompt: Text(field.placeholder), axis: lines > 1 ? .vertical : .horizontal)
            .lineLimit(1...lines)
            .disableAutocorrection(true)
            .focused($focused, equals: id)
            .id(id)
    }

    /// O que veio do arquivo, que se lê e não se edita.
    @ViewBuilder
    private func fixed(_ field: FixedField) -> some View {
        LabeledContent(field.label) {
            Text(field.value)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                // Entre textos, o Form não deixa a folga que dá aos campos.
                .padding(.top, 5)
        }
        help(field.help)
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
