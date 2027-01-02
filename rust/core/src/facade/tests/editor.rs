//! A sheet de Profile: criar, editar e excluir.

use super::*;

/// O texto que a sheet mostra enquanto nada mudou nela.
fn blank() -> ProfileDraft {
    ProfileDraft {
        fills: 0,
        engine: Engine::Fortinet,
        name: "".into(),
        host: "".into(),
        port: "8443".into(),
        auth_type: AuthType::Password,
        username: "".into(),
        otp_required: false,
        login_option: "".into(),
        dns_domains: "".into(),
        networks: "".into(),
        removed_certs: vec![],
        added_certs: vec![],
        certificate: "".into(),
        auto_trust: false,
    }
}

pub(super) fn acme() -> ProfileDraft {
    ProfileDraft { name: "Acme".into(), host: "vpn.acme.example".into(), ..blank() }
}

impl Shell {
    pub(super) fn create(&self) -> ProfileEditor {
        self.facade.perform(Command::NewProfile);
        self.until("the sheet", |s| s.editor.is_some()).editor.unwrap()
    }

    pub(super) fn edit(&self, id: &str) -> ProfileEditor {
        self.facade.perform(Command::EditProfile { profile_id: id.into(), focus_networks: false });
        self.until("the sheet", |s| s.editor.is_some()).editor.unwrap()
    }

    /// Salva sem senha e devolve o snapshot da resposta.
    fn save(&self, editor: &ProfileEditor, draft: ProfileDraft) -> Snapshot {
        self.facade.save_profile(editor.id, draft, "".into());
        self.next()
    }

    pub(super) fn saved(&self) -> Vec<VpnProfile> {
        ProfileStore::with_path(self.dir.join("profiles.json")).get_all().unwrap()
    }

    pub(super) fn password(&self, id: &str) -> Option<String> {
        std::fs::read_to_string(self.dir.join(format!("vpn-{id}"))).ok()
    }

    /// Quantas senhas e chaves há no cofre, seja de que Profile for.
    pub(super) fn secrets(&self) -> usize {
        std::fs::read_dir(&self.dir).unwrap().filter(|f| f.as_ref().unwrap().file_name().to_string_lossy().starts_with("vpn-")).count()
    }
}

fn error(s: &Snapshot) -> &str {
    &s.editor.as_ref().expect("the sheet closed").error.as_ref().expect("no error").reason
}

/// As senhas em arquivos de `dir`, com a gravação à espera de um envio no canal: `false` a recusa.
pub(super) fn slow_writes(dir: &Path) -> (Keychain, Sender<bool>, Receiver<String>) {
    let (answer, answers) = mpsc::channel::<bool>();
    let (asks, asked) = mpsc::channel();
    let files = file_keychain(dir);
    let set = files.set;
    let write = move |id: &str, item: Item, secret: &[u8]| {
        let _ = asks.send(String::from_utf8_lossy(secret).into_owned());
        if answers.recv() == Ok(false) { Err("Failed to save password to Keychain: denied".into()) } else { set(id, item, secret) }
    };
    (Keychain { set: Box::new(write), ..files }, answer, asked)
}

pub(super) fn asked_to_save(asked: &Receiver<String>) -> String {
    asked.recv_timeout(Duration::from_secs(5)).expect("the password was not sent to the Keychain")
}

fn form(engine: Engine, auth_type: AuthType, saved_auth_type: Option<AuthType>) -> ProfileForm {
    let editor = ProfileEditor { saved_auth_type, ..Editor::create(1).view(None, false) };
    profile_form(editor, ProfileDraft { engine, auth_type, ..blank() })
}

#[test]
fn the_form_follows_the_engine_and_the_sign_in() {
    let form = |engine, auth_type| form(engine, auth_type, None);
    let has = |f: &ProfileForm| (f.username.is_some(), f.password.is_some(), f.otp.is_some());
    assert_eq!(has(&form(Engine::Fortinet, AuthType::Password)), (true, true, true));
    assert_eq!(has(&form(Engine::Fortinet, AuthType::Saml)), (false, false, false));
    // O gateway Check Point pede o código no meio do login.
    assert_eq!(has(&form(Engine::Checkpoint, AuthType::Password)), (true, true, false));
    assert_eq!(has(&form(Engine::Checkpoint, AuthType::Saml)), (false, false, false));

    let fortinet = form(Engine::Fortinet, AuthType::Password);
    let checkpoint = form(Engine::Checkpoint, AuthType::Password);
    let sign_ins = |f: &ProfileForm| f.sign_ins.iter().map(|o| o.label.clone()).collect::<Vec<_>>();
    assert_eq!(sign_ins(&fortinet), ["Password", "Browser (SAML)"]);
    assert_eq!(sign_ins(&checkpoint), ["Password", "Browser (identity provider)"]);
    let port = |f: &ProfileForm| f.port.as_ref().unwrap().placeholder.clone();
    assert_eq!((port(&fortinet), port(&checkpoint)), ("8443".into(), "443".into()));
    let login_option = |f: &ProfileForm| f.login_option.clone().unwrap();
    assert_eq!((login_option(&fortinet).label, login_option(&checkpoint).label), ("Realm".into(), "Login option".into()));
    assert_eq!(login_option(&checkpoint).help.as_deref(), Some("Leave empty: the app asks if the gateway offers several."));
    assert!([&fortinet, &checkpoint].iter().all(|f| f.host.is_some() && f.certificate.is_some() && f.auto_trust.is_some()));
    assert_eq!(checkpoint.sign_in_help.as_deref(), Some("If the gateway asks for a code (for example, sent by e-mail), the app asks for it while connecting."));
    assert_eq!(fortinet.sign_in_help, None);
}

#[test]
fn the_engine_is_a_choice_only_on_creation_and_the_password_field_says_what_empty_means() {
    let new = form(Engine::Checkpoint, AuthType::Password, None);
    let EngineField::Choice { options } = new.engine else { panic!("{:?}", new.engine) };
    assert_eq!(options.iter().map(|o| o.label.as_str()).collect::<Vec<_>>(), ["Fortinet SSL VPN", "Check Point", "OpenVPN"]);
    assert_eq!(new.password.unwrap().placeholder, per_system("Stored in the Keychain", "Stored in Windows Credential Manager"));

    let edit = form(Engine::Checkpoint, AuthType::Password, Some(AuthType::Password));
    assert_eq!(edit.engine, EngineField::Fixed { text: "Check Point · fixed after creation".into() });
    assert_eq!(edit.password.unwrap().placeholder, "Leave empty to keep the current one");
    // Quem entrava pelo navegador não tem uma senha a manter.
    let from_browser = form(Engine::Checkpoint, AuthType::Password, Some(AuthType::Saml));
    assert_eq!(from_browser.password.unwrap().placeholder, per_system("Stored in the Keychain", "Stored in Windows Credential Manager"));
}

#[test]
fn changing_the_engine_brings_its_port_and_sign_in_but_keeps_what_was_typed() {
    let typed = ProfileDraft { username: "j.doe".into(), ..acme() };
    let checkpoint = change_engine(typed.clone(), Engine::Checkpoint);
    assert_eq!((checkpoint.engine, checkpoint.port.as_str(), checkpoint.auth_type.clone()), (Engine::Checkpoint, "443", AuthType::Saml));
    // Ida e volta: nada do que a pessoa digitou se perde.
    assert_eq!(change_engine(checkpoint, Engine::Fortinet), typed);

    let port = |port: &str| change_engine(ProfileDraft { port: port.into(), ..blank() }, Engine::Checkpoint).port;
    assert_eq!((port("10443").as_str(), port("").as_str()), ("10443", "443"));
    // Escolher de novo o mesmo não mexe na forma de login.
    let browser = ProfileDraft { auth_type: AuthType::Saml, ..blank() };
    assert_eq!(change_engine(browser.clone(), Engine::Fortinet), browser);
}

#[test]
fn a_new_profile_is_saved_with_its_password_and_selected() {
    let shell = Shell::open(&[profile("alpha")]);
    shell.next();
    let editor = shell.create();
    assert_eq!((editor.title.as_str(), &editor.saved_auth_type, &editor.draft), ("New Profile", &None, &blank()));
    assert_eq!((editor.notice, editor.error, editor.busy), (None, None, false));

    let draft = ProfileDraft {
        name: " Acme ".into(),
        host: " vpn.acme.example ".into(),
        port: "10443".into(),
        username: " j.doe ".into(),
        otp_required: true,
        login_option: "staff".into(),
        dns_domains: "*.Corp.example, intranet.local\nlab.example".into(),
        networks: "10.1.2.3/8 192.0.2.7".into(),
        auto_trust: true,
        ..blank()
    };
    shell.facade.save_profile(editor.id, draft, " s3cret ".into());
    let s = shell.until("the sheet to close", |s| s.editor.is_none());
    let saved = shell.saved();
    let new = VpnProfile {
        id: saved[1].id.clone(),
        name: "Acme".into(),
        host: "vpn.acme.example".into(),
        port: 10443,
        username: Some("j.doe".into()),
        otp_required: true,
        realm: Some("staff".into()),
        dns_match_domains: vec!["corp.example".into(), "intranet.local".into(), "lab.example".into()],
        tunnel_routes: vec!["10.0.0.0/8".into(), "192.0.2.7/32".into()],
        ignore_cert_errors: true,
        ..VpnProfile::default()
    };
    assert_eq!(saved, [profile("alpha"), new.clone()]);
    assert_eq!((names(&s), s.selected_id.as_deref(), s.title.as_str()), (vec!["alpha", "Acme"], Some(new.id.as_str()), "Acme"));
    // A senha vai como foi digitada.
    assert_eq!(shell.password(&new.id).as_deref(), Some(" s3cret "));
}

#[test]
fn a_new_check_point_profile_takes_its_engine_even_with_the_port_of_the_other() {
    let shell = Shell::open(&[]);
    shell.next();
    let editor = shell.create();
    let draft = ProfileDraft { port: "8443".into(), username: "left over".into(), ..change_engine(acme(), Engine::Checkpoint) };
    // Uma senha digitada antes de trocar para o navegador não é gravada.
    shell.facade.save_profile(editor.id, draft, "s3cret".into());
    shell.until("the sheet to close", |s| s.editor.is_none());
    let p = &shell.saved()[0];
    assert_eq!((p.engine, p.port, p.auth_type.clone(), p.username.as_deref()), (Engine::Checkpoint, 8443, AuthType::Saml, None));
    assert_eq!(shell.secrets(), 0);
}

#[test]
fn what_is_refused_shows_in_the_sheet_and_saves_nothing() {
    let shell = Shell::open(&[profile("alpha")]);
    shell.next();
    let editor = shell.create();
    let port = "Enter a port from 1 to 65535.";
    let cases: [(ProfileDraft, &str); 11] = [
        (ProfileDraft { host: "vpn.acme.example".into(), ..blank() }, "Enter a name for this Profile."),
        (ProfileDraft { name: "Acme".into(), ..blank() }, "Enter the gateway address."),
        (ProfileDraft { name: "  ".into(), ..acme() }, "Enter a name for this Profile."),
        (ProfileDraft { host: " ".into(), ..acme() }, "Enter the gateway address."),
        (ProfileDraft { port: "0".into(), ..acme() }, port),
        (ProfileDraft { port: "65536".into(), ..acme() }, port),
        (ProfileDraft { port: "https".into(), ..acme() }, port),
        (ProfileDraft { name: "alpha ".into(), ..acme() }, "Another Profile is already named “alpha”."),
        (ProfileDraft { dns_domains: "ok.example, corp_bad".into(), ..acme() }, "Invalid DNS domain: corp_bad"),
        (ProfileDraft { networks: "0.0.0.0/0".into(), ..acme() }, "Invalid network: 0.0.0.0/0 (use CIDR, like 10.0.0.0/8)"),
        (ProfileDraft { networks: "10.0.0.0/8 lan".into(), ..acme() }, "Invalid network: lan (use CIDR, like 10.0.0.0/8)"),
    ];
    for (i, (draft, reason)) in cases.into_iter().enumerate() {
        // A senha não chega ao Keychain antes de o resto valer.
        shell.facade.save_profile(editor.id, draft, "s3cret".into());
        let s = shell.next();
        assert_eq!((error(&s), s.editor.as_ref().unwrap().id), (reason, editor.id));
        // O mesmo motivo de novo também conta: é por aqui que a casca o anuncia a cada vez.
        assert_eq!(s.editor.unwrap().error.unwrap().attempt, i as u64 + 1);
    }
    assert_eq!((shell.saved(), shell.secrets()), (vec![profile("alpha")], 0));

    // Corrigido, salva na mesma sheet; sem porta, vale a do Engine.
    let s = shell.save(&editor, ProfileDraft { port: " ".into(), ..acme() });
    assert_eq!((s.editor, shell.saved()[1].port), (None, 8443));
}

#[test]
fn an_edit_starts_with_what_is_saved_and_an_empty_password_keeps_the_current_one() {
    let full = VpnProfile {
        username: Some("j.doe".into()),
        otp_required: true,
        realm: Some("staff".into()),
        trusted_certs: vec![digest("9f"), digest("aa")],
        ignore_cert_errors: true,
        dns_match_domains: vec!["corp.example".into(), "lab.example".into()],
        tunnel_routes: vec!["10.0.0.0/8".into(), "172.16.0.0/12".into()],
        extra_args: vec!["--old".into()],
        ..profile("alpha")
    };
    let dir = home(&[full.clone(), profile("mike")]);
    std::fs::write(dir.join("vpn-alpha"), "s3cret").unwrap();
    let shell = Shell::open_in(dir);
    shell.next();
    let editor = shell.edit("alpha");
    let draft = ProfileDraft {
        name: "alpha".into(),
        host: "alpha.example".into(),
        username: "j.doe".into(),
        otp_required: true,
        login_option: "staff".into(),
        dns_domains: "corp.example, lab.example".into(),
        networks: "10.0.0.0/8, 172.16.0.0/12".into(),
        auto_trust: true,
        ..blank()
    };
    assert_eq!((editor.title.as_str(), &editor.saved_auth_type, &editor.draft), ("Edit Profile", &Some(AuthType::Password), &draft));

    // Salvar sem mudar nada grava o mesmo Profile, inclusive o que a sheet não mostra.
    assert_eq!(shell.save(&editor, draft.clone()).editor, None);
    assert_eq!(shell.saved(), [full.clone(), profile("mike")]);

    let editor = shell.edit("alpha");
    let s = shell.save(&editor, ProfileDraft { name: "Acme".into(), username: "".into(), login_option: " ".into(), networks: "".into(), ..draft });
    assert_eq!((s.editor.as_ref(), names(&s), s.selected_id.as_deref()), (None, vec!["Acme", "mike"], Some("alpha")));
    assert_eq!(shell.saved()[0], VpnProfile { name: "Acme".into(), username: None, realm: None, tunnel_routes: vec![], ..full });
    assert_eq!(shell.password("alpha").as_deref(), Some("s3cret"));
}

#[test]
fn a_password_typed_in_an_edit_replaces_the_saved_one_and_a_browser_sign_in_leaves_it_alone() {
    let dir = home(&[VpnProfile { otp_required: true, ..profile("alpha") }]);
    std::fs::write(dir.join("vpn-alpha"), "old").unwrap();
    let shell = Shell::open_in(dir);
    shell.next();
    let editor = shell.edit("alpha");
    shell.facade.save_profile(editor.id, editor.draft, "new".into());
    shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!(shell.password("alpha").as_deref(), Some("new"));

    let editor = shell.edit("alpha");
    let draft = ProfileDraft { auth_type: AuthType::Saml, ..editor.draft };
    shell.facade.save_profile(editor.id, draft, "typed before".into());
    shell.until("the sheet to close", |s| s.editor.is_none());
    let p = &shell.saved()[0];
    assert_eq!((p.auth_type.clone(), p.otp_required), (AuthType::Saml, false));
    // Ela volta a valer se a pessoa voltar para a senha.
    assert_eq!(shell.password("alpha").as_deref(), Some("new"));
}

#[test]
fn an_edit_keeps_what_the_cli_changed_meanwhile() {
    let alpha = VpnProfile { trusted_certs: vec![digest("9f"), digest("aa")], ..profile("alpha") };
    let shell = Shell::open(&[alpha.clone(), profile("mike")]);
    shell.next();
    let editor = shell.edit("alpha");
    let listed: Vec<_> = editor.certificates.iter().map(|c| c.digest.clone()).collect();
    assert_eq!(listed, [digest("9f"), digest("aa")]);

    // A CLI troca o host e confia em outro certificado; a sheet muda o nome e tira um dos que mostrava.
    let by_cli = VpnProfile { host: "new.example".into(), port: 9443, trusted_certs: vec![digest("9f"), digest("aa"), digest("bb")], ..alpha };
    write(&shell.dir, &[by_cli.clone(), profile("mike")]);
    let draft = ProfileDraft { name: "Acme".into(), removed_certs: vec![digest("9f")], ..editor.draft.clone() };
    assert_eq!(shell.save(&editor, draft).editor, None);
    let expected = VpnProfile { name: "Acme".into(), trusted_certs: vec![digest("aa"), digest("bb")], ..by_cli };
    assert_eq!(shell.saved(), [expected, profile("mike")]);
}

#[test]
fn a_name_that_was_already_repeated_does_not_stop_the_edit_of_the_rest() {
    let twin = VpnProfile { id: "twin".into(), ..profile("alpha") };
    let shell = Shell::open(&[profile("alpha"), twin, profile("mike")]);
    shell.next();
    let editor = shell.edit("twin");
    assert_eq!(shell.save(&editor, ProfileDraft { host: "new.example".into(), ..editor.draft.clone() }).editor, None);
    assert_eq!(shell.saved()[1].host, "new.example");
    let editor = shell.edit("twin");
    let s = shell.save(&editor, ProfileDraft { name: "mike".into(), ..editor.draft.clone() });
    assert_eq!(error(&s), "Another Profile is already named “mike”.");
}

#[test]
fn a_typed_password_brings_the_sign_in_of_the_sheet_with_it() {
    for engine in [Engine::Fortinet, Engine::Checkpoint] {
        let alpha = VpnProfile { engine, username: Some("j.doe".into()), otp_required: engine == Engine::Fortinet, ..profile("alpha") };
        let shell = Shell::open(&[alpha.clone()]);
        shell.next();
        let editor = shell.edit("alpha");
        // A CLI troca o login para o navegador, com o que a normalização tira junto.
        let mut by_cli = VpnProfile { auth_type: AuthType::Saml, host: "new.example".into(), ..alpha.clone() };
        by_cli.normalize_for_engine();
        write(&shell.dir, &[by_cli.clone()]);

        // Sem senha digitada, a sheet não desfaz a troca.
        assert_eq!(shell.save(&editor, ProfileDraft { name: "Acme".into(), ..editor.draft.clone() }).editor, None);
        assert_eq!(shell.saved(), [VpnProfile { name: "Acme".into(), ..by_cli.clone() }]);

        write(&shell.dir, &[alpha.clone()]);
        let editor = shell.edit("alpha");
        write(&shell.dir, &[by_cli]);
        shell.facade.save_profile(editor.id, editor.draft, "s3cret".into());
        shell.until("the sheet to close", |s| s.editor.is_none());
        assert_eq!(shell.saved(), [VpnProfile { host: "new.example".into(), ..alpha }]);
        assert_eq!(shell.password("alpha").as_deref(), Some("s3cret"));
    }
}

#[test]
fn a_password_hidden_by_the_browser_sign_in_is_never_saved() {
    let shell = Shell::open(&[browser("alpha")]);
    shell.next();
    let editor = shell.edit("alpha");
    // A CLI troca para senha, e a sheet segue no navegador, com uma senha digitada antes de voltar a ele.
    write(&shell.dir, &[profile("alpha")]);
    shell.facade.save_profile(editor.id, editor.draft, "s3cret".into());
    shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!((shell.saved(), shell.secrets()), (vec![profile("alpha")], 0));
}

#[test]
fn a_removed_certificate_leaves_the_file_only_on_save() {
    let alpha = VpnProfile { trusted_certs: vec![digest("9f")], ..profile("alpha") };
    let shell = Shell::open(&[alpha.clone()]);
    shell.next();
    let editor = shell.edit("alpha");
    let cert = &editor.certificates[0];
    assert_eq!(cert.short, "9F:9F:9F:9F:9F:9F:9F:9F … 9F:9F:9F:9F");
    assert_eq!(cert.fingerprint, [["9F"; 8].join(":").as_str(); 4].join(":\n"));
    shell.facade.close_editor(editor.id);
    assert_eq!(shell.next().editor, None);
    assert_eq!(shell.saved(), [alpha]);
}

const NOT_A_DIGEST: &str = "The digest must be a sha256: 64 hex characters (':' separators allowed)";

/// O rascunho com `certificate` no campo.
fn typing(draft: ProfileDraft, certificate: &str) -> ProfileDraft {
    ProfileDraft { certificate: certificate.into(), ..draft }
}

fn added(draft: ProfileDraft, certificate: &str) -> ProfileDraft {
    let add = add_certificate(typing(draft, certificate));
    assert_eq!(add.error, None);
    add.draft
}

fn listed(draft: &ProfileDraft, saved: &[TrustedCertificate]) -> Vec<String> {
    draft_certificates(draft.clone(), saved.to_vec()).into_iter().map(|c| c.digest).collect()
}

#[test]
fn a_typed_digest_joins_the_sheet_in_any_spelling_and_only_once() {
    let colons = ["9F"; 32].join(":");
    let wrapped = [["9F"; 8].join(":").as_str(); 4].join(":\n");
    for typed in [digest("9f"), format!("  {}  ", digest("9F")), colons, wrapped] {
        let draft = added(blank(), &typed);
        assert_eq!((draft.certificate.as_str(), &draft.added_certs), ("", &vec![digest("9f")]), "{typed:?}");
    }
    let once = added(blank(), &digest("9f"));
    assert_eq!(added(once.clone(), &digest("9F")), once);
    let shown = draft_certificates(once, vec![]);
    assert_eq!((shown[0].digest.clone(), shown[0].short.as_str()), (digest("9f"), "9F:9F:9F:9F:9F:9F:9F:9F … 9F:9F:9F:9F"));
}

#[test]
fn a_digest_that_is_not_a_sha256_stays_in_the_field_with_the_reason() {
    for bad in ["abc", &"z".repeat(64), &"a".repeat(63), &"a".repeat(65)] {
        let draft = typing(blank(), bad);
        let add = add_certificate(draft.clone());
        assert_eq!((add.error.as_deref(), add.draft), (Some(NOT_A_DIGEST), draft));
    }
    // Um campo vazio não é um erro, e o Add nele não faz nada.
    for empty in ["", "  "] {
        let draft = typing(blank(), empty);
        let add = add_certificate(draft.clone());
        assert_eq!((add.error, add.draft), (None, draft));
    }
}

#[test]
fn an_added_certificate_reaches_the_file_on_save_when_creating_and_when_editing() {
    let shell = Shell::open(&[]);
    shell.next();
    let editor = shell.create();
    let draft = added(acme(), &digest("AA"));
    assert_eq!(shell.saved(), []);
    assert_eq!(shell.save(&editor, draft).editor, None);
    let created = shell.saved().remove(0);
    assert_eq!(created.trusted_certs, [digest("aa")]);

    let editor = shell.edit(&created.id);
    let draft = added(added(editor.draft.clone(), &digest("bb")), &digest("cc"));
    // A CLI confia em um deles e em outro com a sheet aberta.
    let by_cli = VpnProfile { trusted_certs: vec![digest("aa"), digest("dd"), digest("cc")], ..created };
    write(&shell.dir, std::slice::from_ref(&by_cli));
    assert_eq!(shell.save(&editor, draft).editor, None);
    let trusted_certs = vec![digest("aa"), digest("dd"), digest("cc"), digest("bb")];
    assert_eq!(shell.saved(), [VpnProfile { trusted_certs, ..by_cli }]);
}

#[test]
fn a_certificate_can_be_removed_from_the_sheet_before_saving() {
    let alpha = VpnProfile { trusted_certs: vec![digest("9f")], ..profile("alpha") };
    let shell = Shell::open(&[alpha.clone()]);
    shell.next();
    let editor = shell.edit("alpha");
    let saved = editor.certificates.clone();
    let remove = |draft, byte: &str| remove_certificate(draft, saved.clone(), digest(byte));

    // Um salvo, tirado e digitado de novo, volta ao seu lugar.
    let draft = added(remove(editor.draft.clone(), "9f"), &digest("9f"));
    assert_eq!(listed(&draft, &saved), [digest("9f")]);
    // Um adicionado sai sem deixar rastro: a CLI confia nele com a sheet aberta, e o Save o mantém.
    let draft = remove(added(draft, &digest("aa")), "aa");
    assert_eq!(listed(&draft, &saved), [digest("9f")]);
    let by_cli = VpnProfile { trusted_certs: vec![digest("9f"), digest("aa")], ..alpha };
    write(&shell.dir, std::slice::from_ref(&by_cli));
    assert_eq!(shell.save(&editor, draft).editor, None);
    assert_eq!(shell.saved(), [by_cli]);

    // Um salvo, digitado e depois tirado, sai do arquivo.
    let editor = shell.edit("alpha");
    let saved = editor.certificates.clone();
    let draft = remove_certificate(added(editor.draft.clone(), &digest("9f")), saved.clone(), digest("9f"));
    assert_eq!(listed(&draft, &saved), [digest("aa")]);
    assert_eq!(shell.save(&editor, draft).editor, None);
    assert_eq!(shell.saved()[0].trusted_certs, [digest("aa")]);
}

#[test]
fn what_was_left_in_the_certificate_field_is_saved_or_stops_the_save() {
    let shell = Shell::open(&[]);
    shell.next();
    let editor = shell.create();
    let s = shell.save(&editor, typing(acme(), "abc"));
    assert_eq!((error(&s), shell.saved()), (NOT_A_DIGEST, vec![]));

    // Tirado e digitado de novo sem Add também vale.
    let draft = ProfileDraft { removed_certs: vec![digest("aa")], ..typing(acme(), &digest("AA")) };
    assert_eq!(shell.save(&editor, draft).editor, None);
    assert_eq!(shell.saved()[0].trusted_certs, [digest("aa")]);
}

#[test]
fn a_profile_removed_meanwhile_is_not_created_again() {
    let dir = home(&[profile("alpha"), profile("mike")]);
    std::fs::write(dir.join("vpn-alpha"), "old").unwrap();
    let (keychain, answer, asked) = slow_writes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = shell.edit("alpha");
    let removed = "This Profile was removed while you were editing it.";

    // Removido com a senha a caminho do Keychain: ela sai junto.
    shell.facade.save_profile(editor.id, editor.draft.clone(), "new".into());
    asked_to_save(&asked);
    write(&shell.dir, &[profile("mike")]);
    std::fs::remove_file(shell.dir.join("vpn-alpha")).unwrap();
    answer.send(true).unwrap();
    let s = shell.until("the reason", |s| s.editor.as_ref().is_some_and(|e| e.error.is_some()));
    assert_eq!(error(&s), removed);

    // De novo, já sem ele: nem chega ao Keychain.
    shell.facade.save_profile(editor.id, editor.draft.clone(), "new".into());
    assert_eq!(error(&shell.next()), removed);
    assert!(asked.try_recv().is_err());
    assert_eq!(shell.saved(), [profile("mike")]);
    // Uma gravação posterior passa pela mesma fila: a senha órfã já saiu.
    shell.facade.close_editor(editor.id);
    let editor = shell.edit("mike");
    shell.facade.save_profile(editor.id, editor.draft, "m".into());
    answer.send(true).unwrap();
    shell.until("the sheet to close", |s| s.editor.is_none() && s.profiles.len() == 1);
    assert_eq!((shell.password("alpha"), shell.password("mike").as_deref()), (None, Some("m")));
}

#[test]
fn a_keychain_that_refuses_keeps_the_sheet_open_and_saves_no_profile() {
    let dir = home(&[profile("alpha")]);
    let (keychain, answer, asked) = slow_writes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = shell.create();
    shell.facade.save_profile(editor.id, acme(), "s3cret".into());
    let s = shell.next();
    assert_eq!(s.editor.as_ref().map(|e| (e.busy, e.save.as_str())), Some((true, "Saving…")));
    // Sem Profile gravado enquanto o Keychain não responde, e a janela segue respondendo.
    assert_eq!(select(&shell, "alpha").profiles.len(), 1);

    answer.send(false).unwrap();
    let s = shell.until("the reason", |s| s.editor.as_ref().is_some_and(|e| !e.busy));
    assert_eq!((error(&s), s.editor.as_ref().unwrap().save.as_str()), ("Failed to save password to Keychain: denied", "Save"));
    assert_eq!((shell.saved(), shell.secrets()), (vec![profile("alpha")], 0));

    // A segunda tentativa vale.
    asked_to_save(&asked);
    shell.facade.save_profile(editor.id, acme(), "s3cret".into());
    answer.send(true).unwrap();
    shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!(shell.password(&shell.saved()[1].id).as_deref(), Some("s3cret"));
}

#[test]
fn a_double_click_on_save_creates_one_profile() {
    let dir = home(&[]);
    let (keychain, answer, asked) = slow_writes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = shell.create();
    shell.facade.save_profile(editor.id, acme(), "s3cret".into());
    shell.facade.save_profile(editor.id, ProfileDraft { name: "Other".into(), ..acme() }, "other".into());
    answer.send(true).unwrap();
    shell.until("the sheet to close", |s| s.editor.is_none());
    // Depois de salvo, o clique atrasado também não vale.
    shell.facade.save_profile(editor.id, acme(), "late".into());
    assert_eq!(shell.next().profiles.len(), 1);
    assert_eq!((asked_to_save(&asked).as_str(), asked.try_recv().is_err()), ("s3cret", true));
    assert_eq!(shell.saved()[0].name, "Acme");
}

#[test]
fn cancel_while_the_keychain_waits_saves_nothing_and_puts_the_old_password_back() {
    let dir = home(&[profile("alpha")]);
    std::fs::write(dir.join("vpn-alpha"), "old").unwrap();
    let (keychain, answer, asked) = slow_writes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = shell.edit("alpha");
    shell.facade.save_profile(editor.id, ProfileDraft { name: "Acme".into(), ..editor.draft }, "new".into());
    asked_to_save(&asked);
    shell.facade.close_editor(editor.id);
    shell.until("the sheet to close", |s| s.editor.is_none());

    // Outra sheet, aberta antes de o Keychain responder à cancelada.
    let editor = shell.create();
    shell.facade.save_profile(editor.id, acme(), "s3cret".into());
    // A gravação cancelada, a senha antiga de volta e, só então, a da sheet nova.
    for expected in ["old", "s3cret"] {
        answer.send(true).unwrap();
        assert_eq!(asked_to_save(&asked), expected);
    }
    answer.send(true).unwrap();
    shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!((shell.saved()[0].clone(), shell.password("alpha").as_deref()), (profile("alpha"), Some("old")));
    assert_eq!(shell.saved()[1].name, "Acme");
}

#[test]
fn a_cancelled_creation_leaves_no_password_behind() {
    let dir = home(&[]);
    let (keychain, answer, asked) = slow_writes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    for _ in 0..2 {
        let editor = shell.create();
        shell.facade.save_profile(editor.id, acme(), "s3cret".into());
        shell.facade.close_editor(editor.id);
        shell.until("the sheet to close", |s| s.editor.is_none());
    }
    // A primeira já estava no Keychain; a segunda, ou nem chega lá, ou sai como a primeira.
    let editor = shell.create();
    shell.facade.save_profile(editor.id, acme(), "kept".into());
    while asked_to_save(&asked) != "kept" {
        answer.send(true).unwrap();
    }
    answer.send(true).unwrap();
    shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!((shell.saved().len(), shell.secrets()), (1, 1));
}

#[test]
fn a_profile_that_cannot_be_written_puts_the_old_password_back() {
    let dir = home(&[profile("alpha")]);
    std::fs::write(dir.join("vpn-alpha"), "old").unwrap();
    let (keychain, answer, asked) = slow_writes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = shell.edit("alpha");
    host::lock(&shell.dir);
    shell.facade.save_profile(editor.id, editor.draft, "new".into());
    answer.send(true).unwrap();
    let s = shell.until("the reason", |s| s.editor.as_ref().is_some_and(|e| e.error.is_some()));
    host::unlock(&shell.dir);
    assert!(error(&s).starts_with("Failed to write profiles: "), "{}", error(&s));
    assert_eq!([asked_to_save(&asked), asked_to_save(&asked)], ["new", "old"]);
}

#[test]
fn an_unreadable_file_is_never_replaced_by_a_new_profile() {
    let shell = Shell::open(&[profile("alpha")]);
    shell.next();
    let editor = shell.create();
    std::fs::write(shell.dir.join("profiles.json"), "{").unwrap();
    assert!(error(&shell.save(&editor, acme())).starts_with("Failed to parse profiles"));
    assert_eq!(std::fs::read_to_string(shell.dir.join("profiles.json")).unwrap(), "{");
}

#[test]
fn editing_the_profile_of_the_session_says_when_it_applies_and_leaves_the_session_alone() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], idle());
    shell.next();
    helper.wait_for("status");
    let editor = shell.edit("alpha");
    assert_eq!(editor.notice, None);

    // A Sessão começa com a sheet aberta.
    helper.emit(connected("alpha"));
    let s = shell.until("the notice", |s| s.editor.as_ref().is_some_and(|e| e.notice.is_some()));
    let notice = s.editor.unwrap().notice;
    assert_eq!(notice.as_deref(), Some("This Profile is in use. Changes apply the next time you connect."));

    let s = shell.save(&editor, ProfileDraft { host: "new.example".into(), ..editor.draft.clone() });
    assert_eq!((s.editor.as_ref(), face(&s).0, status(&s, "alpha")), (None, "Connected", Some(("Connected", Tone::Connected))));
    assert_eq!(shell.edit("mike").notice, None);
    assert!(helper.commands().iter().all(|c| c == "status" || c == "watch" || c == "hello"), "{:?}", helper.commands());
}

#[test]
fn a_login_that_needs_an_answer_does_not_lose_it_or_the_sheet() {
    let (shell, helper) = refused_certificate(&[browser("alpha")], &digest("9f"));
    let request = shell.until_request();
    // Com o pedido à vista, a sheet não abre por baixo dele.
    shell.facade.perform(Command::NewProfile);
    let s = shell.next();
    assert_eq!((s.editor, s.request.map(|r| r.id)), (None, Some(request.id)));
    shell.facade.cancel_request(request.id);
    shell.until("no request", |s| s.request.is_none());

    // Com a sheet aberta, o pedido aparece e ela continua.
    let editor = shell.edit("alpha");
    helper.emit(waiting_otp("alpha", "Code?"));
    let s = shell.until("the code request", |s| s.request.is_some());
    assert_eq!(s.editor.map(|e| e.id), Some(editor.id));
}

#[test]
fn trusting_a_certificate_with_its_profile_in_the_sheet_keeps_both_changes() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    helper.wait_for("status");
    shell.press("Connect");
    wait_for_requests(&helper, "connect", 1);
    let editor = shell.edit("alpha");
    helper.emit(untrusted(&digest("9f")));
    let request = shell.until_request();
    shell.facade.trust_certificate(request.id);
    let s = shell.until("the trusted certificate", |s| s.editor.as_ref().is_some_and(|e| !e.certificates.is_empty()));
    assert_eq!((s.request, s.editor.as_ref().unwrap().id), (None, editor.id));

    assert_eq!(shell.save(&editor, ProfileDraft { name: "Acme".into(), ..editor.draft.clone() }).editor, None);
    let p = &shell.saved()[0];
    assert_eq!((p.name.as_str(), p.trusted_certs.clone()), ("Acme", vec![digest("9f")]));
}

#[test]
fn a_second_sheet_never_replaces_the_open_one() {
    let shell = Shell::open(&[profile("alpha")]);
    shell.next();
    let editor = shell.create();
    shell.facade.perform(Command::EditProfile { profile_id: "alpha".into(), focus_networks: false });
    assert_eq!(shell.next().editor.map(|e| e.id), Some(editor.id));
    // O Cancel de uma sheet que já passou não fecha esta.
    shell.facade.close_editor(editor.id + 1);
    assert_eq!(shell.next().editor.map(|e| e.id), Some(editor.id));
    // Um Profile que não existe mais não abre nada.
    shell.facade.close_editor(editor.id);
    shell.next();
    shell.facade.perform(Command::EditProfile { profile_id: "gone".into(), focus_networks: false });
    assert_eq!(shell.next().editor, None);
}

#[test]
fn edit_is_for_the_selected_profile() {
    let shell = Shell::open(&[profile("alpha"), profile("mike")]);
    shell.next();
    let s = select(&shell, "mike");
    assert_eq!((s.edit.label.as_str(), s.edit.enabled), ("Edit", true));
    shell.facade.perform(s.edit.command);
    let editor = shell.next().editor.unwrap();
    assert_eq!((editor.draft.name.as_str(), editor.focus_networks), ("mike", false));
}

#[test]
fn the_full_tunnel_notice_opens_the_networks_of_the_profile() {
    let mut state = connected("alpha");
    state["full_tunnel"] = json!(true);
    let (shell, _helper) = Shell::with_helper(&[browser("alpha")], state);
    let s = shell.until_title("Connected");
    shell.facade.perform(session(&s).unwrap().notice.as_ref().unwrap().button.command.clone());
    let editor = shell.next().editor.unwrap();
    assert_eq!((editor.draft.name.as_str(), editor.focus_networks, editor.notice.is_some()), ("alpha", true, true));
}

#[test]
fn what_opens_a_sheet_is_disabled_while_a_sheet_or_a_request_is_open() {
    let enabled = |s: &Snapshot| {
        let notice = session(s).and_then(|panel| panel.notice.as_ref()).map(|n| n.button.enabled);
        [Some(s.new_profile.enabled), Some(s.edit.enabled), notice]
    };
    let mut state = connected("alpha");
    state["full_tunnel"] = json!(true);
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], state);
    let s = shell.until_title("Connected");
    assert_eq!(enabled(&s), [Some(true); 3]);
    shell.facade.perform(Command::NewProfile);
    let s = shell.next();
    assert_eq!(enabled(&s), [Some(false); 3]);
    shell.facade.close_editor(s.editor.unwrap().id);
    assert_eq!(enabled(&shell.next()), [Some(true); 3]);

    // Um pedido de login também ocupa a janela.
    helper.emit(waiting_otp("alpha", "Code?"));
    let s = shell.until("the code request", |s| s.request.is_some());
    assert_eq!(enabled(&s), [Some(false), Some(false), None]);

    // Sem nenhum Profile, o convite do painel é o mesmo botão, em destaque.
    let shell = Shell::open(&[]);
    shell.next();
    shell.facade.perform(Command::NewProfile);
    let s = shell.next();
    let Panel::Message { button, .. } = &s.panel else { panic!("{:?}", s.panel) };
    let invite = PanelButton { prominent: true, ..s.new_profile.clone() };
    assert_eq!((button.as_ref(), s.new_profile.enabled), (Some(&invite), false));
}

/// Abre a sheet do Profile e a confirmação da exclusão.
pub(super) fn asking_to_delete(shell: &Shell, id: &str) -> ProfileEditor {
    let editor = shell.edit(id);
    shell.facade.ask_delete_profile(editor.id);
    shell.until("the confirmation", |s| s.editor.as_ref().is_some_and(|e| e.delete_confirmation.is_some()));
    editor
}

fn saved_names(shell: &Shell) -> Vec<String> {
    shell.saved().into_iter().map(|p| p.name).collect()
}

fn delete_button(enabled: bool, hint: Option<&str>) -> Option<DeleteButton> {
    Some(DeleteButton { label: "Delete Profile…".into(), enabled, hint: hint.map(Into::into) })
}

#[test]
fn deleting_asks_first_and_takes_the_password_of_that_profile_only() {
    let shell = Shell::open(&[profile("alpha"), profile("mike"), profile("zulu")]);
    for name in ["alpha", "mike"] {
        std::fs::write(shell.dir.join(format!("vpn-{name}")), name).unwrap();
    }
    shell.next();
    select(&shell, "mike");
    let editor = shell.edit("mike");
    let s = shell.shown.borrow().clone().unwrap();
    assert_eq!((s.editor.unwrap().delete, editor.delete_confirmation.clone()), (delete_button(true, None), None));

    // Sem a confirmação aberta, a ação não apaga nada.
    shell.facade.delete_profile(editor.id);
    assert_eq!(shell.next().editor.map(|e| e.error), Some(None));

    shell.facade.ask_delete_profile(editor.id);
    let confirmation = shell.next().editor.unwrap().delete_confirmation;
    let expected = Confirmation {
        title: "Delete “mike”?".into(),
        message: per_system(
            "Its saved password is removed from the Keychain too. You can’t undo this.",
            "Its saved password is removed from Windows Credential Manager too. You can’t undo this.",
        )
        .into(),
        cancel: "Cancel".into(),
        confirm: "Delete".into(),
    };
    assert_eq!(confirmation, Some(expected));
    // Cancelar fecha só a confirmação.
    shell.facade.cancel_delete_profile(editor.id);
    assert_eq!(shell.next().editor.map(|e| e.delete_confirmation), Some(None));
    assert_eq!((saved_names(&shell), shell.password("mike").as_deref()), (vec!["alpha".into(), "mike".into(), "zulu".into()], Some("mike")));

    shell.facade.ask_delete_profile(editor.id);
    shell.next();
    shell.facade.delete_profile(editor.id);
    let s = shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!((names(&s), s.selected_id.as_deref()), (vec!["alpha", "zulu"], Some("alpha")));
    assert_eq!(saved_names(&shell), ["alpha", "zulu"]);
    assert_eq!((shell.password("mike"), shell.password("alpha").as_deref()), (None, Some("alpha")));
}

#[test]
fn after_deleting_the_last_profile_of_the_list_the_first_is_selected_and_then_none() {
    let shell = Shell::open(&[profile("alpha"), profile("mike")]);
    shell.next();
    select(&shell, "mike");
    for (id, selected) in [("mike", Some("alpha")), ("alpha", None)] {
        let editor = asking_to_delete(&shell, id);
        shell.facade.delete_profile(editor.id);
        let s = shell.until("the sheet to close", |s| s.editor.is_none());
        assert_eq!(s.selected_id.as_deref(), selected);
    }
    let shown = shell.shown.borrow();
    let Panel::Message { title, .. } = &shown.as_ref().unwrap().panel else { panic!("a Profile in the panel") };
    assert_eq!(title, "No Profiles yet");
}

#[test]
fn creating_a_profile_offers_no_delete() {
    let shell = Shell::open(&[]);
    shell.next();
    let editor = shell.create();
    assert_eq!(editor.delete, None);
    shell.facade.ask_delete_profile(editor.id);
    assert_eq!(shell.next().editor.map(|e| e.delete_confirmation), Some(None));
}

const IN_USE: &str = "This Profile has an active session or a login in progress. Disconnect before deleting it.";
fn password_gone() -> &'static str {
    per_system(
        "Its saved password was already removed from the Keychain.",
        "Its saved password was already removed from Windows Credential Manager.",
    )
}

fn sheet(s: &Snapshot) -> &ProfileEditor {
    s.editor.as_ref().expect("no sheet")
}

/// As senhas em arquivos de `dir`, com a exclusão à espera de um envio no canal: `false` a recusa.
pub(super) fn slow_deletes(dir: &Path) -> (Keychain, Sender<bool>, Receiver<String>) {
    let (answer, answers) = mpsc::channel::<bool>();
    let (asks, asked) = mpsc::channel();
    let files = file_keychain(dir);
    let remove = files.delete;
    let delete = move |id: &str, item| {
        if item != Item::Password {
            return remove(id, item);
        }
        let _ = asks.send(id.to_string());
        if answers.recv() == Ok(false) { Err("Failed to delete password from Keychain: denied".into()) } else { remove(id, item) }
    };
    (Keychain { delete: Box::new(delete), ..files }, answer, asked)
}

pub(super) fn asked_to_delete(asked: &Receiver<String>) -> String {
    asked.recv_timeout(Duration::from_secs(5)).expect("the password deletion did not reach the Keychain")
}

/// A fachada sem Helper, com `alpha` e a senha dele, e o Keychain que apaga quando o teste manda.
pub(super) fn deleting_alpha() -> (Shell, ProfileEditor, Sender<bool>, Receiver<String>) {
    let dir = home(&[profile("alpha"), profile("mike")]);
    std::fs::write(dir.join("vpn-alpha"), "old").unwrap();
    let (keychain, answer, asked) = slow_deletes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = asking_to_delete(&shell, "alpha");
    shell.facade.delete_profile(editor.id);
    assert_eq!(asked_to_delete(&asked), "alpha");
    (shell, editor, answer, asked)
}

#[test]
fn the_profile_of_the_session_cannot_be_deleted_and_the_sheet_follows_the_session() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], idle());
    std::fs::write(shell.dir.join("vpn-alpha"), "old").unwrap();
    shell.next();
    helper.wait_for("status");
    let editor = asking_to_delete(&shell, "alpha");
    let reconnecting = resuming("alpha");
    for state in [connecting("alpha"), waiting_saml("alpha", "https://idp.example"), connected("alpha"), reconnecting] {
        // A Sessão começa com a confirmação aberta: ela fecha.
        helper.emit(state.clone());
        let s = shell.until("in use", |s| sheet(s).notice.is_some());
        assert_eq!((&sheet(&s).delete, &sheet(&s).delete_confirmation), (&delete_button(false, Some("Disconnect to delete")), &None), "{state}");

        // O clique que chega atrasado, e o pedido de confirmar de novo, não apagam.
        shell.facade.delete_profile(editor.id);
        assert_eq!(error(&shell.next()), IN_USE);
        shell.facade.ask_delete_profile(editor.id);
        assert_eq!(sheet(&shell.next()).delete_confirmation, None);

        helper.emit(idle());
        let s = shell.until("free", |s| sheet(s).notice.is_none());
        assert_eq!((&sheet(&s).delete, &sheet(&s).delete_confirmation), (&delete_button(true, None), &None), "{state}");
        shell.facade.ask_delete_profile(editor.id);
        shell.until("the confirmation", |s| sheet(s).delete_confirmation.is_some());
    }
    assert_eq!((saved_names(&shell), shell.password("alpha").as_deref()), (vec!["alpha".into(), "mike".into()], Some("old")));
}

#[test]
fn a_session_the_window_has_not_heard_of_still_blocks_the_deletion() {
    let dir = home(&[browser("alpha")]);
    std::fs::write(dir.join("vpn-alpha"), "old").unwrap();
    let by_cli = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let connected_now = by_cli.clone();
    // A CLI conectou e o evento ainda não chegou: só a resposta do `status` conta.
    let helper = FakeHelper::start(&dir.join("helper.sock"), idle(), move |_| {
        if connected_now.load(std::sync::atomic::Ordering::SeqCst) { vec![response(connected("alpha"))] } else { vec![current_state()] }
    });
    let shell = Shell::open_in(dir);
    shell.next();
    helper.wait_for("status");
    let editor = asking_to_delete(&shell, "alpha");
    by_cli.store(true, std::sync::atomic::Ordering::SeqCst);
    shell.facade.delete_profile(editor.id);
    let s = shell.until("the reason", |s| sheet(s).error.is_some());
    assert_eq!((error(&s), sheet(&s).busy), (IN_USE, false));
    assert_eq!((saved_names(&shell), shell.password("alpha").as_deref()), (vec!["alpha".into()], Some("old")));
}

#[test]
fn a_profile_waiting_for_a_switch_or_for_its_otp_cannot_be_deleted() {
    // A troca: o destino espera a Sessão do outro acabar.
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("alpha"));
    shell.until_title("Connected");
    let s = select(&shell, "mike");
    assert_eq!(s.selected_id.as_deref(), Some("mike"));
    shell.press("Connect");
    helper.wait_for("disconnect");
    let editor = shell.edit("mike");
    let s = shell.shown.borrow().clone().unwrap();
    assert_eq!(sheet(&s).delete, delete_button(false, Some("Disconnect to delete")));
    shell.facade.delete_profile(editor.id);
    assert_eq!(error(&shell.next()), IN_USE);
    drop(shell);

    // O OTP pedido antes de conectar, que chega com a sheet já aberta.
    let dir = home(&[VpnProfile { username: Some("j.doe".into()), otp_required: true, ..profile("alpha") }]);
    std::fs::write(dir.join("vpn-alpha"), "s3cret").unwrap();
    let shell = Shell::open_in(dir);
    shell.next();
    let editor = asking_to_delete(&shell, "alpha");
    shell.connect("alpha");
    let s = shell.until("the OTP request", |s| s.request.is_some());
    assert_eq!((&sheet(&s).delete, &sheet(&s).delete_confirmation), (&delete_button(false, Some("Disconnect to delete")), &None));
    shell.facade.delete_profile(editor.id);
    assert_eq!(error(&shell.next()), IN_USE);
    assert_eq!(shell.password("alpha").as_deref(), Some("s3cret"));
}

#[test]
fn a_login_that_asks_for_something_closes_the_confirmation() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], idle());
    std::fs::write(shell.dir.join("vpn-alpha"), "old").unwrap();
    shell.next();
    helper.wait_for("status");
    let editor = asking_to_delete(&shell, "alpha");
    helper.emit(waiting_otp("mike", "Code?"));
    let s = shell.until("the request", |s| s.request.is_some());
    assert_eq!((&sheet(&s).delete_confirmation, sheet(&s).id), (&None, editor.id));
    // Com o pedido à vista, nem a confirmação abre nem o clique atrasado apaga.
    shell.facade.ask_delete_profile(editor.id);
    assert_eq!(sheet(&shell.next()).delete_confirmation, None);
    shell.facade.delete_profile(editor.id);
    assert_eq!(sheet(&shell.next()).error, None);
    assert_eq!(shell.password("alpha").as_deref(), Some("old"));
}

#[test]
fn cancel_while_the_helper_is_asked_deletes_nothing() {
    let dir = home(&[profile("alpha"), profile("mike")]);
    std::fs::write(dir.join("vpn-alpha"), "old").unwrap();
    let (answer, answers) = mpsc::channel::<()>();
    let answers = Mutex::new(answers);
    let slow = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hold = slow.clone();
    let helper = FakeHelper::start(&dir.join("helper.sock"), idle(), move |_| {
        if hold.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = answers.lock().unwrap().recv_timeout(Duration::from_secs(4));
        }
        vec![current_state()]
    });
    let shell = Shell::open_in(dir);
    shell.next();
    helper.wait_for("status");
    let editor = asking_to_delete(&shell, "alpha");
    slow.store(true, std::sync::atomic::Ordering::SeqCst);
    shell.facade.delete_profile(editor.id);
    let s = shell.next();
    let deleting = DeleteButton { label: "Deleting…".into(), enabled: false, hint: None };
    assert_eq!((sheet(&s).busy, &sheet(&s).delete, sheet(&s).save.as_str()), (true, &Some(deleting), "Save"));
    assert!(sheet(&s).can_cancel);
    shell.facade.close_editor(editor.id);
    assert_eq!(shell.next().editor, None);
    slow.store(false, std::sync::atomic::Ordering::SeqCst);
    answer.send(()).unwrap();

    // O marco: a exclusão seguinte passa pela mesma fila, depois da resposta atrasada.
    let editor = asking_to_delete(&shell, "mike");
    shell.facade.delete_profile(editor.id);
    shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!((saved_names(&shell), shell.password("alpha").as_deref()), (vec!["alpha".into()], Some("old")));
}

#[test]
fn cancel_before_the_keychain_is_reached_keeps_the_profile_and_its_password() {
    let dir = home(&[browser("alpha"), profile("mike"), VpnProfile { username: Some("j.doe".into()), ..profile("zulu") }]);
    std::fs::write(dir.join("vpn-mike"), "old").unwrap();
    let helper = FakeHelper::with_state(&dir.join("helper.sock"), connected("alpha"));
    let (answer, keychain) = mpsc::channel::<()>();
    // A leitura da senha do zulu, numa troca, segura a fila do Keychain.
    let get = move |_: &str| {
        let _ = keychain.recv();
        Ok(Some("s3cret".into()))
    };
    let (asks, asked) = mpsc::channel();
    let files = file_keychain(&dir);
    let remove = files.delete;
    let delete = move |id: &str, item| {
        let _ = asks.send(id.to_string());
        remove(id, item)
    };
    let shell = Shell::open_with_keychain(dir, Keychain { get: Box::new(get), delete: Box::new(delete), ..files });
    shell.until_title("Connected");
    select(&shell, "zulu");
    shell.press("Connect");
    let editor = asking_to_delete(&shell, "mike");
    shell.facade.delete_profile(editor.id);
    assert!(sheet(&shell.until("deleting", |s| sheet(s).busy)).can_cancel);
    // O `disconnect` passa pela fila do Helper depois da pergunta: quando ele chega lá, a resposta já saiu
    // para a fachada, antes de qualquer evento seguinte.
    select(&shell, "alpha");
    shell.facade.perform(Command::Disconnect);
    helper.wait_for("disconnect");
    helper.emit(idle());
    shell.until_title("Not connected");
    shell.facade.close_editor(editor.id);
    shell.until("the sheet to close", |s| s.editor.is_none());
    answer.send(()).unwrap();

    // O marco: um Save com senha passa pela mesma fila, depois da exclusão desistida.
    let editor = shell.create();
    shell.facade.save_profile(editor.id, acme(), "new".into());
    shell.until("the sheet to close", |s| s.editor.is_none());
    assert!(asked.try_recv().is_err(), "a password was deleted");
    assert_eq!((shell.saved().len(), shell.password("mike").as_deref()), (4, Some("old")));
}

#[test]
fn once_the_password_is_being_deleted_nothing_else_happens_to_the_profile() {
    let (shell, editor, answer, asked) = deleting_alpha();
    shell.until("no way back", |s| !sheet(s).can_cancel);
    // O segundo clique, o Cancel, o Save e um Connect pelo menu chegam com o Keychain trabalhando.
    shell.facade.delete_profile(editor.id);
    shell.facade.close_editor(editor.id);
    shell.facade.save_profile(editor.id, editor.draft.clone(), "new".into());
    shell.facade.perform(Command::Connect { profile_id: "alpha".into() });
    for _ in 0..4 {
        let s = shell.next();
        assert_eq!((sheet(&s).busy, status(&s, "alpha")), (true, None));
    }
    answer.send(true).unwrap();
    let s = shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!((names(&s), s.selected_id.as_deref()), (vec!["mike"], Some("mike")));
    assert_eq!((shell.password("alpha"), asked.try_recv().is_err()), (None, true));
    // Depois de fechada, o clique atrasado não apaga o que está selecionado.
    shell.facade.delete_profile(editor.id);
    assert_eq!(names(&shell.next()), ["mike"]);
}

#[test]
fn a_keychain_that_refuses_keeps_the_profile_and_says_why() {
    let (shell, editor, answer, asked) = deleting_alpha();
    // Como a fachada o encontrou: a sonda de escrita não o regrava, que desfaria o que a CLI gravasse junto.
    let untouched = serde_json::to_string(&[profile("alpha"), profile("mike")]).unwrap();
    answer.send(false).unwrap();
    let s = shell.until("the reason", |s| s.editor.as_ref().is_some_and(|e| e.error.is_some()));
    assert_eq!((error(&s), sheet(&s).busy, &sheet(&s).delete), ("Failed to delete password from Keychain: denied", false, &delete_button(true, None)));
    assert_eq!((saved_names(&shell), shell.password("alpha").as_deref()), (vec!["alpha".into(), "mike".into()], Some("old")));
    assert_eq!(std::fs::read_to_string(shell.dir.join("profiles.json")).unwrap(), untouched);
    let files: Vec<String> = std::fs::read_dir(&shell.dir).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
    assert!(files.iter().all(|f| !f.starts_with("profiles") || f == "profiles.json"), "{files:?}");

    // De novo, agora aceito. O motivo de antes sai ao perguntar.
    shell.facade.ask_delete_profile(editor.id);
    let s = shell.until("the confirmation", |s| sheet(s).delete_confirmation.is_some());
    assert_eq!(sheet(&s).error, None);
    shell.facade.delete_profile(editor.id);
    asked_to_delete(&asked);
    answer.send(true).unwrap();
    shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!((saved_names(&shell), shell.password("alpha")), (vec!["mike".into()], None));
}

#[test]
fn a_session_that_starts_while_the_password_is_deleted_keeps_the_profile_and_warns() {
    let dir = home(&[browser("alpha")]);
    std::fs::write(dir.join("vpn-alpha"), "old").unwrap();
    let (keychain, answer, asked) = slow_deletes(&dir);
    let helper = FakeHelper::with_state(&dir.join("helper.sock"), idle());
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    helper.wait_for("status");
    let editor = asking_to_delete(&shell, "alpha");
    shell.facade.delete_profile(editor.id);
    asked_to_delete(&asked);
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    answer.send(true).unwrap();
    let s = shell.until("the warning", |s| s.editor.as_ref().is_some_and(|e| e.error.is_some()));
    assert_eq!(error(&s), format!("{IN_USE} {}", password_gone()));
    assert_eq!(saved_names(&shell), ["alpha"]);
}

#[test]
fn a_file_that_does_not_take_writes_is_refused_before_the_keychain() {
    let dir = home(&[profile("alpha")]);
    let (keychain, _answer, asked) = slow_deletes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = asking_to_delete(&shell, "alpha");
    host::lock(&shell.dir);
    shell.facade.delete_profile(editor.id);
    let s = shell.until("the reason", |s| s.editor.as_ref().is_some_and(|e| e.error.is_some()));
    host::unlock(&shell.dir);
    assert!(error(&s).starts_with("Failed to write profiles: "), "{}", error(&s));
    assert!(asked.try_recv().is_err(), "the password was sent to the Keychain");
    assert_eq!(saved_names(&shell), ["alpha"]);
}

#[test]
fn a_file_that_fails_after_the_password_is_gone_says_so() {
    let (shell, _, answer, _asked) = deleting_alpha();
    std::fs::write(shell.dir.join("profiles.json"), "{").unwrap();
    answer.send(true).unwrap();
    let s = shell.until("the warning", |s| s.editor.as_ref().is_some_and(|e| e.error.is_some()));
    assert!(error(&s).starts_with("Failed to parse profiles: "), "{}", error(&s));
    assert!(error(&s).ends_with(&format!(". {}", password_gone())), "{}", error(&s));
    assert_eq!(std::fs::read_to_string(shell.dir.join("profiles.json")).unwrap(), "{");
}

#[test]
fn the_confirmation_is_of_the_profile_whatever_the_cli_does_to_it() {
    let shell = Shell::open(&[profile("alpha"), profile("mike")]);
    std::fs::write(shell.dir.join("vpn-alpha"), "old").unwrap();
    shell.next();
    let editor = asking_to_delete(&shell, "alpha");
    write(&shell.dir, &[VpnProfile { name: "renamed".into(), ..profile("alpha") }, profile("mike")]);
    shell.facade.reload();
    let s = shell.next();
    assert_eq!(sheet(&s).delete_confirmation.as_ref().map(|c| c.title.as_str()), Some("Delete “renamed”?"));
    shell.facade.delete_profile(editor.id);
    shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!((saved_names(&shell), shell.password("alpha")), (vec!["mike".into()], None));

    // Já removido pela CLI: confirmar fecha a sheet e limpa a senha que tenha sobrado.
    let editor = asking_to_delete(&shell, "mike");
    write(&shell.dir, &[profile("zulu")]);
    std::fs::write(shell.dir.join("vpn-mike"), "old").unwrap();
    shell.facade.delete_profile(editor.id);
    let s = shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!((names(&s), s.selected_id.as_deref(), shell.password("mike")), (vec!["zulu"], Some("zulu"), None));
}

#[test]
fn the_reason_the_last_session_of_a_deleted_profile_ended_goes_with_it() {
    let (shell, helper) = refused_certificate(&[browser("alpha")], &digest("9f"));
    let request = shell.until_request();
    shell.facade.cancel_request(request.id);
    let s = shell.until("no request", |s| s.request.is_none());
    assert_eq!(status(&s, "alpha"), Some(("Couldn’t connect", Tone::Failed)));
    let editor = asking_to_delete(&shell, "alpha");
    shell.facade.delete_profile(editor.id);
    shell.until("the sheet to close", |s| s.editor.is_none());

    // Só um Profile de volta com o mesmo id mostraria o motivo guardado.
    write(&shell.dir, &[browser("alpha")]);
    shell.facade.reload();
    assert_eq!(status(&shell.next(), "alpha"), None);
    drop(helper);
}

#[test]
fn a_very_long_name_is_shortened_in_the_confirmation_keeping_both_ends() {
    let name = format!("{}{}{}", "a".repeat(200), "é".repeat(200), " (production)");
    let shell = Shell::open(&[VpnProfile { name, ..profile("alpha") }]);
    shell.next();
    asking_to_delete(&shell, "alpha");
    let shown = shell.shown.borrow();
    let title = &sheet(shown.as_ref().unwrap()).delete_confirmation.as_ref().unwrap().title;
    assert_eq!(*title, format!("Delete “{}…{} (production)”?", "a".repeat(80), "é".repeat(17)));
}

#[test]
fn a_profile_cannot_be_deleted_while_its_save_waits_for_the_keychain() {
    let dir = home(&[profile("alpha")]);
    std::fs::write(dir.join("vpn-alpha"), "old").unwrap();
    let (keychain, answer, asked) = slow_writes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = shell.edit("alpha");
    shell.facade.save_profile(editor.id, editor.draft.clone(), "new".into());
    asked_to_save(&asked);
    let s = shell.next();
    assert_eq!(sheet(&s).delete, delete_button(false, None));
    shell.facade.ask_delete_profile(editor.id);
    assert_eq!(sheet(&shell.next()).delete_confirmation, None);
    shell.facade.delete_profile(editor.id);
    shell.next();
    answer.send(true).unwrap();
    shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!((saved_names(&shell), shell.password("alpha").as_deref()), (vec!["alpha".into()], Some("new")));
}

#[test]
fn a_session_the_cli_opens_between_the_two_questions_keeps_the_password() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
    let dir = home(&[browser("alpha")]);
    std::fs::write(dir.join("vpn-alpha"), "old").unwrap();
    let armed = Arc::new(AtomicBool::new(false));
    let asked = Arc::new(AtomicUsize::new(0));
    let (watch, count) = (armed.clone(), asked.clone());
    // Sem Sessão na primeira pergunta; na segunda, feita logo antes de apagar, a CLI já conectou.
    let helper = FakeHelper::start(&dir.join("helper.sock"), idle(), move |_| {
        if watch.load(SeqCst) && count.fetch_add(1, SeqCst) > 0 { vec![response(connected("alpha"))] } else { vec![current_state()] }
    });
    let shell = Shell::open_in(dir);
    shell.next();
    helper.wait_for("status");
    let editor = asking_to_delete(&shell, "alpha");
    armed.store(true, SeqCst);
    shell.facade.delete_profile(editor.id);
    let s = shell.until("the end of it", |s| s.editor.as_ref().is_none_or(|e| e.error.is_some()));
    assert_eq!((error(&s), sheet(&s).busy, sheet(&s).can_cancel), (IN_USE, false, true));
    assert_eq!((asked.load(SeqCst), saved_names(&shell), shell.password("alpha").as_deref()), (2, vec!["alpha".into()], Some("old")));
}

#[test]
fn deleting_leaves_the_session_and_the_ending_of_other_profiles_alone() {
    let profiles = [browser("alpha"), browser("mike"), browser("zulu")];
    let (shell, helper) = refused_certificate(&profiles, &digest("9f"));
    let request = shell.until_request();
    shell.facade.cancel_request(request.id);
    shell.until("no request", |s| s.request.is_none());
    let editor = asking_to_delete(&shell, "mike");
    shell.facade.delete_profile(editor.id);
    let s = shell.until("the sheet to close", |s| s.editor.is_none());
    // O motivo do alpha, de outro Profile, continua.
    assert_eq!(status(&s, "alpha"), Some(("Couldn’t connect", Tone::Failed)));

    helper.emit(connected("zulu"));
    shell.until("zulu connected", |s| status(s, "zulu") == Some(("Connected", Tone::Connected)));
    let editor = asking_to_delete(&shell, "alpha");
    shell.facade.delete_profile(editor.id);
    let s = shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!((names(&s), status(&s, "zulu")), (vec!["zulu"], Some(("Connected", Tone::Connected))));
    assert!(!helper.commands().iter().any(|c| c == "disconnect"), "{:?}", helper.commands());
}

#[test]
fn the_owner_cannot_be_deleted_while_it_waits_for_a_push_or_a_code_or_disconnects() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    std::fs::write(shell.dir.join("vpn-alpha"), "old").unwrap();
    shell.next();
    helper.wait_for("status");
    let editor = shell.edit("alpha");
    let refused = |state: &str| {
        shell.facade.delete_profile(editor.id);
        let s = shell.until("the reason", |s| sheet(s).error.is_some());
        assert_eq!((error(&s), &sheet(&s).delete), (IN_USE, &delete_button(false, Some("Disconnect to delete"))), "{state}");
        // O motivo sai com a próxima pergunta, para a recusa seguinte ser a deste estado.
        shell.facade.ask_delete_profile(editor.id);
        shell.until("no reason", |s| sheet(s).error.is_none());
    };
    helper.emit(json!({"state": "waiting-push", "profile_id": "alpha"}));
    shell.until_title("Waiting for approval on your phone");
    refused("waiting-push");
    helper.emit(waiting_otp("alpha", "Code?"));
    shell.until("the code request", |s| s.request.is_some());
    refused("waiting-otp");
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    // O `disconnect` é aceito e a Sessão ainda não acabou.
    shell.facade.perform(Command::Disconnect);
    shell.until_title("Disconnecting…");
    helper.wait_for("disconnect");
    refused("disconnecting");
    helper.emit(idle());
    assert_eq!((saved_names(&shell), shell.password("alpha").as_deref()), (vec!["alpha".into()], Some("old")));
}

/// Um Profile OpenVPN com a senha e as duas chaves no cofre, ao lado de outro.
fn with_openvpn_keys() -> PathBuf {
    let vpn = VpnProfile { engine: Engine::Openvpn, openvpn: Some(Default::default()), username: Some("j.doe".into()), ..profile("alpha") };
    let dir = home(&[vpn, profile("mike")]);
    for item in ["vpn-alpha", "vpn-alpha-key", "vpn-alpha-control-key", "vpn-mike"] {
        std::fs::write(dir.join(item), item).unwrap();
    }
    dir
}

fn vault(shell: &Shell) -> Vec<String> {
    let names = std::fs::read_dir(&shell.dir).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap());
    let mut names: Vec<String> = names.filter(|n| n.starts_with("vpn-")).collect();
    names.sort();
    names
}

#[test]
fn deleting_an_openvpn_profile_takes_its_password_and_both_keys() {
    let shell = Shell::open_in(with_openvpn_keys());
    shell.next();
    let editor = asking_to_delete(&shell, "alpha");
    let warning = sheet(shell.shown.borrow().as_ref().unwrap()).delete_confirmation.clone().unwrap().message;
    assert!(warning.starts_with("Its saved password and keys are removed from "), "{warning}");
    shell.facade.delete_profile(editor.id);
    shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!((saved_names(&shell), vault(&shell)), (vec!["mike".to_string()], vec!["vpn-mike".to_string()]));
}

/// Desfazer a senha que acabou de entrar não leva as chaves junto.
#[test]
fn a_password_that_is_refused_leaves_the_keys_of_the_profile() {
    let dir = with_openvpn_keys();
    std::fs::remove_file(dir.join("vpn-alpha")).unwrap();
    let (keychain, answer, _asked) = slow_writes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = shell.edit("alpha");
    shell.facade.save_profile(editor.id, editor.draft, "new".into());
    answer.send(false).unwrap();
    shell.until("the reason", |s| s.editor.as_ref().is_some_and(|e| e.error.is_some()));
    assert_eq!(vault(&shell), ["vpn-alpha-control-key", "vpn-alpha-key", "vpn-mike"]);
}

/// Importado pela CLI, o Profile aparece na janela, sobrevive a um Save e conecta com as chaves do cofre.
#[test]
fn an_openvpn_profile_shows_in_the_window_survives_a_save_and_connects_with_its_keys() {
    let certificate = VpnProfile {
        engine: Engine::Openvpn,
        auth_type: AuthType::Certificate,
        openvpn: Some(crate::models::OpenVpn { ca: vec!["AA==".into()], cert: vec!["AQ==".into()], ..Default::default() }),
        ..profile("alpha")
    };
    let password = VpnProfile { auth_type: AuthType::Password, username: Some("j.doe".into()), ..certificate.clone() };
    for (profile, auth, secret) in [(certificate, "certificate", Value::Null), (password, "password", json!("pw"))] {
        let (shell, helper) = Shell::with_helper(&[profile.clone()], idle());
        std::fs::write(shell.dir.join("vpn-alpha"), "pw").unwrap();
        std::fs::write(shell.dir.join("vpn-alpha-key"), [0x30, 0xff]).unwrap();
        let s = shell.until("the Helper", |s| !header(s).buttons.is_empty() && header(s).buttons[0].enabled);
        assert_eq!((s.profiles[0].engine, s.profiles[0].spoken_label.as_str()), (Engine::Openvpn, "alpha, OpenVPN, Not connected"));

        let editor = shell.edit("alpha");
        let form = profile_form(editor.clone(), editor.draft.clone());
        // O que vem do arquivo não tem campo, e a forma de login não se escolhe.
        assert_eq!((form.host, form.port, form.sign_ins, form.login_option, form.certificate, form.auto_trust), (None, None, vec![], None, None, None));
        // Um certificado que não dá para ler não deixa o campo vazio.
        let file = editor.from_file.as_ref().unwrap();
        assert_eq!((file.authority.value.as_str(), &file.authority.help), ("Authority from the .ovpn file", &None));
        assert_eq!(field(profile.clone(), "Certificate"), "Authority from the .ovpn file");
        shell.facade.save_profile(editor.id, ProfileDraft { name: "Office".into(), ..editor.draft }, "".into());
        shell.until("the sheet to close", |s| s.editor.is_none());
        assert_eq!(shell.saved(), [VpnProfile { name: "Office".into(), ..profile.clone() }]);

        shell.press("Connect");
        helper.wait_for("connect");
        let request = helper.requests().into_iter().find(|r| r["cmd"] == "connect").unwrap();
        assert_eq!((&request["profile"]["engine"], &request["profile"]["auth"]), (&json!("openvpn"), &json!(auth)));
        assert_eq!(request["profile"]["openvpn"], json!(profile.openvpn));
        assert_eq!((&request["password"], &request["private_key"], &request["control_key"]), (&secret, &json!("MP8="), &Value::Null));
        helper.emit(connected("alpha"));
        shell.until_title("Connected");
    }
}

/// Sem a chave no cofre não há o que mandar ao gateway, e o código junto da senha ainda não é atendido: nenhum dos dois
/// chega ao Helper, e o código nem é pedido.
#[test]
fn an_openvpn_profile_that_cannot_connect_says_why_before_asking_for_a_code() {
    use crate::models::{OpenVpn, StaticChallenge};
    let no_key = OpenVpn { cert: vec!["AQ==".into()], ..Default::default() };
    let with_code = OpenVpn { static_challenge: Some(StaticChallenge { text: "Code".into(), echo: true }), ..Default::default() };
    for (openvpn, auth_type, reason) in [
        (no_key, AuthType::Certificate, "No private key stored for profile 'alpha'. Import its .ovpn file again."),
        (with_code, AuthType::Password, "This gateway asks for a code along with the password, which is not supported yet"),
    ] {
        let otp_required = openvpn.static_challenge.is_some();
        let profile = VpnProfile { engine: Engine::Openvpn, auth_type, username: Some("j.doe".into()), otp_required, openvpn: Some(openvpn), ..profile("alpha") };
        let (shell, helper) = Shell::with_helper(&[profile], idle());
        std::fs::write(shell.dir.join("vpn-alpha"), "pw").unwrap();
        shell.until("the Helper", |s| !header(s).buttons.is_empty() && header(s).buttons[0].enabled);
        shell.press("Connect");
        let s = shell.until("the reason", |s| s.request.is_some() || header(s).tone == Tone::Failed);
        assert!(s.request.is_none() && header(&s).subtitle.contains(reason), "{:?}", header(&s));
        assert!(!helper.commands().contains(&"connect".to_string()));
    }
}

/// A gravação recusa o que veio do Arquivo .ovpn, seja quem for que a peça.
#[test]
fn an_openvpn_profile_keeps_what_came_from_its_file_on_a_save() {
    let remote = crate::models::Remote { host: "vpn.example.com".into(), port: 1194, proto: crate::models::Proto::Udp };
    let saved = VpnProfile {
        engine: Engine::Openvpn,
        host: remote.host.clone(),
        port: remote.port,
        username: Some("j.doe".into()),
        openvpn: Some(crate::models::OpenVpn { remotes: vec![remote], ..Default::default() }),
        ..profile("alpha")
    };
    let shell = Shell::open(&[saved.clone()]);
    shell.next();
    let editor = shell.edit("alpha");
    let draft = || editor.draft.clone();
    for (attempt, changed) in (1..).zip([
        ProfileDraft { host: "other.example.com".into(), ..draft() },
        ProfileDraft { port: "443".into(), ..draft() },
        ProfileDraft { auth_type: AuthType::Certificate, ..draft() },
        ProfileDraft { otp_required: true, ..draft() },
        ProfileDraft { login_option: "x".into(), ..draft() },
        ProfileDraft { auto_trust: true, ..draft() },
        ProfileDraft { certificate: "ab".repeat(32), ..draft() },
    ]) {
        shell.facade.save_profile(editor.id, ProfileDraft { name: "Office".into(), ..changed }, "".into());
        let s = shell.until("the reason", |s| s.editor.as_ref().is_none_or(|e| e.error.as_ref().is_some_and(|e| e.attempt == attempt)));
        let reason = s.editor.unwrap_or_else(|| panic!("change {attempt} was saved")).error.unwrap().reason;
        assert!(reason.contains("come from its .ovpn file") && reason.contains("import it as a new Profile"), "{reason}");
    }
    assert_eq!(shell.saved(), [saved.clone()]);

    let mine = ProfileDraft { name: "Office".into(), username: "alice".into(), dns_domains: "corp.example.com".into(), networks: "10.0.0.0/8".into(), ..draft() };
    shell.facade.save_profile(editor.id, mine, "".into());
    shell.until("the sheet to close", |s| s.editor.is_none());
    assert_eq!(shell.saved(), [VpnProfile {
        name: "Office".into(),
        username: Some("alice".into()),
        dns_match_domains: vec!["corp.example.com".into()],
        tunnel_routes: vec!["10.0.0.0/8".into()],
        ..saved
    }]);
}

/// Sem o arquivo não há gateway nem autoridade: um Profile OpenVPN não nasce dos campos da sheet.
#[test]
fn an_openvpn_profile_is_not_made_from_the_fields_of_the_sheet() {
    let shell = Shell::open(&[]);
    shell.next();
    shell.facade.perform(Command::NewProfile);
    let editor = shell.until("the sheet", |s| s.editor.is_some()).editor.unwrap();
    let draft = ProfileDraft { engine: Engine::Openvpn, name: "Office".into(), host: "vpn.example.com".into(), ..editor.draft };
    shell.facade.save_profile(editor.id, draft, "".into());
    let s = shell.until("the reason", |s| s.editor.as_ref().is_none_or(|e| e.error.is_some()));
    let reason = s.editor.expect("it was saved").error.unwrap().reason;
    assert_eq!(reason, "An OpenVPN Profile comes only from an .ovpn file: import the file to create one.");
    assert_eq!(shell.saved(), []);
}
