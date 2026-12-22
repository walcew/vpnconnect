//! A sheet de Profile: criar e editar.

use super::*;

/// O texto que a sheet mostra enquanto nada mudou nela.
fn blank() -> ProfileDraft {
    ProfileDraft {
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
        auto_trust: false,
    }
}

fn acme() -> ProfileDraft {
    ProfileDraft { name: "Acme".into(), host: "vpn.acme.example".into(), ..blank() }
}

impl Shell {
    fn create(&self) -> ProfileEditor {
        self.facade.perform(Command::NewProfile);
        self.until("the sheet", |s| s.editor.is_some()).editor.unwrap()
    }

    fn edit(&self, id: &str) -> ProfileEditor {
        self.facade.perform(Command::EditProfile { profile_id: id.into(), focus_networks: false });
        self.until("the sheet", |s| s.editor.is_some()).editor.unwrap()
    }

    /// Salva sem senha e devolve o snapshot da resposta.
    fn save(&self, editor: &ProfileEditor, draft: ProfileDraft) -> Snapshot {
        self.facade.save_profile(editor.id, draft, "".into());
        self.next()
    }

    fn saved(&self) -> Vec<VpnProfile> {
        ProfileStore::with_path(self.dir.join("profiles.json")).get_all().unwrap()
    }

    fn password(&self, id: &str) -> Option<String> {
        std::fs::read_to_string(self.dir.join(format!("vpn-{id}"))).ok()
    }

    /// Os arquivos de senha, seja de que Profile for.
    fn passwords(&self) -> usize {
        std::fs::read_dir(&self.dir).unwrap().filter(|f| f.as_ref().unwrap().file_name().to_string_lossy().starts_with("vpn-")).count()
    }
}

fn error(s: &Snapshot) -> &str {
    &s.editor.as_ref().expect("the sheet closed").error.as_ref().expect("no error").reason
}

/// As senhas em arquivos de `dir`, com a gravação à espera de um envio no canal: `false` a recusa.
fn slow_writes(dir: &Path) -> (Keychain, Sender<bool>, Receiver<String>) {
    let (answer, answers) = mpsc::channel::<bool>();
    let (asks, asked) = mpsc::channel();
    let files = file_keychain(dir);
    let set = files.set;
    let write = move |id: &str, password: &str| {
        let _ = asks.send(password.to_string());
        if answers.recv() == Ok(false) { Err("Failed to save password to Keychain: denied".into()) } else { set(id, password) }
    };
    (Keychain { set: Box::new(write), ..files }, answer, asked)
}

fn asked_to_save(asked: &Receiver<String>) -> String {
    asked.recv_timeout(Duration::from_secs(5)).expect("the password was not sent to the Keychain")
}

#[test]
fn the_form_follows_the_engine_and_the_sign_in() {
    let form = |engine, auth_type| profile_form(engine, auth_type, None);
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
    assert_eq!((fortinet.port.placeholder.as_str(), checkpoint.port.placeholder.as_str()), ("8443", "443"));
    assert_eq!((fortinet.login_option.label.as_str(), checkpoint.login_option.label.as_str()), ("Realm", "Login option"));
    assert_eq!(checkpoint.sign_in_help.as_deref(), Some("If the gateway asks for a code (for example, sent by e-mail), the app asks for it while connecting."));
    assert_eq!(fortinet.sign_in_help, None);
}

#[test]
fn the_engine_is_a_choice_only_on_creation_and_the_password_field_says_what_empty_means() {
    let new = profile_form(Engine::Checkpoint, AuthType::Password, None);
    let EngineField::Choice { options } = new.engine else { panic!("{:?}", new.engine) };
    assert_eq!(options.iter().map(|o| o.label.as_str()).collect::<Vec<_>>(), ["Fortinet SSL VPN", "Check Point"]);
    assert_eq!(new.password.unwrap().placeholder, "Stored in the Keychain");

    let edit = profile_form(Engine::Checkpoint, AuthType::Password, Some(AuthType::Password));
    assert_eq!(edit.engine, EngineField::Fixed { text: "Check Point · fixed after creation".into() });
    assert_eq!(edit.password.unwrap().placeholder, "Leave empty to keep the current one");
    // Quem entrava pelo navegador não tem uma senha a manter.
    let from_browser = profile_form(Engine::Checkpoint, AuthType::Password, Some(AuthType::Saml));
    assert_eq!(from_browser.password.unwrap().placeholder, "Stored in the Keychain");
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
    assert_eq!((editor.notice, editor.error, editor.saving), (None, None, false));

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
    assert_eq!(shell.passwords(), 0);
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
    assert_eq!((shell.saved(), shell.passwords()), (vec![profile("alpha")], 0));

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
    // Como na GUI em Tauri: ela volta a valer se a pessoa voltar para a senha.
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
    assert_eq!((shell.saved(), shell.passwords()), (vec![profile("alpha")], 0));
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
    assert_eq!(s.editor.as_ref().map(|e| (e.saving, e.save.as_str())), Some((true, "Saving…")));
    // Sem Profile gravado enquanto o Keychain não responde, e a janela segue respondendo.
    assert_eq!(select(&shell, "alpha").profiles.len(), 1);

    answer.send(false).unwrap();
    let s = shell.until("the reason", |s| s.editor.as_ref().is_some_and(|e| !e.saving));
    assert_eq!((error(&s), s.editor.as_ref().unwrap().save.as_str()), ("Failed to save password to Keychain: denied", "Save"));
    assert_eq!((shell.saved(), shell.passwords()), (vec![profile("alpha")], 0));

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
    assert_eq!((shell.saved().len(), shell.passwords()), (1, 1));
}

#[test]
fn a_profile_that_cannot_be_written_puts_the_old_password_back() {
    use std::os::unix::fs::PermissionsExt;
    let dir = home(&[profile("alpha")]);
    std::fs::write(dir.join("vpn-alpha"), "old").unwrap();
    let (keychain, answer, asked) = slow_writes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = shell.edit("alpha");
    let mode = |m| std::fs::set_permissions(&shell.dir, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o500);
    shell.facade.save_profile(editor.id, editor.draft, "new".into());
    answer.send(true).unwrap();
    let s = shell.until("the reason", |s| s.editor.as_ref().is_some_and(|e| e.error.is_some()));
    mode(0o700);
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

    // Sem nenhum Profile, o convite do painel é o mesmo botão.
    let shell = Shell::open(&[]);
    shell.next();
    shell.facade.perform(Command::NewProfile);
    let s = shell.next();
    let Panel::Message { button, .. } = &s.panel else { panic!("{:?}", s.panel) };
    assert_eq!((button.as_ref(), s.new_profile.enabled), (Some(&s.new_profile), false));
}
