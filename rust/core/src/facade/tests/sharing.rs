//! O Arquivo de Profile na janela: importar preenche a sheet de New Profile, e exportar o grava onde a pessoa escolheu.

use super::editor::acme;
use super::*;

const DIGEST: &str = "aa11bb22cc33dd44ee55ff6600770088aa11bb22cc33dd44ee55ff6600770088";

/// Um Check Point por senha: nada nele é o padrão de um Profile novo, que é Fortinet.
fn file() -> Value {
    json!({"version": 1, "profile": {
        "name": "Lab", "engine": "checkpoint", "host": "ras.lab.example", "port": 4433, "auth": "password", "otp_required": false,
        "realm": "vpn_Lab", "dns_domains": ["lab.example", "intra.local"], "routes": ["10.0.0.0/8"], "trusted_certs": [DIGEST],
    }})
}

impl Shell {
    /// Importa um arquivo com este conteúdo e devolve o snapshot da resposta.
    fn import(&self, name: &str, content: &str) -> Snapshot {
        let path = self.dir.join(name);
        std::fs::write(&path, content).unwrap();
        self.facade.import_profile(path.to_str().unwrap().into());
        self.next()
    }
}

#[test]
fn importing_opens_new_profile_filled_in_and_saves_nothing_until_the_save() {
    let shell = Shell::open(&[]);
    shell.next();

    let editor = shell.import("lab.vpnconnect", &file().to_string()).editor.expect("no sheet");

    assert_eq!((editor.title.as_str(), editor.error.clone()), ("New Profile", None));
    let notice = "Filled in from lab.vpnconnect, which trusts 1 certificate. Check the gateway and the certificate before you save.";
    assert_eq!(editor.notice.as_deref(), Some(notice));
    // Os certificados e as redes ficam no Advanced: fechado, a pessoa salvaria sem os ver.
    assert!(editor.advanced);
    let d = &editor.draft;
    assert_eq!((d.engine, d.name.as_str(), d.host.as_str(), d.port.as_str()), (Engine::Checkpoint, "Lab", "ras.lab.example", "4433"));
    assert_eq!((&d.auth_type, d.login_option.as_str(), d.username.as_str(), d.auto_trust), (&AuthType::Password, "vpn_Lab", "", false));
    assert_eq!((d.dns_domains.as_str(), d.networks.as_str(), &d.added_certs), ("lab.example, intra.local", "10.0.0.0/8", &vec![DIGEST.to_string()]));
    assert!(shell.saved().is_empty());

    shell.facade.save_profile(editor.id, ProfileDraft { username: "alex".into(), ..editor.draft }, "".into());
    assert_eq!(shell.next().editor, None);
    let p = &shell.saved()[0];
    assert_eq!((p.engine, &p.auth_type, p.username.as_deref(), p.port), (Engine::Checkpoint, &AuthType::Password, Some("alex"), 4433));
    assert_eq!((p.realm.as_deref(), &p.trusted_certs, p.ignore_cert_errors), (Some("vpn_Lab"), &vec![DIGEST.to_string()], false));
}

#[test]
fn importing_a_fortinet_profile_keeps_what_differs_from_a_new_one() {
    let shell = Shell::open(&[]);
    shell.next();
    let mut file = file();
    for (key, value) in [("engine", json!("fortinet")), ("auth", json!("password")), ("otp_required", json!(true)), ("realm", Value::Null),
                         ("dns_domains", json!([])), ("routes", json!([])), ("trusted_certs", json!([]))] {
        file["profile"][key] = value;
    }
    let editor = shell.import("lab.vpnconnect", &file.to_string()).editor.unwrap();
    assert_eq!(editor.notice.as_deref(), Some("Filled in from lab.vpnconnect. Check the gateway before you save."));
    assert!(!editor.advanced, "nothing in it to check");
    shell.facade.save_profile(editor.id, editor.draft, "".into());
    shell.next();
    assert!(shell.saved()[0].otp_required);
}

#[test]
fn importing_with_new_profile_open_replaces_what_was_typed() {
    let shell = Shell::open(&[]);
    shell.next();
    let open = shell.create();
    let import = open.import.expect("no Import in New Profile");
    assert_eq!((import.label.as_str(), import.enabled, import.command), ("Import…", true, Command::ImportProfile));

    // A casca troca o que está digitado pelo `draft` quando o `fills` sobe, inclusive no mesmo arquivo de novo.
    let first = shell.import("lab.vpnconnect", &file().to_string()).editor.unwrap();
    let again = shell.import("lab.vpnconnect", &file().to_string()).editor.unwrap();
    assert_eq!((first.id, again.id), (open.id, open.id));
    assert!(open.fills < first.fills && first.fills < again.fills);
    assert_eq!(again.draft, ProfileDraft { fills: again.fills, ..first.draft });
}

#[test]
fn a_file_that_cannot_be_imported_says_why_in_the_sheet_and_keeps_what_was_typed() {
    let shell = Shell::open(&[]);
    shell.next();
    let editor = shell.import("notes.txt", "hello").editor.expect("no sheet");
    let reason = |e: &ProfileEditor| e.error.clone().expect("no error").reason;
    assert_eq!(reason(&editor), "Couldn’t import “notes.txt”. It is not a VPN Connect Profile file or an .ovpn file.");
    assert_eq!((editor.fills, editor.notice.clone(), &editor.draft.name), (0, None, &"".to_string()));

    // O mesmo motivo de novo também é anunciado.
    let again = shell.import("notes.txt", "hello").editor.unwrap();
    assert!(again.error.as_ref().unwrap().attempt > editor.error.unwrap().attempt);

    // O que serve tira o erro de antes.
    let filled = shell.import("lab.vpnconnect", &file().to_string()).editor.unwrap();
    assert_eq!((filled.error, filled.draft.name.as_str()), (None, "Lab"));

    shell.facade.import_profile(shell.dir.join("gone.vpnconnect").to_str().unwrap().into());
    let editor = shell.next().editor.unwrap();
    assert!(reason(&editor).starts_with("Couldn’t import “gone.vpnconnect”. "), "{:?}", editor.error);
    assert_eq!(editor.fills, filled.fills);
}

#[test]
fn a_name_already_in_use_is_refused_on_the_save_and_the_profile_stays() {
    let shell = Shell::open(&[VpnProfile { name: "Lab".into(), ..profile("lab") }]);
    shell.next();
    let editor = shell.import("lab.vpnconnect", &file().to_string()).editor.unwrap();
    shell.facade.save_profile(editor.id, editor.draft, "".into());
    let editor = shell.next().editor.expect("the sheet closed");
    assert_eq!(editor.error.unwrap().reason, "Another Profile is already named “Lab”.");
    assert_eq!((shell.saved().len(), shell.saved()[0].id.as_str()), (1, "lab"));
}

#[test]
fn importing_never_touches_the_sheet_of_a_profile_that_exists() {
    let shell = Shell::open(&[profile("alpha")]);
    shell.next();
    let open = shell.edit("alpha");
    assert_eq!(open.import, None);
    let editor = shell.import("lab.vpnconnect", &file().to_string()).editor.unwrap();
    assert_eq!(editor, open);
}

/// A leitura pode demorar, num disco de rede, e o arquivo é da sheet em que foi escolhido.
#[test]
fn a_file_read_late_does_not_reopen_the_sheet_that_was_closed_nor_fill_another() {
    let shell = Shell::open(&[]);
    shell.next();
    let first = shell.create().id;
    shell.facade.close_editor(first);
    shell.next();
    let read = |into| {
        let result = crate::profile_file::parse(file().to_string().as_bytes()).map(Into::into);
        shell.facade.actions.send(Action::FileRead { into, file: "lab.vpnconnect".into(), result }).unwrap();
        shell.next()
    };
    assert_eq!(read(Some(first)).editor, None);
    let second = shell.create();
    assert_eq!(read(Some(first)).editor, Some(second));
}

#[test]
fn a_file_with_no_sheet_to_fill_is_not_dropped_in_silence() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    helper.wait_for("status");
    helper.emit(waiting_otp("alpha", "Code?"));
    shell.until("the code request", |s| s.request.is_some());
    assert_eq!(shell.import("lab.vpnconnect", &file().to_string()).editor, None);
    let alert = shell.alerts.recv_timeout(Duration::from_secs(5)).expect("no alert");
    assert_eq!((alert.title.as_str(), alert.message.as_str()), ("Couldn’t import “lab.vpnconnect”", "Close what is open in the window and import it again."));
}

#[test]
fn quitting_with_an_imported_profile_not_saved_asks_first() {
    let shell = Shell::open(&[]);
    shell.next();
    let editor = shell.import("lab.vpnconnect", &file().to_string()).editor.unwrap();
    assert!(quit_confirmation(editor.clone(), editor.draft.clone(), "".into()).is_some());
    let blank = ProfileDraft { name: "".into(), host: "".into(), ..acme() };
    assert!(quit_confirmation(editor, blank, "".into()).is_none());
}

#[test]
fn exporting_writes_the_profile_as_the_file_another_person_imports() {
    let shell = Shell::open(&[VpnProfile { username: Some("alex".into()), ignore_cert_errors: true, trusted_certs: vec![DIGEST.into()], ..profile("alpha") }]);
    let s = shell.next();
    let Command::ExportProfile { profile_id, file_name } = s.commands.export.command.clone() else { panic!("{:?}", s.commands.export) };
    assert_eq!(file_name, "alpha.vpnconnect");
    let path = shell.dir.join(&file_name);
    shell.facade.export_profile(profile_id, path.to_str().unwrap().into());

    let other = Shell::open(&[]);
    other.next();
    let text = std::iter::repeat_with(|| {
        std::thread::sleep(Duration::from_millis(10));
        std::fs::read_to_string(&path).unwrap_or_default()
    });
    let text = text.take(500).find(|t| !t.is_empty()).expect("nothing was exported");
    assert!(!text.contains("alex"), "{text}");
    let draft = other.import("alpha.vpnconnect", &text).editor.unwrap().draft;
    assert_eq!((draft.name.as_str(), draft.username.as_str(), draft.auto_trust, draft.added_certs), ("alpha", "", false, vec![DIGEST.to_string()]));
    assert!(shell.alerts.try_recv().is_err());
}

#[test]
fn an_export_that_fails_says_why() {
    let shell = Shell::open(&[profile("alpha")]);
    shell.next();
    let export = |id: &str, to: &str| {
        shell.facade.export_profile(id.into(), shell.dir.join(to).to_str().unwrap().into());
        shell.alerts.recv_timeout(Duration::from_secs(5)).expect("no alert")
    };
    let alert = export("alpha", "missing/alpha.vpnconnect");
    assert_eq!((alert.title.as_str(), alert.close.as_str()), ("Couldn’t export this Profile", "OK"));
    assert!(!alert.message.is_empty());
    // A CLI o excluiu com o seletor aberto.
    assert_eq!(export("gone", "gone.vpnconnect").message, "This Profile was removed.");
    assert!(!shell.dir.join("gone.vpnconnect").exists());
}

#[test]
fn the_suggested_file_name_is_one_every_system_accepts() {
    let cases = [
        ("Head Office", "Head Office.vpnconnect"),
        ("São Paulo / DR: \"A\"", "São Paulo - DR- -A-.vpnconnect"),
        ("..\\..\\x", "-..-x.vpnconnect"),
        (" . ", "Profile.vpnconnect"),
        ("a\u{202e}b", "a-b.vpnconnect"),
    ];
    for (name, expected) in cases {
        let shell = Shell::open(&[VpnProfile { name: name.into(), ..profile("alpha") }]);
        let Command::ExportProfile { file_name, .. } = shell.next().commands.export.command else { panic!() };
        assert_eq!(file_name, expected);
    }
    let shell = Shell::open(&[VpnProfile { name: "ã".repeat(300), ..profile("alpha") }]);
    let Command::ExportProfile { file_name, .. } = shell.next().commands.export.command else { panic!() };
    // O limite dos sistemas de arquivos é de 255 bytes.
    assert!(file_name.len() <= 255 && file_name.ends_with("ã.vpnconnect"), "{file_name}");
}

/// O Arquivo .ovpn na janela: o que veio dele é texto, e as chaves não saem do Rust.
mod ovpn {
    use data_encoding::BASE64;

    use super::*;

    const CA: &str = include_str!("../../../tests/ovpn/ca.crt");
    const CLIENT: &str = include_str!("../../../tests/ovpn/client.crt");
    /// A chave privada inventada: um DER que só tem a forma de uma.
    const KEY: [u8; 5] = [0x30, 0x03, 0x04, 0x01, 0x5a];

    /// Com certificado de cliente e senha; `extra` vai a partir da linha 4.
    fn office(extra: &str) -> String {
        let (key, line) = (BASE64.encode(&KEY), "0f".repeat(16));
        let control = format!("{line}\n").repeat(16);
        format!(
            "client\nremote vpn.example.com 1194 tcp\nauth-user-pass\n{extra}\n<ca>\n{CA}</ca>\n<cert>\n{CLIENT}</cert>\n\
             <key>\n-----BEGIN EC PRIVATE KEY-----\n{key}\n-----END EC PRIVATE KEY-----\n</key>\n\
             <tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\n{control}-----END OpenVPN Static key V1-----\n</tls-crypt>\n"
        )
    }

    fn certificate_only(extra: &str) -> String {
        office(extra).replace("auth-user-pass\n", "")
    }

    fn opened() -> Shell {
        let shell = Shell::open(&[]);
        shell.next();
        shell
    }

    fn item(shell: &Shell, name: &str) -> Option<Vec<u8>> {
        std::fs::read(shell.dir.join(name)).ok()
    }

    /// Salva e devolve o Profile criado.
    fn created(shell: &Shell, editor: &ProfileEditor, draft: ProfileDraft, password: &str) -> VpnProfile {
        shell.facade.save_profile(editor.id, draft, password.into());
        shell.until("the sheet to close", |s| s.editor.is_none());
        shell.saved().remove(0)
    }

    #[test]
    fn importing_shows_what_came_from_the_file_as_text_and_saves_with_the_keys_in_the_vault() {
        let shell = opened();
        let s = shell.import("head-office.ovpn", &office("persist-tun\npersist-key\nresolv-retry infinite"));
        let editor = s.editor.clone().expect("no sheet");

        assert_eq!((editor.title.as_str(), editor.error.clone(), editor.advanced), ("New Profile", None, false));
        assert_eq!(editor.notice.as_deref(), Some("Filled in from head-office.ovpn. Check the gateway and the certificate authority before you save."));
        let text = |label: &str, value: &str, help: Option<&str>| FixedField { label: label.into(), value: value.into(), help: help.map(Into::into) };
        assert_eq!(editor.from_file, Some(FromFile {
            gateway: text("Gateway", "vpn.example.com:1194 · TCP", None),
            authority: text("Authority", "Example VPN CA", Some("Valid until Mar 30, 2035. Only a gateway with a certificate from it is accepted.")),
            sign_in: text("Sign-in", "Client certificate and password", None),
            scripts: None,
            unused: Some("Not used from this file, with no effect on the connection: persist-tun, persist-key, resolv-retry.".into()),
            has_password: false,
        }));
        let form = profile_form(editor.clone(), editor.draft.clone());
        assert_eq!((form.engine, form.file_prompt), (EngineField::Fixed { text: "OpenVPN".into() }, None));
        assert_eq!((form.username.unwrap().label, form.password.unwrap().label, form.otp), ("User name".into(), "Password".into(), None));
        assert_eq!(form.advanced, "Advanced: DNS, networks");
        assert_eq!(editor.draft.name, "head-office");

        // Nada é gravado antes do Save, e as chaves não passam pelo snapshot, em forma nenhuma.
        assert_eq!((shell.saved(), shell.secrets()), (vec![], 0));
        let shown = format!("{s:?}");
        for secret in [BASE64.encode(&KEY), "0f0f0f".into(), format!("{KEY:?}"), "15, 15, 15".into()] {
            assert!(!shown.contains(&secret), "{secret} is in the snapshot");
        }

        let p = created(&shell, &editor, ProfileDraft { name: "Office".into(), username: "alex".into(), ..editor.draft.clone() }, "s3cret");
        assert_eq!((p.name.as_str(), p.engine, p.host.as_str(), p.port, p.username.as_deref()), ("Office", Engine::Openvpn, "vpn.example.com", 1194, Some("alex")));
        assert_eq!(p.openvpn.as_ref().unwrap().remotes.len(), 1);
        assert_eq!(item(&shell, &format!("vpn-{}", p.id)), Some(b"s3cret".to_vec()));
        assert_eq!(item(&shell, &format!("vpn-{}-key", p.id)), Some(KEY.to_vec()));
        assert_eq!(item(&shell, &format!("vpn-{}-control-key", p.id)), Some(vec![0x0f; 256]));
        assert_eq!(shell.shown.borrow().as_ref().unwrap().selected_id.as_deref(), Some(p.id.as_str()));
    }

    #[test]
    fn openvpn_without_a_file_asks_for_one_in_the_place_of_the_fields() {
        let shell = opened();
        let editor = shell.create();
        let draft = change_engine(editor.draft.clone(), Engine::Openvpn);
        let form = profile_form(editor.clone(), draft.clone());
        let prompt = form.file_prompt.expect("no prompt");
        assert_eq!(prompt.title, "An OpenVPN Profile comes from a file");
        assert_eq!(prompt.text, "Choose the .ovpn file your VPN administrator gave you. It brings the gateway, the certificates and the keys.");
        assert_eq!((prompt.button.label.as_str(), prompt.button.enabled, prompt.button.command), ("Choose File…", true, Command::ImportProfile));
        // Ainda é uma escolha: a pessoa pode voltar a outro Engine, e nos outros não há o que pedir.
        assert!(matches!(form.engine, EngineField::Choice { .. }));
        assert_eq!(profile_form(editor.clone(), change_engine(draft, Engine::Checkpoint)).file_prompt, None);
        assert_eq!(profile_form(editor.clone(), editor.draft).file_prompt, None);
    }

    #[test]
    fn the_file_types_offered_are_both_on_import_and_only_ours_on_export() {
        let extensions: Vec<_> = crate::profile_file::import_file_types().into_iter().map(|t| t.extension).collect();
        assert_eq!(extensions, ["vpnconnect", "ovpn"]);
        assert_eq!(crate::profile_file::profile_file_type().extension, "vpnconnect");
    }

    #[test]
    fn a_file_that_asks_for_scripts_warns_and_several_gateways_show_their_order() {
        let shell = opened();
        let content = office("remote vpn2.example.com 443 udp\nup /bin/x\ndown /bin/y").replace("client\n", "client\nsetenv FRIENDLY_NAME \"Head Office\"\n");
        let editor = shell.import("warehouse.ovpn", &content).editor.unwrap();
        let file = editor.from_file.unwrap();
        assert_eq!(file.scripts, Some(ScriptNotice {
            title: "This file asks to run scripts, and VPN Connect never runs them".into(),
            text: "Skipped: up, down. If this VPN depends on them, something may not work after you connect.".into(),
        }));
        assert_eq!(file.unused, None);
        assert_eq!((file.gateway.label.as_str(), file.gateway.value.as_str()), ("Gateways", "vpn.example.com:1194 · TCP\nvpn2.example.com:443 · UDP"));
        assert_eq!(file.gateway.help.as_deref(), Some("Tried in this order."));
        assert_eq!(editor.draft.name, "Head Office");

        let random = shell.import("warehouse.ovpn", &content.replace("client\n", "client\nremote-random\n")).editor.unwrap();
        assert_eq!(random.from_file.unwrap().gateway.help.as_deref(), Some("Tried in random order."));
    }

    #[test]
    fn a_file_without_a_password_login_asks_for_neither_user_name_nor_password() {
        let shell = opened();
        let editor = shell.import("lab.ovpn", &certificate_only("")).editor.unwrap();
        let form = profile_form(editor.clone(), editor.draft.clone());
        assert_eq!((form.username, form.password, form.otp), (None, None, None));
        assert_eq!(editor.from_file.as_ref().unwrap().sign_in.value, "Client certificate");
        let p = created(&shell, &editor, editor.draft.clone(), "typed before");
        assert_eq!((p.auth_type, p.username), (AuthType::Certificate, None));
        // As duas chaves, e nenhuma senha.
        assert_eq!((shell.secrets(), item(&shell, &format!("vpn-{}", p.id))), (2, None));
    }

    #[test]
    fn a_code_that_goes_with_the_password_is_part_of_the_sign_in() {
        let shell = opened();
        let editor = shell.import("lab.ovpn", &office("static-challenge \"Enter the code\" 1")).editor.unwrap();
        assert_eq!(editor.from_file.as_ref().unwrap().sign_in.value, "Client certificate and password + OTP");
        assert!(created(&shell, &editor, editor.draft.clone(), "").otp_required);
    }

    #[test]
    fn a_refused_file_says_the_option_and_the_line_and_leaves_the_sheet_as_it_was() {
        let shell = opened();
        let open = shell.create();
        let refused = shell.import("lab.ovpn", &office("dev tap")).editor.unwrap();
        assert_eq!(refused.error.as_ref().unwrap().reason, "Couldn’t import “lab.ovpn”. Line 4 has “dev tap”, which VPN Connect does not support.");
        assert_eq!(ProfileEditor { error: None, ..refused }, open);

        // Nem o que outro arquivo já tinha preenchido muda.
        let filled = shell.import("head-office.ovpn", &office("")).editor.unwrap();
        let refused = shell.import("lab.ovpn", &office("dev tap")).editor.unwrap();
        assert!(refused.error.is_some());
        assert_eq!(ProfileEditor { error: None, ..refused }, filled);
        let p = created(&shell, &filled, filled.draft.clone(), "");
        assert_eq!((p.name.as_str(), shell.secrets()), ("head-office", 2));

        // A palavra que pode ser a senha não aparece na tela.
        let s = shell.import("login.ovpn", "client\nremote vpn.example.com\nauth-user-pass\nhunter2\n");
        assert!(s.editor.as_ref().unwrap().error.as_ref().unwrap().reason.contains("Line 4") && !format!("{s:?}").contains("hunter2"));
    }

    #[test]
    fn cancelling_or_importing_another_file_leaves_nothing_of_the_first() {
        let shell = opened();
        let editor = shell.import("head-office.ovpn", &office("")).editor.unwrap();
        shell.facade.close_editor(editor.id);
        assert_eq!(shell.next().editor, None);
        assert_eq!((shell.saved(), shell.secrets()), (vec![], 0));

        shell.import("head-office.ovpn", &office(""));
        let other = shell.import("lab.vpnconnect", &file().to_string()).editor.unwrap();
        assert_eq!(other.from_file, None);
        let p = created(&shell, &other, other.draft.clone(), "");
        assert_eq!((p.engine, p.openvpn, shell.secrets()), (Engine::Checkpoint, None, 0));
    }

    /// A leitura pode demorar: o clique em Save ainda na sheet do primeiro arquivo chega com o segundo já nela.
    #[test]
    fn a_save_of_what_another_file_already_replaced_is_ignored() {
        let shell = opened();
        let first = shell.import("a.ovpn", &office("")).editor.unwrap();
        let second = shell.import("b.ovpn", &office("remote other.example.com 1194 tcp\nup /bin/x")).editor.unwrap();
        shell.facade.save_profile(first.id, first.draft, "s3cret".into());
        assert_eq!(shell.next().editor, Some(second.clone()));
        assert_eq!((shell.saved(), shell.secrets()), (vec![], 0));

        let p = created(&shell, &second, second.draft.clone(), "");
        assert_eq!((p.name.as_str(), p.openvpn.unwrap().remotes.len()), ("b", 2));
    }

    /// Com a senha embutida, ela só vale para o usuário que veio com ela.
    #[test]
    fn the_password_in_the_file_is_saved_only_with_its_user_name() {
        let content = office("").replace("auth-user-pass\n", "<auth-user-pass>\njohn\nhunter2\n</auth-user-pass>\n");
        for (username, typed, saved, hint) in [
            ("john", "", Some("hunter2"), "Leave empty to use the one in the file"),
            ("john", "mine", Some("mine"), "Leave empty to use the one in the file"),
            ("alex", "", None, per_system("Stored in the Keychain", "Stored in Windows Credential Manager")),
            ("alex", "mine", Some("mine"), per_system("Stored in the Keychain", "Stored in Windows Credential Manager")),
        ] {
            let shell = opened();
            let s = shell.import("lab.ovpn", &content);
            assert!(!format!("{s:?}").contains("hunter2"));
            let editor = s.editor.unwrap();
            assert_eq!(editor.draft.username, "john");
            let draft = ProfileDraft { username: username.into(), ..editor.draft.clone() };
            assert_eq!(profile_form(editor.clone(), draft.clone()).password.unwrap().placeholder, hint);
            let p = created(&shell, &editor, draft, typed);
            assert_eq!(shell.password(&p.id).as_deref(), saved, "{username}, {typed:?}");
        }
    }

    #[test]
    fn a_key_the_vault_refuses_leaves_neither_profile_nor_secret() {
        let dir = home(&[]);
        let files = file_keychain(&dir);
        let set = files.set;
        let refuses = move |id: &str, item: Item, secret: &[u8]| if item == Item::ControlKey { Err("denied".into()) } else { set(id, item, secret) };
        let shell = Shell::open_with_keychain(dir, Keychain { set: Box::new(refuses), ..files });
        shell.next();
        let editor = shell.import("lab.ovpn", &office("")).editor.unwrap();
        shell.facade.save_profile(editor.id, editor.draft, "s3cret".into());
        let s = shell.until("the reason", |s| s.editor.as_ref().is_some_and(|e| e.error.is_some()));
        assert_eq!(s.editor.unwrap().error.unwrap().reason, "denied");
        assert_eq!((shell.saved(), shell.secrets()), (vec![], 0));
    }

    #[test]
    fn a_name_in_use_is_refused_before_anything_reaches_the_vault() {
        let shell = Shell::open(&[profile("lab")]);
        shell.next();
        let editor = shell.import("lab.ovpn", &office("")).editor.unwrap();
        shell.facade.save_profile(editor.id, editor.draft, "s3cret".into());
        assert_eq!(shell.next().editor.unwrap().error.unwrap().reason, "Another Profile is already named “lab”.");
        assert_eq!((shell.saved().len(), shell.secrets()), (1, 0));
    }

    #[test]
    fn editing_shows_where_the_gateway_came_from_and_the_panel_the_authority() {
        let shell = opened();
        let editor = shell.import("office.ovpn", &office("persist-tun\nup /bin/x")).editor.unwrap();
        let p = created(&shell, &editor, ProfileDraft { username: "alex".into(), ..editor.draft.clone() }, "");

        let Panel::Profile { section, .. } = shell.shown.borrow().as_ref().unwrap().panel.clone() else { panic!("no Profile") };
        let value = |label: &str| section.fields.iter().find(|f| f.label == label).unwrap().value.clone();
        assert_eq!((value("Gateway"), value("Engine")), ("vpn.example.com:1194 · TCP".into(), "OpenVPN".into()));
        assert_eq!(value("Sign-in"), "Client certificate and password · alex");
        assert_eq!(value("Certificate"), "Example VPN CA, until Mar 30, 2035");

        let editor = shell.edit(&p.id);
        let form = profile_form(editor.clone(), editor.draft.clone());
        assert_eq!((form.engine, form.file_prompt), (EngineField::Fixed { text: "OpenVPN · fixed after creation".into() }, None));
        assert_eq!((form.advanced.as_str(), form.password.unwrap().placeholder.as_str()), ("Advanced: DNS, networks", "Leave empty to keep the current one"));
        let file = editor.from_file.clone().expect("the file is not shown");
        assert_eq!(file.gateway.value, "vpn.example.com:1194 · TCP");
        assert_eq!(file.gateway.help.as_deref(), Some("The gateway and the keys come from the .ovpn file. If you get a new file, import it as a new Profile."));
        assert_eq!((file.authority.value.as_str(), file.authority.help.as_deref()), ("Example VPN CA", Some("Valid until Mar 30, 2035")));
        // O que o arquivo pedia além disso já foi dito na importação.
        assert_eq!((file.scripts, file.unused), (None, None));

        // Uma senha nova não mexe nas chaves.
        shell.facade.save_profile(editor.id, editor.draft, "new".into());
        shell.until("the sheet to close", |s| s.editor.is_none());
        assert_eq!((shell.password(&p.id).as_deref(), shell.secrets()), (Some("new"), 3));
        assert_eq!(shell.saved(), [p]);
    }

    #[test]
    fn several_authorities_say_each_validity_and_the_panel_counts_a_long_list_of_gateways() {
        const EXPIRED: &str = include_str!("../../../tests/ovpn/expired-ca.crt");
        let shell = opened();
        let remotes: String = (2..=9).map(|i| format!("remote vpn{i}.example.com\n")).collect();
        let content = office(&remotes).replace(CA, &format!("{CA}{EXPIRED}"));
        let editor = shell.import("lab.ovpn", &content).editor.unwrap();
        let file = editor.from_file.as_ref().unwrap();
        assert_eq!((file.authority.label.as_str(), file.authority.value.as_str()), ("Authorities", "Example VPN CA, until Mar 30, 2035\nOld Example CA, expired on Feb 1, 2020"));
        assert_eq!(file.authority.help.as_deref(), Some("Only a gateway with a certificate from one of them is accepted."));
        // A sheet mostra todos, que é onde se conferem.
        assert_eq!(file.gateway.value.lines().count(), 9);
        let p = created(&shell, &editor, editor.draft.clone(), "");
        assert_eq!(field(p, "Gateway"), "vpn.example.com:1194 · TCP\nvpn2.example.com:1194 · UDP\nvpn3.example.com:1194 · UDP\nand 6 more");

        let editor = shell.import("old.ovpn", &office("").replace(CA, EXPIRED)).editor.unwrap();
        let help = editor.from_file.unwrap().authority.help;
        assert_eq!(help.as_deref(), Some("Expired on Feb 1, 2020. Only a gateway with a certificate from it is accepted."));
    }

    #[test]
    fn quitting_with_an_ovpn_file_not_saved_asks_first() {
        let shell = opened();
        let editor = shell.import("lab.ovpn", &office("")).editor.unwrap();
        assert!(quit_confirmation(editor.clone(), editor.draft, "".into()).is_some());
    }
}
