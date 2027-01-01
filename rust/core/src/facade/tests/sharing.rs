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
    assert_eq!(again.draft, first.draft);
}

#[test]
fn a_file_that_cannot_be_imported_says_why_in_the_sheet_and_keeps_what_was_typed() {
    let shell = Shell::open(&[]);
    shell.next();
    let editor = shell.import("notes.txt", "hello").editor.expect("no sheet");
    let reason = |e: &ProfileEditor| e.error.clone().expect("no error").reason;
    assert_eq!(reason(&editor), "Couldn’t import “notes.txt”. It is not a VPN Connect Profile file.");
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
        let result = crate::profile_file::parse(file().to_string().as_bytes());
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
