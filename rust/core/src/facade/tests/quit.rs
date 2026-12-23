//! O Quit: o que ele encerra, o que ele espera e até quando.

use super::editor::{acme, asked_to_delete, asked_to_save, asking_to_delete, deleting_alpha, slow_deletes, slow_writes};
use super::settings::{missing, open_on};
use super::*;

/// A pergunta antes de sair, com o que está digitado na sheet.
fn asked(editor: &ProfileEditor, draft: &ProfileDraft, password: &str) -> Option<Confirmation> {
    quit_confirmation(editor.clone(), draft.clone(), password.into())
}

#[test]
fn quitting_with_a_change_in_the_sheet_asks_first() {
    let shell = Shell::open(&[profile("alpha")]);
    shell.next();
    let editor = shell.edit("alpha");
    assert_eq!(asked(&editor, &editor.draft, ""), None);
    let renamed = ProfileDraft { name: "Acme".into(), ..editor.draft.clone() };
    let question = Confirmation {
        title: "Quit without saving this Profile?".into(),
        message: "Your changes to it are lost. You can’t undo this.".into(),
        cancel: "Keep Editing".into(),
        confirm: "Discard and Quit".into(),
    };
    assert_eq!(asked(&editor, &renamed, ""), Some(question));
    let trusting = ProfileDraft { auto_trust: !editor.draft.auto_trust, ..editor.draft.clone() };
    assert!(asked(&editor, &trusting, "").is_some());
    shell.facade.close_editor(editor.id);
    shell.until("the sheet to close", |s| s.editor.is_none());

    // Na criação, a sheet como abriu não tem nada a perder.
    let editor = shell.create();
    assert_eq!(asked(&editor, &editor.draft, ""), None);
    assert!(asked(&editor, &acme(), "").is_some());
}

#[test]
fn quitting_does_not_ask_about_text_that_the_save_would_write_the_same() {
    let alpha = VpnProfile {
        realm: Some("staff".into()),
        dns_match_domains: vec!["corp.example".into(), "lab.example".into()],
        tunnel_routes: vec!["10.0.0.0/8".into(), "192.0.2.7/32".into()],
        ..profile("alpha")
    };
    let shell = Shell::open(&[alpha]);
    shell.next();
    let editor = shell.edit("alpha");
    let spaced = ProfileDraft {
        name: " alpha ".into(),
        host: "alpha.example ".into(),
        // Sem porta, vale a do Engine, que é a salva.
        port: "  ".into(),
        username: "   ".into(),
        login_option: " staff".into(),
        dns_domains: "*.Corp.example\nlab.example, ".into(),
        networks: "10.1.2.3/8 192.0.2.7".into(),
        certificate: " \n".into(),
        ..editor.draft.clone()
    };
    assert_eq!(asked(&editor, &spaced, ""), None);
    // O que o Save recusaria é uma alteração: há texto a perder.
    let refused = [
        ProfileDraft { name: "  ".into(), ..editor.draft.clone() },
        ProfileDraft { port: "https".into(), ..editor.draft.clone() },
        ProfileDraft { dns_domains: "corp_bad".into(), ..editor.draft.clone() },
        ProfileDraft { networks: "lan".into(), ..editor.draft.clone() },
    ];
    for draft in refused {
        assert!(asked(&editor, &draft, "").is_some(), "{draft:?}");
    }
}

#[test]
fn quitting_does_not_ask_about_what_the_engine_never_saves() {
    let shell = Shell::open(&[]);
    shell.next();
    let editor = shell.create();
    let blank = ProfileDraft { name: " ".into(), host: "  ".into(), ..editor.draft.clone() };
    assert_eq!(asked(&editor, &blank, ""), None);
    // No Check Point pelo navegador o usuário não é salvo.
    let checkpoint = change_engine(editor.draft.clone(), Engine::Checkpoint);
    assert!(asked(&editor, &checkpoint, "").is_some());
    shell.facade.close_editor(editor.id);
    shell.until("the sheet to close", |s| s.editor.is_none());
    let cp = VpnProfile { engine: Engine::Checkpoint, port: 443, ..browser("alpha") };
    write(&shell.dir, &[cp]);
    let editor = shell.edit("alpha");
    let hidden = ProfileDraft { username: "j.doe".into(), otp_required: true, ..editor.draft.clone() };
    assert_eq!(asked(&editor, &hidden, ""), None);
}

#[test]
fn quitting_asks_about_the_trusted_certificates_only_when_they_change() {
    let alpha = VpnProfile { trusted_certs: vec!["9f".repeat(32), "aa".repeat(32)], ..profile("alpha") };
    let shell = Shell::open(&[alpha]);
    shell.next();
    let editor = shell.edit("alpha");
    let saved = editor.certificates.clone();
    let removed = remove_certificate(editor.draft.clone(), saved, "9f".repeat(32));
    assert!(asked(&editor, &removed, "").is_some());
    // Tirado e digitado de novo, com ou sem o Add: o Save grava os mesmos.
    let typed = ProfileDraft { certificate: "9F".repeat(32), ..removed.clone() };
    assert_eq!(asked(&editor, &typed, ""), None);
    assert_eq!(asked(&editor, &add_certificate(typed).draft, ""), None);
    for certificate in ["bb".repeat(32), "abc".into()] {
        let draft = ProfileDraft { certificate, ..editor.draft.clone() };
        assert!(asked(&editor, &draft, "").is_some(), "{draft:?}");
        assert!(asked(&editor, &add_certificate(draft).draft, "").is_some());
    }
}

#[test]
fn quitting_asks_about_a_typed_password_that_the_save_would_keep() {
    let dir = home(&[profile("alpha"), browser("mike")]);
    let shell = Shell::open_in(dir);
    shell.next();
    for id in ["alpha", "mike"] {
        let editor = shell.edit(id);
        // Os espaços de uma senha vão com ela; a digitada antes de trocar para o navegador não.
        let by_password = ProfileDraft { auth_type: AuthType::Password, ..editor.draft.clone() };
        assert!(asked(&editor, &by_password, " ").is_some(), "{id}");
        let by_browser = ProfileDraft { auth_type: AuthType::Saml, ..editor.draft.clone() };
        assert_eq!(asked(&editor, &by_browser, "s3cret") == None, id == "mike", "{id}");
        shell.facade.close_editor(editor.id);
        shell.until("the sheet to close", |s| s.editor.is_none());
    }
    let editor = shell.create();
    assert!(asked(&editor, &editor.draft, "s3cret").is_some());
}

#[test]
fn quitting_does_not_ask_while_the_quit_waits_for_the_sheet_anyway() {
    let dir = home(&[]);
    let (keychain, answer, asked_keychain) = slow_writes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = shell.create();
    shell.facade.save_profile(editor.id, acme(), "s3cret".into());
    asked_to_save(&asked_keychain);
    let saving = shell.until("the save", |s| s.editor.as_ref().is_some_and(|e| e.busy)).editor.unwrap();
    assert_eq!(asked(&saving, &acme(), "s3cret"), None);
    answer.send(true).unwrap();

    let (shell, editor, _answer, _asked) = deleting_alpha();
    let deleting = shell.reached("the deletion", |s| s.editor.as_ref().is_some_and(|e| e.busy)).editor.unwrap();
    assert_eq!(asked(&deleting, &ProfileDraft { name: "Acme".into(), ..editor.draft }, ""), None);
}

const DEADLINE: Duration = Duration::from_secs(10);

impl Shell {
    fn quit(&self) {
        assert!(self.facade.quit());
    }

    /// O app pode sair.
    fn leaves(&self) {
        self.quits.recv_timeout(Duration::from_secs(5)).expect("the app was not let go");
    }

    /// O Quit ainda espera: a resposta a esta ação vem depois de tudo o que já chegou.
    fn stays(&self) {
        while self.snapshots.try_recv().is_ok() {}
        self.facade.select_profile("nobody".into());
        self.next();
        assert!(self.quits.try_recv().is_err(), "the app was let go too soon");
    }

    /// Vence o prazo do Quit.
    fn expire_quit(&self) {
        let deadline = std::iter::from_fn(|| Some(self.timer())).find(|(wait, _)| *wait == DEADLINE);
        deadline.unwrap().1();
    }
}

#[test]
fn quit_without_a_session_leaves_at_once() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    shell.quit();
    shell.leaves();
    assert!(sent(&helper).is_empty(), "{:?}", sent(&helper));

    let shell = Shell::open(&[browser("alpha")]);
    shell.quit();
    shell.leaves();
}

#[test]
fn quit_ends_the_session_or_the_login_and_waits_for_the_helper_to_say_so() {
    let states = [connected("alpha"), connecting("alpha"), waiting_saml("alpha", "https://idp.example"), resuming("alpha"), connected("gone")];
    for state in states {
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], state);
        shell.until("the session", |s| s.menu.icon != MenuIcon::Off);
        shell.quit();
        helper.wait_for("disconnect");
        let s = shell.reached("the end to begin", |s| s.menu.state.starts_with("Disconnecting from"));
        assert!(!s.menu.disconnect.enabled);
        shell.stays();
        helper.emit(idle());
        shell.leaves();
        assert_eq!(sent(&helper), ["disconnect"]);
        assert!(shell.notified().is_empty());
    }
}

#[test]
fn quit_ends_a_session_the_app_has_not_heard_of_yet() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.quit();
    helper.wait_for("disconnect");
    helper.emit(idle());
    shell.leaves();
}

#[test]
fn quit_gives_up_on_a_login_that_waits_for_its_one_time_password() {
    let (shell, helper) = with_otp_profile(idle());
    shell.next();
    shell.connect("mike");
    let request = shell.until_request();
    shell.quit();
    shell.leaves();
    assert_eq!(shell.next().request, None);
    // Nem a resposta nem outro Connect valem mais.
    shell.facade.submit_code(request.id, "123456".into());
    shell.connect("alpha");
    shell.next();
    let s = shell.next();
    assert_eq!(s.menu.icon, MenuIcon::Off);
    assert!(sent(&helper).is_empty(), "{:?}", sent(&helper));
}

#[test]
fn quit_during_a_switch_ends_the_session_and_never_connects_the_target() {
    // A senha do destino ainda no Keychain: o Quit não espera por ela.
    let (shell, helper, _answer) = switching_with_a_slow_keychain();
    shell.quit();
    helper.wait_for("disconnect");
    helper.emit(idle());
    shell.leaves();
    assert_eq!(sent(&helper), ["disconnect"]);

    // A Sessão já terminando por causa da troca.
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("alpha"));
    shell.until_title("Connected");
    shell.connect("mike");
    helper.wait_for("disconnect");
    shell.quit();
    shell.stays();
    helper.emit(idle());
    shell.leaves();
    assert_eq!(sent(&helper), ["disconnect"]);
}

/// Um Helper sem Sessão que segura a resposta a um request `cmd`, o primeiro depois de armado, até o
/// envio no canal.
fn holding(dir: &Path, cmd: &'static str) -> (FakeHelper, Arc<Mutex<Option<Receiver<()>>>>) {
    let gate: Arc<Mutex<Option<Receiver<()>>>> = Arc::default();
    let held = gate.clone();
    let helper = FakeHelper::start(&dir.join("helper.sock"), idle(), move |r| {
        let wait = if r["cmd"] == cmd { held.lock().unwrap().take() } else { None };
        if let Some(wait) = wait {
            let _ = wait.recv();
        }
        match r["cmd"].as_str() {
            Some("connect") => vec![change_to(connecting("alpha")), response(json!({}))],
            Some("disconnect") => vec![change_to(idle()), response(json!({}))],
            _ => vec![current_state()],
        }
    });
    (helper, gate)
}

#[test]
fn a_connect_still_in_the_queue_when_quit_comes_never_reaches_the_helper() {
    let dir = home(&[browser("alpha"), browser("mike")]);
    let (helper, gate) = holding(&dir, "status");
    let shell = Shell::open_in(dir);
    shell.next();
    helper.wait_for("status");
    let editor = asking_to_delete(&shell, "mike");
    // A pergunta da exclusão ocupa a fila dos pedidos, e o connect fica atrás dela.
    let (release, held) = mpsc::channel();
    *gate.lock().unwrap() = Some(held);
    shell.facade.delete_profile(editor.id);
    wait_for_requests(&helper, "status", 2);
    shell.connect("alpha");
    shell.facade.select_profile("alpha".into());
    // As credenciais já foram lidas, e o connect está na fila.
    shell.until("the connect", |s| header(s).subtitle == "Signing in to alpha.example");
    shell.quit();
    shell.stays();
    release.send(()).unwrap();
    shell.leaves();
    assert!(sent(&helper).is_empty(), "{:?}", sent(&helper));
}

#[test]
fn a_connect_already_sent_when_quit_comes_is_disconnected() {
    let dir = home(&[browser("alpha")]);
    std::fs::write(dir.join("settings.json"), r#"{"dns_fallback": false}"#).unwrap();
    let (helper, gate) = holding(&dir, "connect");
    let (release, held) = mpsc::channel();
    *gate.lock().unwrap() = Some(held);
    let shell = Shell::open_in(dir);
    shell.next();
    shell.connect("alpha");
    helper.wait_for("connect");
    shell.quit();
    shell.stays();
    release.send(()).unwrap();
    shell.leaves();
    assert_eq!(sent(&helper), ["connect", "disconnect"]);
}

#[test]
fn quit_waits_for_a_profile_being_saved() {
    let dir = home(&[]);
    let (keychain, answer, asked) = slow_writes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = shell.create();
    shell.facade.save_profile(editor.id, acme(), "s3cret".into());
    asked_to_save(&asked);
    shell.quit();
    shell.stays();
    answer.send(true).unwrap();
    shell.leaves();
    let saved = shell.saved();
    assert_eq!((saved[0].name.as_str(), shell.password(&saved[0].id).as_deref()), ("Acme", Some("s3cret")));
}

#[test]
fn quit_waits_for_a_cancelled_save_to_put_the_old_password_back() {
    let dir = home(&[profile("alpha")]);
    std::fs::write(dir.join("vpn-alpha"), "old").unwrap();
    let (keychain, answer, asked) = slow_writes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = shell.edit("alpha");
    shell.facade.save_profile(editor.id, editor.draft, "new".into());
    asked_to_save(&asked);
    shell.facade.close_editor(editor.id);
    shell.until("the sheet to close", |s| s.editor.is_none());
    shell.quit();
    answer.send(true).unwrap();
    assert_eq!(asked_to_save(&asked), "old");
    shell.stays();
    answer.send(true).unwrap();
    shell.leaves();
    assert_eq!(shell.password("alpha").as_deref(), Some("old"));
}

#[test]
fn quit_waits_for_a_profile_being_deleted() {
    let (shell, _editor, answer, _asked) = deleting_alpha();
    shell.quit();
    shell.stays();
    answer.send(true).unwrap();
    shell.leaves();
    assert_eq!((shell.saved().len(), shell.password("alpha")), (1, None));
}

#[test]
fn a_deletion_still_asking_the_helper_ends_before_the_app_leaves() {
    let dir = home(&[profile("alpha")]);
    let (keychain, answer, asked) = slow_deletes(&dir);
    let _helper = FakeHelper::with_state(&dir.join("helper.sock"), idle());
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = asking_to_delete(&shell, "alpha");
    shell.facade.delete_profile(editor.id);
    shell.quit();
    asked_to_delete(&asked);
    shell.stays();
    answer.send(true).unwrap();
    shell.leaves();
    assert!(shell.saved().is_empty());
}

#[test]
fn a_mute_helper_or_keychain_does_not_hold_the_app_past_the_deadline() {
    // Aceita o disconnect e nunca diz que acabou.
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    shell.quit();
    helper.wait_for("disconnect");
    shell.stays();
    shell.expire_quit();
    shell.leaves();

    let dir = home(&[]);
    let (keychain, _answer, asked) = slow_writes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = shell.create();
    shell.facade.save_profile(editor.id, acme(), "s3cret".into());
    asked_to_save(&asked);
    shell.quit();
    shell.expire_quit();
    shell.leaves();
}

const STILL_UP: &str = "The VPN may still be connected";

#[test]
fn a_session_the_helper_keeps_does_not_hold_the_app_and_is_announced_before_it_leaves() {
    // Recusado; e aceito sem nunca acabar, até o `StillActive`.
    let (refusing, _helper) = with_refusing_helper(&[browser("alpha")], "alpha");
    let (endless, _other) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    for shell in [refusing, endless] {
        shell.until_title("Connected");
        shell.quit();
        // O primeiro disconnect e o do Quit esperam cada um o seu prazo, curto nos testes.
        shell.quits.recv_timeout(Duration::from_secs(20)).expect("the app was not let go");
        assert_eq!(shell.notified(), [STILL_UP]);
    }
}

#[test]
fn a_mute_helper_is_announced_only_with_a_session_known() {
    for (state, notices) in [(connected("alpha"), vec![STILL_UP]), (idle(), vec![])] {
        let dir = home(&[browser("alpha")]);
        // Conta o estado no canal e não responde a mais nada.
        let _helper = FakeHelper::start(&dir.join("helper.sock"), state.clone(), |_| vec![]);
        let shell = Shell::open_in(dir);
        shell.next();
        if state != idle() {
            shell.reached("the session", |s| s.menu.icon == MenuIcon::Connected);
        }
        shell.quit();
        shell.expire_quit();
        shell.leaves();
        assert_eq!(shell.notified(), notices);
    }
}

/// Um Quit que já perguntou ao Helper e espera o Keychain, com uma Sessão que outro cliente abriu
/// depois; e a resposta do Keychain.
fn session_opened_while_quit_waits() -> (Shell, FakeHelper, Sender<bool>) {
    let dir = home(&[browser("alpha")]);
    let (keychain, answer, asked) = slow_writes(&dir);
    let (helper, _gate) = holding(&dir, "none");
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = shell.create();
    shell.facade.save_profile(editor.id, acme(), "s3cret".into());
    asked_to_save(&asked);
    let before = helper.commands().iter().filter(|c| *c == "status").count();
    shell.quit();
    wait_for_requests(&helper, "status", before + 1);
    shell.stays();
    helper.emit(connected("alpha"));
    shell.until("the other session", |s| s.menu.icon == MenuIcon::Connected);
    (shell, helper, answer)
}

#[test]
fn a_session_opened_elsewhere_while_quit_waits_for_the_keychain_is_ended_too() {
    let (shell, helper, answer) = session_opened_while_quit_waits();
    answer.send(true).unwrap();
    shell.leaves();
    assert!(shell.notified().is_empty());
    assert_eq!(sent(&helper), ["disconnect"]);
}

#[test]
fn a_session_opened_elsewhere_is_announced_if_the_keychain_never_answers() {
    let (shell, _helper, _answer) = session_opened_while_quit_waits();
    shell.expire_quit();
    shell.leaves();
    assert_eq!(shell.notified(), [STILL_UP]);
}

#[test]
fn a_second_quit_asks_for_nothing_again() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    shell.quit();
    shell.quit();
    helper.wait_for("disconnect");
    shell.quit();
    helper.emit(idle());
    shell.leaves();
    shell.quit();
    shell.stays();
    shell.expire_quit();
    shell.stays();
    assert_eq!(sent(&helper), ["disconnect"]);
    shell.assert_no_timer();
}

#[test]
fn quit_does_not_wait_for_the_administrator_dialog() {
    let (shell, mac) = open_on(home(&[browser("alpha")]), missing());
    shell.facade.perform(Command::InstallHelper);
    shell.until("the install", |s| s.settings.helper.progress.is_some());
    shell.quit();
    shell.leaves();
    drop(mac);
}
