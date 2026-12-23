//! O Quit: o que ele encerra, o que ele espera e até quando.

use super::editor::{acme, asked_to_delete, asked_to_save, deleting_alpha, slow_writes};
use super::settings::{missing, open_on};
use super::*;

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
        shell.until("the session", |s| s.menu.tone != Tone::Off);
        shell.quit();
        helper.wait_for("disconnect");
        let s = shell.reached("the end to begin", |s| s.menu.state.starts_with("Disconnecting from"));
        assert!(!s.menu.disconnect.enabled);
        shell.stays();
        helper.emit(idle());
        shell.leaves();
        assert_eq!(sent(&helper), ["disconnect"]);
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
    assert_eq!(s.menu.tone, Tone::Off);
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

#[test]
fn a_quit_racing_the_connect_never_leaves_a_login_behind() {
    for i in 0..60 {
        let dir = home(&[browser("alpha")]);
        std::fs::write(dir.join("settings.json"), r#"{"dns_fallback": false}"#).unwrap();
        let helper = FakeHelper::start(&dir.join("helper.sock"), idle(), |r| match r["cmd"].as_str() {
            Some("connect") => vec![change_to(connecting("alpha")), response(json!({}))],
            Some("disconnect") => vec![change_to(idle()), response(json!({}))],
            _ => vec![current_state()],
        });
        let shell = Shell::open_in(dir);
        shell.next();
        shell.connect("alpha");
        // De nada a 1 ms, para o Quit cair dos dois lados do envio.
        std::thread::sleep(Duration::from_micros(i % 20 * 50));
        shell.quit();
        shell.leaves();
        let sent = sent(&helper);
        assert!(sent.is_empty() || sent == ["connect", "disconnect"], "{sent:?}");
    }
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
    let (keychain, answer, asked) = super::editor::slow_deletes(&dir);
    let _helper = FakeHelper::with_state(&dir.join("helper.sock"), idle());
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = super::editor::asking_to_delete(&shell, "alpha");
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

#[test]
fn a_refused_disconnect_does_not_hold_the_app() {
    let (shell, _helper) = with_refusing_helper(&[browser("alpha")], "alpha");
    shell.until_title("Connected");
    shell.quit();
    shell.leaves();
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
