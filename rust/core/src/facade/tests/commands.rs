//! Os comandos dos menus do app e o menu de contexto das linhas.

use super::editor::{asked_to_delete, slow_deletes};
use super::*;

/// Rótulo e se vale, na ordem do menu File, e depois o Show Log.
fn app(s: &Snapshot) -> [(&str, bool); 8] {
    let c = &s.commands;
    [&c.new_profile, &c.import_profile, &c.connect, &c.disconnect, &c.edit, &c.export, &c.delete, &c.show_log].map(|b| (b.label.as_str(), b.enabled))
}

/// O que se pode acionar: New, Import, Connect, Disconnect, Edit, Export e Delete.
fn enabled(s: &Snapshot) -> [bool; 7] {
    let c = &s.commands;
    [&c.new_profile, &c.import_profile, &c.connect, &c.disconnect, &c.edit, &c.export, &c.delete].map(|b| b.enabled)
}

#[test]
fn the_app_commands_act_on_the_selected_profile() {
    let shell = Shell::open(&[browser("alpha"), browser("mike")]);
    let s = shell.next();
    let expected = [
        ("New Profile", true), ("Import Profile…", true), ("Connect", true), ("Disconnect", false),
        ("Edit Profile…", true), ("Export Profile…", true), ("Delete Profile…", true), ("Show Log", true),
    ];
    assert_eq!(app(&s), expected);
    assert_eq!(s.commands.import_profile.command, Command::ImportProfile);
    assert_eq!(s.commands.show_log.command, Command::ShowLog);
    let s = select(&shell, "mike");
    assert_eq!(s.commands.connect.command, Command::Connect { profile_id: "mike".into() });
    assert_eq!(s.commands.edit.command, Command::EditProfile { profile_id: "mike".into(), focus_networks: false });
    assert_eq!(s.commands.export.command, Command::ExportProfile { profile_id: "mike".into(), file_name: "mike.vpnconnect".into() });
}

#[test]
fn without_a_profile_only_new_import_and_show_log_apply() {
    let shell = Shell::open(&[]);
    let s = shell.next();
    assert_eq!((enabled(&s), s.commands.show_log.enabled), ([true, true, false, false, false, false, false], true));
}

#[test]
fn the_session_decides_what_applies_to_the_selected_profile() {
    let (shell, _helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("alpha"));
    // O dono da Sessão não conecta de novo nem pode ser excluído, mas pode ser enviado a alguém.
    let s = shell.until_title("Connected");
    assert_eq!(enabled(&s), [true, true, false, true, true, true, false]);
    // O Disconnect é o da Sessão, esteja quem estiver selecionado.
    let s = select(&shell, "mike");
    assert_eq!(enabled(&s), [true; 7]);
    assert_eq!(s.commands.disconnect.command, Command::Disconnect);
}

#[test]
fn a_sheet_or_a_request_leaves_only_disconnect() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("alpha"));
    shell.until_title("Connected");
    select(&shell, "mike");
    shell.facade.perform(Command::NewProfile);
    let s = shell.next();
    assert_eq!(enabled(&s), [false, false, false, true, false, false, false]);
    shell.facade.close_editor(s.editor.unwrap().id);
    shell.next();
    helper.emit(waiting_otp("alpha", "Code?"));
    let s = shell.until("the code request", |s| s.request.is_some());
    assert_eq!(enabled(&s), [false, false, false, true, false, false, false]);
}

fn row<'a>(s: &'a Snapshot, id: &str) -> &'a RowMenu {
    &s.profiles.iter().find(|p| p.id == id).unwrap_or_else(|| panic!("no row {id}")).menu
}

/// Os itens do menu de contexto da linha, com o que vale.
fn items<'a>(s: &'a Snapshot, id: &str) -> [(&'a str, bool); 4] {
    let m = row(s, id);
    [&m.session, &m.edit, &m.export, &m.delete].map(|b| (b.label.as_str(), b.enabled))
}

#[test]
fn the_menu_of_a_row_acts_on_its_profile_and_not_on_the_selected_one() {
    let shell = Shell::open(&[browser("alpha"), browser("mike")]);
    let s = shell.next();
    let mike = || "mike".to_string();
    assert_eq!(s.selected_id.as_deref(), Some("alpha"));
    assert_eq!(items(&s, "mike"), [("Connect", true), ("Edit…", true), ("Export…", true), ("Delete…", true)]);
    let m = row(&s, "mike");
    assert_eq!(m.session.command, Command::Connect { profile_id: mike() });
    assert_eq!(m.edit.command, Command::EditProfile { profile_id: mike(), focus_networks: false });
    assert_eq!(m.export.command, Command::ExportProfile { profile_id: mike(), file_name: "mike.vpnconnect".into() });
    assert_eq!(m.delete.command, Command::DeleteProfile { profile_id: mike() });
}

#[test]
fn the_menu_of_a_row_offers_the_button_of_its_panel() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], idle());
    shell.next();
    helper.wait_for("status");
    let cancel = Command::CancelConnect { profile_id: "alpha".into() };
    let connect = Command::Connect { profile_id: "alpha".into() };
    let cases = [
        (connecting("alpha"), "Connecting…", ("Disconnect", true), &cancel, false),
        (failed("Wrong password"), "Couldn’t connect", ("Connect", true), &connect, true),
        (waiting_saml("alpha", "https://idp.example"), "Waiting for sign-in", ("Disconnect", true), &cancel, false),
        (connected("alpha"), "Connected", ("Disconnect", true), &Command::Disconnect, false),
        (resuming("alpha"), "Reconnecting…", ("Disconnect", true), &Command::Disconnect, false),
    ];
    for (state, title, first, command, deletable) in cases {
        helper.emit(state);
        let s = shell.until_title(title);
        assert_eq!(items(&s, "alpha"), [first, ("Edit…", true), ("Export…", true), ("Delete…", deletable)], "{title}");
        assert_eq!(&row(&s, "alpha").session.command, command, "{title}");
        // O outro Profile segue conectável, e a troca é do Rust.
        assert_eq!(items(&s, "mike"), [("Connect", true), ("Edit…", true), ("Export…", true), ("Delete…", true)], "{title}");
    }

    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    shell.facade.perform(Command::Disconnect);
    let s = shell.until_title("Disconnecting…");
    assert_eq!(items(&s, "alpha")[0], ("Disconnect", false));
}

#[test]
fn without_a_usable_helper_no_menu_connects() {
    let (shell, _mac) = super::settings::open_on(home(&[browser("alpha")]), super::settings::missing());
    let s = shell.shown.borrow().clone().unwrap();
    assert_eq!((s.commands.connect.enabled, items(&s, "alpha")[0]), (false, ("Connect", false)));
}

/// A sheet com a confirmação que o comando de exclusão abre.
fn delete(shell: &Shell, id: &str) -> Snapshot {
    shell.facade.perform(Command::DeleteProfile { profile_id: id.into() });
    shell.next()
}

#[test]
fn delete_from_a_menu_asks_first_and_cancel_leaves_no_sheet_behind() {
    let shell = Shell::open(&[profile("alpha"), profile("mike")]);
    std::fs::write(shell.dir.join("vpn-mike"), "old").unwrap();
    shell.next();
    let s = delete(&shell, "mike");
    let editor = s.editor.expect("no sheet");
    assert_eq!((editor.draft.name.as_str(), editor.delete_confirmation.map(|c| c.title)), ("mike", Some("Delete “mike”?".into())));
    // A seleção não muda: o menu de uma linha age sem selecioná-la.
    assert_eq!(s.selected_id.as_deref(), Some("alpha"));
    shell.facade.cancel_delete_profile(editor.id);
    assert_eq!(shell.next().editor, None);
    assert_eq!((shell.saved().len(), shell.password("mike").as_deref()), (2, Some("old")));

    let editor = delete(&shell, "mike").editor.unwrap();
    shell.facade.delete_profile(editor.id);
    let s = shell.until("the deletion", |s| s.editor.is_none());
    assert_eq!((names(&s), shell.password("mike")), (vec!["alpha"], None));
}

#[test]
fn delete_from_a_menu_does_nothing_on_the_profile_in_use_under_a_sheet_or_on_a_profile_that_is_gone() {
    let (shell, _helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("alpha"));
    shell.until_title("Connected");
    assert_eq!(delete(&shell, "alpha").editor, None);
    assert_eq!(delete(&shell, "gone").editor, None);
    shell.facade.perform(Command::NewProfile);
    let open = shell.next().editor.unwrap();
    let editor = delete(&shell, "mike").editor.unwrap();
    assert_eq!((editor.id, editor.delete_confirmation), (open.id, None));
}

#[test]
fn a_delete_asked_again_from_that_sheet_keeps_it_on_cancel() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    helper.wait_for("status");
    let editor = delete(&shell, "alpha").editor.unwrap();
    // O Profile entra em uso: a confirmação fecha e a sheet fica, para a pessoa usar.
    helper.emit(connected("alpha"));
    shell.until("in use", |s| s.editor.as_ref().is_some_and(|e| e.delete_confirmation.is_none()));
    helper.emit(idle());
    shell.until("free", |s| s.editor.as_ref().is_some_and(|e| e.notice.is_none()));
    shell.facade.ask_delete_profile(editor.id);
    shell.until("the confirmation", |s| s.editor.as_ref().is_some_and(|e| e.delete_confirmation.is_some()));
    shell.facade.cancel_delete_profile(editor.id);
    assert_eq!(shell.next().editor.map(|e| e.id), Some(editor.id));
}

#[test]
fn a_keychain_that_refuses_a_delete_from_a_menu_says_why_and_keeps_the_profile() {
    let dir = home(&[profile("alpha")]);
    std::fs::write(dir.join("vpn-alpha"), "old").unwrap();
    let (keychain, answer, asked) = slow_deletes(&dir);
    let shell = Shell::open_with_keychain(dir, keychain);
    shell.next();
    let editor = delete(&shell, "alpha").editor.unwrap();
    shell.facade.delete_profile(editor.id);
    assert_eq!(asked_to_delete(&asked), "alpha");
    answer.send(false).unwrap();
    let s = shell.until("the reason", |s| s.editor.as_ref().is_some_and(|e| e.error.is_some()));
    let sheet = s.editor.unwrap();
    let reason = sheet.error.map(|e| e.reason);
    assert_eq!((reason.as_deref(), sheet.busy, sheet.delete_confirmation), (Some("Failed to delete password from Keychain: denied"), false, None));
    assert_eq!((shell.saved().len(), shell.password("alpha").as_deref()), (1, Some("old")));
}

#[test]
fn the_menu_texts_that_do_not_wait_for_a_snapshot() {
    let texts = app_menu_texts();
    let labels = [&texts.close_window, &texts.show_sidebar, &texts.hide_sidebar, &texts.help, &texts.more];
    assert_eq!(labels, ["Close Window", "Show Sidebar", "Hide Sidebar", "VPN Connect Help", "More"]);
    assert_eq!(texts.help_url, "https://github.com/walcew/vpnconnect#readme");
    assert!(is_web_url(&texts.help_url));
}

/// Um Profile OpenVPN não tem Arquivo de Profile.
#[test]
fn an_openvpn_profile_does_not_offer_the_export() {
    let openvpn = VpnProfile { engine: Engine::Openvpn, openvpn: Some(Default::default()), ..profile("alpha") };
    let shell = Shell::open(&[openvpn, browser("mike")]);
    let s = shell.next();
    assert_eq!(enabled(&s), [true, true, true, false, true, false, true]);
    assert_eq!(items(&s, "alpha"), [("Connect", true), ("Edit…", true), ("Export…", false), ("Delete…", true)]);
    assert_eq!(items(&s, "mike"), [("Connect", true), ("Edit…", true), ("Export…", true), ("Delete…", true)]);
    assert!(select(&shell, "mike").commands.export.enabled);
}
