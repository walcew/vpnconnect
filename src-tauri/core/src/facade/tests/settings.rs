//! Settings: o DNS fallback e o Helper.

use std::os::unix::fs::PermissionsExt;

use super::*;

fn dns(s: &Snapshot) -> (bool, Option<&str>) {
    (s.settings.dns_fallback.on, s.settings.dns_fallback.error.as_deref())
}

fn set_dns(shell: &Shell, on: bool) -> Snapshot {
    shell.facade.perform(Command::SetDnsFallback { on });
    shell.next()
}

fn stored(shell: &Shell) -> Value {
    serde_json::from_str(&std::fs::read_to_string(shell.dir.join("settings.json")).unwrap()).unwrap()
}

fn set_file(shell: &Shell, content: &str) {
    std::fs::write(shell.dir.join("settings.json"), content).unwrap();
}

#[test]
fn the_dns_fallback_is_written_at_once_and_keeps_what_the_cli_changed() {
    let shell = Shell::open(&[]);
    let s = shell.next();
    assert_eq!((s.settings.title.as_str(), s.settings.general_title.as_str(), dns(&s)), ("Settings", "General", (true, None)));
    assert_eq!(s.settings.dns_fallback.label, "DNS fallback");

    // Mudado pela CLI depois que a janela abriu: a gravação parte do arquivo atual.
    set_file(&shell, r#"{"auto_reconnect": false, "helper_install_declined": true}"#);
    assert_eq!(dns(&set_dns(&shell, false)), (false, None));
    assert_eq!(stored(&shell), json!({"dns_fallback": false, "auto_reconnect": false, "helper_install_declined": true}));
    assert_eq!(dns(&set_dns(&shell, true)), (true, None));
    assert_eq!(stored(&shell)["dns_fallback"], true);
}

#[test]
fn a_reload_shows_what_the_cli_changed_in_the_settings() {
    let shell = Shell::open(&[]);
    shell.next();
    set_file(&shell, r#"{"dns_fallback": false}"#);
    shell.facade.reload();
    assert_eq!(dns(&shell.next()), (false, None));
}

#[test]
fn a_setting_that_cannot_be_written_goes_back_with_the_reason() {
    let shell = Shell::open(&[]);
    shell.next();
    // Sem escrita no diretório o temporário não nasce; a leitura continua.
    std::fs::set_permissions(&shell.dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let s = set_dns(&shell, false);
    std::fs::set_permissions(&shell.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (on, error) = dns(&s);
    assert!(on && error.is_some_and(|e| e.starts_with("Failed to write settings")), "{on} {error:?}");

    // A tentativa seguinte que dá certo apaga o motivo.
    assert_eq!(dns(&set_dns(&shell, false)), (false, None));
}

#[test]
fn an_unreadable_settings_file_is_not_overwritten() {
    let shell = Shell::open(&[]);
    shell.next();
    set_file(&shell, "{");
    let s = set_dns(&shell, false);
    assert!(dns(&s).0 && dns(&s).1.is_some_and(|e| e.starts_with("Failed to parse settings")), "{:?}", dns(&s));
    assert_eq!(std::fs::read_to_string(shell.dir.join("settings.json")).unwrap(), "{");
}
