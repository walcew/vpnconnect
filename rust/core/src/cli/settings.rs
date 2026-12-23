//! `vpnconnect settings`: o mesmo `settings.json` da GUI; trocar um campo preserva os outros.

use super::args::{SettingCmd, SettingsCmd, Toggle};
use super::{CliError, Out};
use crate::settings_store::SettingsStore;

pub fn run(out: &Out, cmd: SettingsCmd) -> Result<(), CliError> {
    let store = SettingsStore::new().map_err(CliError::cli)?;
    let mut settings = store.get().map_err(CliError::cli)?;
    if let SettingsCmd::Set(set) = cmd {
        match set {
            SettingCmd::DnsFallback { value } => settings.dns_fallback = matches!(value, Toggle::On),
            SettingCmd::AutoReconnect { value } => settings.auto_reconnect = matches!(value, Toggle::On),
        }
        store.save(&settings).map_err(CliError::cli)?;
    }
    let on_off = |on| if on { "on" } else { "off" };
    out.emit(&serde_json::json!(settings), || {
        println!("dns-fallback: {}", on_off(settings.dns_fallback));
        println!("auto-reconnect: {}", on_off(settings.auto_reconnect));
    });
    Ok(())
}
