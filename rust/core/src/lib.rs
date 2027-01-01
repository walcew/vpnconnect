//! O que a CLI e as cascas nativas (ADR 0006) têm em comum, sem nada de toolkit de GUI.

mod bandwidth;
mod cli;
mod dns_manager;
pub mod facade;
mod helper_client;
pub mod helper_installer;
mod keychain;
mod models;
mod notices;
mod ovpn;
mod paths;
mod plain_text;
mod preconnect;
mod profile_file;
mod profile_store;
mod settings_store;
mod wording;

uniffi::setup_scaffolding!();
