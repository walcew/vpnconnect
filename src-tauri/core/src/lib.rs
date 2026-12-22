//! O que a CLI, a GUI em Tauri e a casca nativa (ADR 0006) têm em comum, sem nada de toolkit de GUI.

pub mod bandwidth;
pub mod cli;
mod dns_manager;
pub mod facade;
pub mod helper_client;
pub mod helper_installer;
pub mod keychain;
pub mod models;
pub mod notices;
mod paths;
pub mod preconnect;
pub mod profile_store;
pub mod settings_store;

uniffi::setup_scaffolding!();
