//! Onde o Windows guarda os dados do app.

use std::path::PathBuf;

/// `%APPDATA%\VPN Connect`; `None` se o usuário não tem diretório.
pub fn app_dir() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("VPN Connect"))
}
