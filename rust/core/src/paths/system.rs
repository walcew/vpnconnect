//! Onde o macOS guarda os dados do app.

use std::path::PathBuf;

/// `~/Library/Application Support/com.openvpngui.app`; `None` se o usuário não tem diretório.
pub fn app_dir() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("com.openvpngui.app"))
}
