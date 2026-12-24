//! A instalação do Helper no Windows, que ainda não existe: as duas ações falham sem mudar nada.

use super::AdminError;

/// Só aparece depois de uma instalação que deu certo.
pub const LOG_PATH: &str = "the Helper log";

pub fn is_installed() -> bool {
    false
}

pub fn install() -> Result<(), AdminError> {
    Err(AdminError::Failed("Installing the Helper is not supported on Windows yet".into()))
}

pub fn uninstall() -> Result<(), AdminError> {
    Err(AdminError::Failed("Uninstalling the Helper is not supported on Windows yet".into()))
}
