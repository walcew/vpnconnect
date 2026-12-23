//! O que a instalação da skill pede ao macOS: a pasta do usuário e o link para a cópia canônica.

use std::path::{Path, PathBuf};

/// A pasta do usuário, ou por que não se sabe qual é.
pub fn home() -> Result<PathBuf, &'static str> {
    std::env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from).ok_or("HOME is not set")
}

/// Faz `dest`, que ainda não existe, mostrar a skill da pasta `canonical`.
pub fn link(canonical: &Path, dest: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(canonical, dest)
}
