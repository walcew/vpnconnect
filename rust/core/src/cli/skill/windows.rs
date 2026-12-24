//! O que a instalação da skill pede ao Windows: a pasta do usuário e a cópia da skill, porque criar link
//! simbólico pede privilégio.

use std::path::{Path, PathBuf};

/// A pasta do usuário, ou por que não se sabe qual é.
pub fn home() -> Result<PathBuf, &'static str> {
    std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()).map(PathBuf::from).ok_or("USERPROFILE is not set")
}

/// Faz `dest`, que ainda não existe, mostrar a skill da pasta `canonical`.
pub fn link(canonical: &Path, dest: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dest)?;
    std::fs::copy(canonical.join("SKILL.md"), dest.join("SKILL.md")).map(drop)
}
