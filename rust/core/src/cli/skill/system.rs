//! O que a instalação da skill pede ao macOS: a pasta do usuário e o link para a cópia canônica.

use std::path::{Path, PathBuf};

/// A marca dos blocos do `SKILL.md` que só valem no macOS.
pub const MARK: &str = "<!-- macos -->";

/// A pasta do usuário, ou por que não se sabe qual é.
pub fn home() -> Result<PathBuf, &'static str> {
    std::env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from).ok_or("HOME is not set")
}

/// Faz `dest`, que ainda não existe, mostrar a skill da pasta `canonical`.
pub fn link(canonical: &Path, dest: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(canonical, dest)
}

/// Tira o link `dest` e deixa a pasta para onde ele aponta.
pub fn unlink(dest: &Path) -> std::io::Result<()> {
    std::fs::remove_file(dest)
}

#[cfg(test)]
mod tests {
    use crate::cli::skill::{link, skill, write_skill};

    #[test]
    fn the_agent_gets_a_link_that_replaces_the_one_in_place() {
        let root = std::env::temp_dir().join(format!("vpns-{}", uuid::Uuid::new_v4()));
        let (canonical, other, dest) = (root.join("canonical"), root.join("other"), root.join("skills/vpnconnect"));
        write_skill(&canonical).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&other, &dest).unwrap();

        link(&canonical, &dest).unwrap();

        assert_eq!(std::fs::read_link(&dest).unwrap(), canonical);
        assert_eq!(std::fs::read_to_string(dest.join("SKILL.md")).unwrap(), skill());
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }
}
