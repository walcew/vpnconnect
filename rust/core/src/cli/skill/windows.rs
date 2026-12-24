//! O que a instalação da skill pede ao Windows: a pasta do usuário e a cópia da skill, porque criar link
//! simbólico pede privilégio.

use std::os::windows::fs::FileTypeExt;
use std::path::{Path, PathBuf};

/// A marca dos blocos do `SKILL.md` que só valem no Windows.
pub const MARK: &str = "<!-- windows -->";

/// A pasta do usuário, ou por que não se sabe qual é.
pub fn home() -> Result<PathBuf, &'static str> {
    std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()).map(PathBuf::from).ok_or("USERPROFILE is not set")
}

/// Faz `dest`, que ainda não existe, mostrar a skill da pasta `canonical`.
pub fn link(canonical: &Path, dest: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dest)?;
    std::fs::copy(canonical.join("SKILL.md"), dest.join("SKILL.md")).map(drop)
}

/// Tira o link `dest` e deixa a pasta para onde ele aponta.
pub fn unlink(dest: &Path) -> std::io::Result<()> {
    // O `remove_file` do Windows não apaga link de diretório nem junction.
    if std::fs::symlink_metadata(dest)?.file_type().is_symlink_dir() {
        return std::fs::remove_dir(dest);
    }
    std::fs::remove_file(dest)
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use crate::cli::skill::{link, skill, write_skill};

    #[test]
    fn the_agent_gets_a_copy_that_replaces_the_junction_in_place() {
        let root = std::env::temp_dir().join(format!("vpns-{}", uuid::Uuid::new_v4()));
        let (canonical, other, dest) = (root.join("canonical"), root.join("other"), root.join("skills").join("vpnconnect"));
        write_skill(&canonical).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        // A junction não pede o privilégio que o link simbólico pede.
        let made = Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&dest).arg(&other).output().unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        assert!(dest.is_symlink());

        link(&canonical, &dest).unwrap();

        assert!(!dest.is_symlink());
        assert_eq!(std::fs::read_to_string(dest.join("SKILL.md")).unwrap(), skill());
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }
}
