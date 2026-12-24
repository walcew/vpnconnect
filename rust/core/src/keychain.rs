//! O cofre de senhas, com um item por Profile. O do sistema fica em `system`; com `VPNCONNECT_TEST_HOME`,
//! a senha fica num arquivo por conta em `keychain/`.

use crate::wording::vault;

#[cfg_attr(windows, path = "keychain/windows.rs")]
mod system;

fn account_for(profile_id: &str) -> String {
    format!("vpn-{}", profile_id)
}

/// O arquivo que faz as vezes do item no modo de teste.
fn test_file(account: &str) -> Option<std::path::PathBuf> {
    crate::paths::test_home().map(|home| home.join("keychain").join(account))
}

pub fn set_password(profile_id: &str, password: &str) -> Result<(), String> {
    let account = account_for(profile_id);
    let saved = match test_file(&account) {
        Some(file) => std::fs::create_dir_all(file.parent().unwrap())
            .and_then(|_| std::fs::write(&file, password))
            .map_err(|e| e.to_string()),
        None => system::set(&account, password),
    };
    saved.map_err(|e| format!("Failed to save password to {}: {}", vault!(), e))
}

pub fn get_password(profile_id: &str) -> Result<Option<String>, String> {
    let account = account_for(profile_id);
    let found = match test_file(&account) {
        Some(file) => match std::fs::read(&file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            r => r.map(Some).map_err(|e| e.to_string()),
        },
        None => system::get(&account),
    };
    found
        .map_err(|e| format!("Failed to retrieve password from {}: {}", vault!(), e))?
        .map(|bytes| String::from_utf8(bytes).map_err(|e| format!("Password is not valid UTF-8: {}", e)))
        .transpose()
}

/// Apagar a senha que não existe não é erro.
pub fn delete_password(profile_id: &str) -> Result<(), String> {
    let account = account_for(profile_id);
    let deleted = match test_file(&account) {
        Some(file) => match std::fs::remove_file(&file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        },
        None => system::delete(&account),
    };
    deleted.map_err(|e| format!("Failed to delete password from {}: {}", vault!(), e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keychain_operations() {
        let test_id = format!("test-{}", uuid::Uuid::new_v4());

        // Set
        set_password(&test_id, "test-secret-123").unwrap();

        // Get
        let password = get_password(&test_id).unwrap();
        assert_eq!(password, Some("test-secret-123".to_string()));

        // Sobrescreve
        set_password(&test_id, "another-secret").unwrap();
        assert_eq!(get_password(&test_id).unwrap(), Some("another-secret".to_string()));

        // Delete
        delete_password(&test_id).unwrap();
        let password = get_password(&test_id).unwrap();
        assert_eq!(password, None);

        // Delete non-existent is ok
        delete_password(&test_id).unwrap();
    }
}
