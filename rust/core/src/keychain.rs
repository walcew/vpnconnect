//! O cofre de senhas, com um item por segredo do Profile. O do sistema fica em `system`; com
//! `VPNCONNECT_TEST_HOME`, cada item é um arquivo em `keychain/`.

use crate::wording::vault;

#[cfg_attr(windows, path = "keychain/windows.rs")]
mod system;

/// O maior segredo que cabe num item.
pub use system::MAX_BYTES;

/// Um segredo de um Profile. Só o OpenVPN tem as chaves, que ficam em binário para caberem num item.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Item {
    Password,
    PrivateKey,
    /// A do canal de controle do OpenVPN (`tls-auth`, `tls-crypt` ou `tls-crypt-v2`).
    ControlKey,
}

impl Item {
    pub const ALL: [Item; 3] = [Item::Password, Item::PrivateKey, Item::ControlKey];

    /// O nome do item no cofre.
    pub fn account(self, profile_id: &str) -> String {
        match self {
            Item::Password => format!("vpn-{profile_id}"),
            Item::PrivateKey => format!("vpn-{profile_id}-key"),
            Item::ControlKey => format!("vpn-{profile_id}-control-key"),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Item::Password => "password",
            Item::PrivateKey => "private key",
            Item::ControlKey => "control channel key",
        }
    }
}

/// O arquivo que faz as vezes do item no modo de teste.
fn test_file(account: &str) -> Option<std::path::PathBuf> {
    crate::paths::test_home().map(|home| home.join("keychain").join(account))
}

pub fn set_password(profile_id: &str, password: &str) -> Result<(), String> {
    set(profile_id, Item::Password, password.as_bytes())
}

pub fn set(profile_id: &str, item: Item, secret: &[u8]) -> Result<(), String> {
    let account = item.account(profile_id);
    let saved = match test_file(&account) {
        Some(file) => std::fs::create_dir_all(file.parent().unwrap())
            .and_then(|_| std::fs::write(&file, secret))
            .map_err(|e| e.to_string()),
        None => system::set(&account, secret),
    };
    saved.map_err(|e| format!("Failed to save {} to {}: {}", item.name(), vault!(), e))
}

pub fn get_password(profile_id: &str) -> Result<Option<String>, String> {
    get(profile_id, Item::Password)?
        .map(|bytes| String::from_utf8(bytes).map_err(|e| format!("Password is not valid UTF-8: {}", e)))
        .transpose()
}

pub fn get(profile_id: &str, item: Item) -> Result<Option<Vec<u8>>, String> {
    let account = item.account(profile_id);
    let found = match test_file(&account) {
        Some(file) => match std::fs::read(&file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            r => r.map(Some).map_err(|e| e.to_string()),
        },
        None => system::get(&account),
    };
    found.map_err(|e| format!("Failed to retrieve {} from {}: {}", item.name(), vault!(), e))
}

/// Apagar o que não existe não é erro.
pub fn delete(profile_id: &str, item: Item) -> Result<(), String> {
    let account = item.account(profile_id);
    let deleted = match test_file(&account) {
        Some(file) => match std::fs::remove_file(&file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        },
        None => system::delete(&account),
    };
    deleted.map_err(|e| format!("Failed to delete {} from {}: {}", item.name(), vault!(), e))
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
        delete(&test_id, Item::Password).unwrap();
        let password = get_password(&test_id).unwrap();
        assert_eq!(password, None);

        // Delete non-existent is ok
        delete(&test_id, Item::Password).unwrap();
    }
}
