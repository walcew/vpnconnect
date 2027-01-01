//! O cofre do macOS: o Keychain. O erro volta com o texto do sistema.

use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};

const SERVICE: &str = "com.openvpngui.app";
/// `errSecItemNotFound`.
const NOT_FOUND: i32 = -25300;

/// O Keychain não tem um limite por item.
pub const MAX_BYTES: usize = usize::MAX;

pub fn set(account: &str, secret: &[u8]) -> Result<(), String> {
    // Recria o item em vez de atualizá-lo: a permissão de ler sem diálogo é da assinatura que o criou, e a ad hoc
    // muda a cada build, ao contrário da do Developer ID (ADR 0009). Regravar a senha a devolve a este build.
    let _ = delete_generic_password(SERVICE, account);
    set_generic_password(SERVICE, account, secret).map_err(|e| e.to_string())
}

/// `None` se não há item da conta.
pub fn get(account: &str) -> Result<Option<Vec<u8>>, String> {
    match get_generic_password(SERVICE, account) {
        Ok(password) => Ok(Some(password)),
        Err(e) if e.code() == NOT_FOUND => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

/// `Ok` também se não há item da conta.
pub fn delete(account: &str) -> Result<(), String> {
    match delete_generic_password(SERVICE, account) {
        Err(e) if e.code() != NOT_FOUND => Err(e.to_string()),
        _ => Ok(()),
    }
}
