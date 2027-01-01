//! O cofre do Windows: o Credential Manager. O erro volta com o texto do sistema.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
use windows_sys::Win32::Security::Credentials::{
    CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_MAX_CREDENTIAL_BLOB_SIZE,
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// O nome do item, como o Credential Manager o lista.
fn target(account: &str) -> Vec<u16> {
    wide(&format!("VPN Connect/{account}"))
}

/// O erro da última chamada; `None` se foi só a falta do item.
fn failure() -> Option<String> {
    let e = io::Error::last_os_error();
    (e.raw_os_error() != Some(ERROR_NOT_FOUND as i32)).then(|| e.to_string())
}

pub const MAX_BYTES: usize = CRED_MAX_CREDENTIAL_BLOB_SIZE as usize;

/// Cria o item ou troca o segredo do que existe. Ele fica nesta máquina, sem seguir um perfil móvel.
pub fn set(account: &str, secret: &[u8]) -> Result<(), String> {
    let (mut target, mut user) = (target(account), wide(account));
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        CredentialBlobSize: secret.len() as u32,
        CredentialBlob: secret.as_ptr().cast_mut(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        UserName: user.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: os ponteiros são de dados vivos até o fim da chamada, que só os lê.
    if unsafe { CredWriteW(&credential, 0) } == 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    Ok(())
}

/// `None` se não há item da conta.
pub fn get(account: &str) -> Result<Option<Vec<u8>>, String> {
    let mut credential = ptr::null_mut();
    // SAFETY: com sucesso, `credential` aponta para um item que é deste processo até o `CredFree`. Sem senha, o
    // ponteiro dela pode ser nulo.
    unsafe {
        if CredReadW(target(account).as_ptr(), CRED_TYPE_GENERIC, 0, &mut credential) == 0 {
            return failure().map_or(Ok(None), Err);
        }
        let (blob, size) = ((*credential).CredentialBlob, (*credential).CredentialBlobSize as usize);
        let password = if blob.is_null() { Vec::new() } else { std::slice::from_raw_parts(blob, size).to_vec() };
        CredFree(credential.cast());
        Ok(Some(password))
    }
}

/// `Ok` também se não há item da conta.
pub fn delete(account: &str) -> Result<(), String> {
    // SAFETY: o nome vive até o fim da chamada.
    if unsafe { CredDeleteW(target(account).as_ptr(), CRED_TYPE_GENERIC, 0) } == 0 {
        return failure().map_or(Ok(()), Err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// O maior segredo que a importação aceita, em bytes que não são texto.
    #[test]
    fn an_item_holds_a_binary_key_up_to_the_limit() {
        let account = format!("test-{}-key", uuid::Uuid::new_v4());
        let key: Vec<u8> = (0..=255).cycle().take(MAX_BYTES).collect();
        set(&account, &key).unwrap();
        let saved = get(&account);
        delete(&account).unwrap();
        assert_eq!(saved, Ok(Some(key)));
        assert_eq!(get(&account), Ok(None));
    }
}
