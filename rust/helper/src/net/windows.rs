//! Camada de SO no Windows. O túnel ainda não existe: toda tentativa de subir um falha antes de mexer na rede.

use std::fs::{self, File};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{LocalFree, ERROR_DIRECTORY, ERROR_INVALID_OWNER, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, SetFileSecurityW, TokenOwner, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_OWNER,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

use super::{Os, Packets, Route};
use crate::server::system::Private;

const UNSUPPORTED: &str = "The VPN tunnel is not supported on Windows yet";

#[derive(Default)]
pub struct SystemOs;

impl Os for SystemOs {
    fn up(&self, _ip: Ipv4Addr, _peer: Ipv4Addr, _mtu: u16, _packets: Packets) -> Result<(), String> {
        Err(UNSUPPORTED.into())
    }

    fn add_route(&self, _route: Route) -> Result<(), String> {
        Err(UNSUPPORTED.into())
    }

    fn add_gateway_route(&self, _gateway: IpAddr) -> Result<IpAddr, String> {
        Err(UNSUPPORTED.into())
    }

    fn move_gateway_route(&self, _gateway: IpAddr) -> Result<IpAddr, String> {
        Err(UNSUPPORTED.into())
    }

    fn set_dns(&self, _servers: &[Ipv4Addr], _suffixes: &[String], _global: bool) -> Result<(), String> {
        Err(UNSUPPORTED.into())
    }

    fn remove_dns(&self) {}

    fn remove_gateway_route(&self, _gateway: IpAddr, _via: IpAddr) {}

    fn down(&self) {}

    fn state_file(&self) -> PathBuf {
        let data = std::env::var_os("ProgramData").map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
        data.join("VPN Connect").join("session-state.json")
    }
}

/// O pseudo-handle do `GetCurrentProcessToken`, que só existe no cabeçalho do Windows. Não se fecha.
const CURRENT_PROCESS_TOKEN: HANDLE = -4isize as HANDLE;

/// Cria o diretório com a permissão de [`Private`], ou a corrige se ele já existe com outra. Recusa diretório de
/// outro dono ou que não é diretório (link incluído): qualquer usuário cria pastas no `ProgramData`, e o arquivo
/// guarda o que o sistema vai remover ao iniciar.
pub fn private_dir(dir: &Path) -> io::Result<()> {
    let private = Private::new()?;
    let name: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: o nome e o descritor vivem até o fim das chamadas. `owner` aponta para dentro de `current`, que é
    // deste processo até o `LocalFree`.
    unsafe {
        if CreateDirectoryW(name.as_ptr(), &private.attributes()) != 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(io::Error::from_raw_os_error(ERROR_DIRECTORY as i32));
        }
        let (mut owner, mut current) = (ptr::null_mut(), ptr::null_mut());
        let read = GetNamedSecurityInfoW(
            name.as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut current,
        );
        if read != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(read as i32));
        }
        // O dono do que este processo cria: o grupo dos administradores, no serviço e num terminal elevado. O buffer
        // leva o TOKEN_OWNER e o SID para o qual ele aponta.
        let mut token = [0usize; 16];
        let known = GetTokenInformation(CURRENT_PROCESS_TOKEN, TokenOwner, token.as_mut_ptr().cast(), size_of_val(&token) as u32, &mut 0);
        let ours = known != 0 && EqualSid(owner, (*token.as_ptr().cast::<TOKEN_OWNER>()).Owner) != 0;
        LocalFree(current);
        if !ours {
            return Err(io::Error::from_raw_os_error(ERROR_INVALID_OWNER as i32));
        }
        if SetFileSecurityW(name.as_ptr(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, private.descriptor()) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Abre `path`, vazio, para escrita. É sempre um arquivo novo, com a permissão que o diretório passa: um que já
/// existia manteria a dele.
pub fn private_file(path: &Path) -> io::Result<File> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => File::create_new(path),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::server::system::describe_acl;
    use crate::session::Session;
    use crate::testing::fake_gateway::{FakeGateway, GatewayOptions, PASSWORD};
    use crate::testing::{allow_all, client, start_session};

    #[tokio::test]
    async fn connecting_ends_with_the_reason_after_the_login() {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session) = start_session(allow_all(), Session::new(Arc::new(SystemOs))).await;
        let mut c = client(&path).await;
        c.send(json!({"v": 2, "cmd": "connect", "profile": gw.profile(), "password": PASSWORD, "otp": null})).await;
        let state = loop {
            let frame = c.recv_skipping_logs().await;
            if frame["state"] == "disconnected" {
                break frame;
            }
        };
        assert!(state["reason"].as_str().unwrap().contains(UNSUPPORTED), "{state}");
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ovg-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    /// A ACL de `path`, no formato de [`describe_acl`]. Lida neste processo: um PowerShell por leitura atrasaria os testes de prazo curto que rodam junto.
    fn acl(path: &Path) -> String {
        let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut current = ptr::null_mut();
        // SAFETY: o nome vive até o fim da chamada, e `current` recebe o descritor, que o `describe_acl` libera.
        let read = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut current,
            )
        };
        assert_eq!(read, ERROR_SUCCESS);
        describe_acl(current)
    }

    const PRIVATE: &str = "D:PAI(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    /// Os itens da ACL sem a ordem nem a marca de herança automática (`AI`), que o Windows põe ou não.
    fn rules(acl: &str) -> (bool, Vec<&str>) {
        let (flags, items) = acl.split_once('(').unwrap();
        let mut items: Vec<&str> = items.split('(').collect();
        items.sort_unstable();
        (flags.contains('P'), items)
    }

    #[test]
    fn the_state_dir_and_its_files_are_only_for_the_system_and_administrators() {
        let dir = temp_dir("state-dir");
        private_dir(&dir).unwrap();
        private_file(&dir.join("state")).unwrap();
        assert_eq!(rules(&acl(&dir)), rules(PRIVATE));
        let file = acl(&dir.join("state"));
        assert_eq!(rules(&file).1, ["A;ID;FA;;;BA)", "A;ID;FA;;;OW)", "A;ID;FA;;;SY)"], "{file}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_open_dir_and_a_file_left_in_it_are_closed() {
        let dir = temp_dir("loose-dir");
        fs::create_dir(&dir).unwrap();
        let file = dir.join("state");
        fs::write(&file, "planted").unwrap();
        // Everyone (`*S-1-1-0`) com acesso total, no arquivo e no diretório.
        for path in [&dir, &file] {
            assert!(std::process::Command::new("icacls").arg(path).args(["/grant", "*S-1-1-0:F"]).output().unwrap().status.success());
        }
        private_dir(&dir).unwrap();
        private_file(&file).unwrap();
        assert_eq!(rules(&acl(&dir)), rules(PRIVATE));
        assert!(!acl(&file).contains(";WD)"), "{}", acl(&file));
        assert_eq!(fs::read(&file).unwrap(), b"");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_link_in_place_of_the_state_dir_is_refused() {
        let (target, link) = (temp_dir("link-target"), temp_dir("link"));
        fs::create_dir(&target).unwrap();
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).args([&link, &target]).output().unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let before = acl(&target);
        assert_eq!(private_dir(&link).unwrap_err().raw_os_error(), Some(ERROR_DIRECTORY as i32));
        assert_eq!(acl(&target), before);
        fs::remove_dir(&link).unwrap();
        fs::remove_dir(&target).unwrap();
    }
}
