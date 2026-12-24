//! O canal do Helper no Windows: um named pipe, com a identidade de quem conecta dada pelo sistema.

use std::fmt;
use std::io;
use std::mem;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::core::w;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;

use super::{Authorizer, Connection, Listener};

pub const SOCKET_PATH: &str = r"\\.\pipe\vpnconnect-helper";

/// Quem conectou: o processo na outra ponta do pipe.
pub struct Peer(u32);

impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "process {}", self.0)
    }
}

/// Quem chega aqui já passou pela ACL do pipe, a de [`Private`].
// shortcut: o Usuário presente sem elevação fica de fora; evoluir com a regra de quem usa o Helper (#133).
pub fn authorizer() -> Authorizer {
    Arc::new(|_| true)
}

/// A permissão do que é só do Helper, o pipe e o diretório de estado: o SYSTEM, um administrador elevado e o dono.
/// O dono é quem roda o Helper; no serviço, os próprios administradores. Um diretório a passa ao que nasce nele.
pub struct Private(PSECURITY_DESCRIPTOR);

impl Private {
    pub fn new() -> io::Result<Self> {
        // Sem herdar nada (P), acesso total (FA) ao SYSTEM (SY), aos administradores (BA) e ao dono (OW).
        let rules = w!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)");
        let mut descriptor = ptr::null_mut();
        // SAFETY: `descriptor` recebe um bloco que fica deste valor até o `drop`.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(rules, SDDL_REVISION_1, &mut descriptor, ptr::null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    /// O descritor, válido enquanto `self` viver.
    pub fn descriptor(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }

    /// Para criar um objeto já com a permissão; vale enquanto `self` viver.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: self.0, bInheritHandle: 0 }
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        // SAFETY: o bloco veio do sistema em `new` e ninguém mais o usa.
        unsafe { LocalFree(self.0) };
    }
}

/// Uma instância do pipe, sem aceitar clientes de outra máquina.
fn instance(path: &Path, first: bool) -> io::Result<NamedPipeServer> {
    let private = Private::new()?;
    let mut attributes = private.attributes();
    // SAFETY: os atributos e o descritor deles vivem até o fim da chamada, que só os lê.
    unsafe { ServerOptions::new().first_pipe_instance(first).create_with_security_attributes_raw(path, (&raw mut attributes).cast()) }
}

/// Abre o pipe. Falha se outro processo já tem um com este nome.
pub fn bind(path: &Path) -> io::Result<impl Listener> {
    Ok(Pipe { path: path.to_path_buf(), next: instance(path, true)? })
}

/// Nada a fazer: o pipe some com o processo.
pub fn unbind(_path: &Path) {}

struct Pipe {
    path: PathBuf,
    /// A instância à espera do próximo cliente. Há sempre uma: sem nenhuma, o nome deixaria de existir.
    next: NamedPipeServer,
}

impl Listener for Pipe {
    type Connection = NamedPipeServer;

    async fn accept(&mut self) -> io::Result<NamedPipeServer> {
        self.next.connect().await?;
        let next = instance(&self.path, false)?;
        Ok(mem::replace(&mut self.next, next))
    }
}

impl Connection for NamedPipeServer {
    fn peer(&self) -> io::Result<Peer> {
        let mut pid = 0;
        // SAFETY: o handle é o deste pipe, aberto enquanto `self` viver, e `pid` recebe o resultado.
        if unsafe { GetNamedPipeClientProcessId(self.as_raw_handle(), &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Peer(pid))
    }
}

/// A ACL do descritor como o Windows a escreve: `D:`, `P` se não herda nada, e um item por permissão. Libera
/// `descriptor`, que veio do sistema.
#[cfg(test)]
pub fn describe_acl(descriptor: PSECURITY_DESCRIPTOR) -> String {
    use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
    let (mut text, mut len) = (ptr::null_mut(), 0);
    // SAFETY: `descriptor` e `text`, com `len` caracteres, são deste processo até o `LocalFree`.
    unsafe {
        assert_ne!(ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &mut text, &mut len), 0);
        let acl = String::from_utf16_lossy(std::slice::from_raw_parts(text, len as usize)).trim_end_matches('\0').to_string();
        LocalFree(text.cast());
        LocalFree(descriptor);
        acl
    }
}

/// Um endereço livre para o teste `name`.
#[cfg(test)]
pub fn temp_address(name: &str) -> PathBuf {
    PathBuf::from(format!(r"\\.\pipe\{name}"))
}

/// O lado do cliente, para os testes do servidor. Tenta de novo enquanto o servidor não abre a próxima instância.
#[cfg(test)]
pub async fn connect(path: &Path) -> io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    loop {
        match tokio::net::windows::named_pipe::ClientOptions::new().open(path) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => tokio::time::sleep(std::time::Duration::from_millis(5)).await,
            r => return r,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{allow_all, connect, start};
    use serde_json::json;

    #[tokio::test]
    async fn authorizer_receives_the_peer_process() {
        let seen = Arc::new(std::sync::Mutex::new(None));
        let s = seen.clone();
        let (path, _s) = start(Arc::new(move |peer: &Peer| {
            *s.lock().unwrap() = Some(peer.0);
            true
        }))
        .await;
        let mut c = connect(&path).await;
        c.send(json!({"v": 2, "cmd": "status"})).await;
        c.recv().await.unwrap();
        assert_eq!(*seen.lock().unwrap(), Some(std::process::id()));
    }

    #[tokio::test]
    async fn the_pipe_is_only_for_the_system_administrators_and_its_owner() {
        use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
        use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
        let path = temp_address(&format!("ovg-pipe-acl-{}", std::process::id()));
        // A segunda instância é a que atende depois do primeiro cliente.
        for pipe in [instance(&path, true).unwrap(), instance(&path, false).unwrap()] {
            let mut current = ptr::null_mut();
            // SAFETY: o handle é o do pipe, aberto até o fim da chamada, e `current` recebe o descritor.
            let read = unsafe {
                GetSecurityInfo(
                    pipe.as_raw_handle(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut current,
                )
            };
            assert_eq!(read, 0);
            let acl = describe_acl(current);
            let mut who: Vec<&str> = acl.split('(').skip(1).map(|rule| rule.trim_end_matches(')').rsplit(';').next().unwrap()).collect();
            who.sort_unstable();
            assert_eq!(who, ["BA", "OW", "SY"], "{acl}");
        }
    }

    #[tokio::test]
    async fn a_pipe_that_already_exists_is_not_shared() {
        let (path, _s) = start(allow_all()).await;
        assert!(bind(&path).is_err());
    }

    #[tokio::test]
    async fn a_client_that_leaves_at_once_does_not_stop_the_next_ones() {
        let (path, _s) = start(allow_all()).await;
        for _ in 0..3 {
            drop(connect(&path).await);
        }
        let mut c = connect(&path).await;
        c.send(json!({"v": 2, "cmd": "status"})).await;
        assert_eq!(c.recv().await.unwrap()["state"], "disconnected");
    }
}
