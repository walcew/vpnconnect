//! O canal do Helper no Windows: um named pipe, com a identidade de quem conecta dada pelo sistema.

use std::fmt;
use std::io;
use std::mem;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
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

/// Quem chega aqui já passou pela ACL padrão do pipe, a de [`bind`].
// shortcut: o Usuário presente sem elevação fica de fora; evoluir com a regra de quem usa o Helper (#133).
pub fn authorizer() -> Authorizer {
    Arc::new(|_| true)
}

/// Abre o pipe, sem aceitar clientes de outra máquina. Falha se outro processo já tem um com este nome. Sem
/// ACL própria vale a padrão, em que só o SYSTEM, um administrador elevado e quem roda o Helper escrevem.
pub fn bind(path: &Path) -> io::Result<impl Listener> {
    let next = ServerOptions::new().first_pipe_instance(true).create(path)?;
    Ok(Pipe { path: path.to_path_buf(), next })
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
        let next = ServerOptions::new().create(&self.path)?;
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
