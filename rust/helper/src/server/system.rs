//! O canal do Helper no macOS: um socket Unix, com a identidade de quem conecta dada pelo kernel.

use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use tokio::net::{UnixListener, UnixStream};

use super::{Authorizer, Connection, Listener};

pub const SOCKET_PATH: &str = "/var/run/vpnconnect-helper.sock";

/// Quem conectou: o uid do processo, obtido via getpeereid.
pub struct Peer(u32);

impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "uid {}", self.0)
    }
}

/// Só root e o usuário do console. O dono de /dev/console é o usuário logado na
/// sessão gráfica (root no login window); é lido a cada checagem porque muda
/// com a troca rápida de usuário.
pub fn authorizer() -> Authorizer {
    policy(|| fs::metadata("/dev/console").ok().map(|m| m.uid()))
}

/// A regra de `is_authorized` com a origem do uid do console injetável.
fn policy(console_uid: impl Fn() -> Option<u32> + Send + Sync + 'static) -> Authorizer {
    Arc::new(move |peer| is_authorized(peer.0, console_uid()))
}

fn is_authorized(uid: u32, console_uid: Option<u32>) -> bool {
    uid == 0 || Some(uid) == console_uid
}

/// Cria o socket (removendo um arquivo velho) com permissão 0666: o app sem
/// privilégio precisa conectar, e quem decide o acesso é o `Authorizer`.
pub fn bind(path: &Path) -> io::Result<impl Listener> {
    if path.exists() {
        fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

/// Apaga o arquivo do socket, que fica depois de fechado.
pub fn unbind(path: &Path) {
    if path.exists() {
        let _ = fs::remove_file(path);
    }
}

impl Listener for UnixListener {
    type Connection = UnixStream;

    async fn accept(&mut self) -> io::Result<UnixStream> {
        UnixListener::accept(self).await.map(|(stream, _addr)| stream)
    }
}

impl Connection for UnixStream {
    fn peer(&self) -> io::Result<Peer> {
        Ok(Peer(self.peer_cred()?.uid()))
    }
}

/// Um endereço livre para o teste `name`.
#[cfg(test)]
pub fn temp_address(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("{name}.sock"))
}

/// O lado do cliente, para os testes do servidor.
#[cfg(test)]
pub async fn connect(path: &Path) -> io::Result<UnixStream> {
    UnixStream::connect(path).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{connect, start};
    use serde_json::json;

    #[tokio::test]
    async fn authorizer_receives_the_peer_uid() {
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
        // O arquivo do socket é deste processo, que também é o peer.
        let my_uid = std::fs::metadata(&path).unwrap().uid();
        assert_eq!(*seen.lock().unwrap(), Some(my_uid));
    }

    #[tokio::test]
    async fn real_policy_through_the_socket_follows_the_console_user() {
        let probe = std::env::temp_dir().join(format!("ovg-uid-{}", std::process::id()));
        std::fs::write(&probe, "").unwrap();
        let my_uid = std::fs::metadata(&probe).unwrap().uid();
        std::fs::remove_file(&probe).unwrap();
        if my_uid == 0 {
            return; // root é sempre aceito, então a regra não é exercitada
        }
        for (console, accepted) in [(my_uid + 1, false), (my_uid, true)] {
            let (path, _s) = start(policy(move || Some(console))).await;
            let mut c = connect(&path).await;
            c.send(json!({"v": 2, "cmd": "status"})).await;
            // Aceito: o primeiro quadro é o evento de estado, sem `ok`.
            assert_eq!(c.recv().await.unwrap()["ok"] != false, accepted);
        }
    }

    #[test]
    fn policy_accepts_only_root_and_the_console_user() {
        assert!(is_authorized(0, Some(501)));
        assert!(is_authorized(0, None));
        assert!(is_authorized(501, Some(501)));
        assert!(!is_authorized(502, Some(501)));
        assert!(!is_authorized(501, None));
    }
}
