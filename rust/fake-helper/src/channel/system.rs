//! O canal no macOS: um socket Unix.

use std::fs;
use std::io::Result;
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use super::{Connection, Listener};

/// Escuta em `path`, que ainda não existe.
pub fn listen(path: &Path) -> Result<Box<dyn Listener>> {
    Ok(Box::new(Socket { listener: UnixListener::bind(path)?, path: path.to_path_buf() }))
}

/// Solta o `accept` de quem escuta em `path`, com uma conexão que não diz nada.
pub fn wake(path: &Path) {
    let _ = UnixStream::connect(path);
}

/// O socket e o arquivo dele, que some junto: sem o arquivo ninguém mais conecta.
struct Socket {
    listener: UnixListener,
    path: PathBuf,
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl Listener for Socket {
    fn accept(&self) -> Result<Box<dyn Connection>> {
        let (stream, _) = self.listener.accept()?;
        Ok(Box::new(stream))
    }
}

impl Connection for UnixStream {
    fn try_clone(&self) -> Result<Box<dyn Connection>> {
        Ok(Box::new(UnixStream::try_clone(self)?))
    }

    fn close(&self) {
        let _ = self.shutdown(Shutdown::Both);
    }
}
