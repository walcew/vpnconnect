//! O canal no macOS: um socket Unix.

use std::io::Result;
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use super::{Connection, Listener};

/// Escuta em `path`, que ainda não existe.
pub fn listen(path: &Path) -> Result<Box<dyn Listener>> {
    Ok(Box::new(UnixListener::bind(path)?))
}

/// Solta o `accept` de quem escuta em `path`, com uma conexão que não diz nada.
pub fn wake(path: &Path) {
    let _ = UnixStream::connect(path);
}

impl Listener for UnixListener {
    fn accept(&self) -> Result<Box<dyn Connection>> {
        let (stream, _) = UnixListener::accept(self)?;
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
