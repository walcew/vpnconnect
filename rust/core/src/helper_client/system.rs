//! O canal do Helper no macOS: um socket Unix.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{HelperError, Stream};

/// Socket do Helper; par de `SOCKET_PATH` em helper/src/server/system.rs.
pub const SOCKET_PATH: &str = "/var/run/vpnconnect-helper.sock";

/// Quem o Helper atende, para a mensagem da recusa.
pub const WHO_CAN_USE: &str = "only root and the user logged in at the console can use it";

/// Onde o Helper escuta; no diretório de teste, o `helper.sock` de lá.
pub fn address(test_home: Option<PathBuf>) -> PathBuf {
    test_home.map_or_else(|| PathBuf::from(SOCKET_PATH), |home| home.join("helper.sock"))
}

/// Conecta ao Helper; cada escrita espera até `write_timeout`.
pub fn open(path: &Path, write_timeout: Duration) -> Result<Box<dyn Stream>, HelperError> {
    let stream = UnixStream::connect(path)
        .map_err(|e| HelperError::Unavailable(format!("Failed to connect to helper socket: {}", e)))?;
    stream
        .set_write_timeout(Some(write_timeout))
        .map_err(|e| HelperError::Unavailable(format!("Failed to set timeout: {}", e)))?;
    Ok(Box::new(stream))
}

impl Stream for UnixStream {
    fn set_read_timeout(&self, wait: Duration) {
        // O `setsockopt` falha (EINVAL) depois que o Helper fecha o socket, e o que ele mandou antes de
        // fechar ainda deve ser lido. Com o socket fechado a leitura não bloqueia.
        let _ = UnixStream::set_read_timeout(self, Some(wait));
    }
}
