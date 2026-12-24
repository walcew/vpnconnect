//! O canal do Helper no Windows: um named pipe.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_PIPE_BUSY, HANDLE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED};

use super::{HelperError, Stream};

/// Pipe do Helper; par de `SOCKET_PATH` em helper/src/server/windows.rs.
const SOCKET_PATH: &str = r"\\.\pipe\vpnconnect-helper";

/// Quem o Helper atende, para a mensagem da recusa; par da permissão do pipe em helper/src/server/windows.rs.
pub const WHO_CAN_USE: &str = "only the system and administrators in an elevated terminal can use it";

/// Onde o Helper escuta; no diretório de teste, o pipe com o nome tirado do `helper.sock` de lá.
pub fn address(test_home: Option<PathBuf>) -> PathBuf {
    test_home.map_or_else(|| PathBuf::from(SOCKET_PATH), |home| home.join("helper.sock"))
}

/// O pipe de `path`: ele mesmo ou, para um arquivo do diretório de teste, um com o caminho no nome. Par do
/// `pipe_name` de fake-helper/src/channel/windows.rs.
fn pipe_name(path: &Path) -> OsString {
    if path.starts_with(r"\\.\pipe\") {
        return path.into();
    }
    format!(r"\\.\pipe\{}", path.display().to_string().replace(['\\', '/', ':'], "-")).into()
}

/// Conecta ao Helper; cada escrita espera até `write_timeout`, e a abertura também, se todas as instâncias do
/// pipe estiverem ocupadas.
pub fn open(path: &Path, write_timeout: Duration) -> Result<Box<dyn Stream>, HelperError> {
    let name = pipe_name(path);
    let deadline = Instant::now() + write_timeout;
    loop {
        // Com SECURITY_IDENTIFICATION quem atende sabe quem é o cliente, mas não age em nome dele.
        let opened = OpenOptions::new().read(true).write(true).custom_flags(FILE_FLAG_OVERLAPPED).security_qos_flags(SECURITY_IDENTIFICATION).open(&name);
        match opened {
            Ok(pipe) => return Ok(Box::new(Pipe { pipe, read_timeout: AtomicU32::new(INFINITE), write_timeout: millis(write_timeout) })),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            // O pipe existe, mas a permissão dele não inclui este usuário.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(HelperError::Unauthorized),
            Err(e) => return Err(HelperError::Unavailable(format!("Failed to connect to helper socket: {}", e))),
        }
    }
}

/// `INFINITE` é o maior `u32`, por isso o prazo mais longo fica um abaixo dele.
fn millis(wait: Duration) -> u32 {
    u32::try_from(wait.as_millis()).unwrap_or(INFINITE).min(INFINITE - 1)
}

/// O pipe aberto para E/S sobreposta, a única com prazo no Windows.
struct Pipe {
    pipe: File,
    read_timeout: AtomicU32,
    write_timeout: u32,
}

impl Pipe {
    /// Começa uma leitura ou escrita com `start` e espera ela acabar até `wait` milissegundos. Volta sempre com a
    /// operação encerrada, porque o sistema usa o `OVERLAPPED` e o buffer dela até o fim.
    fn transfer(&self, wait: u32, start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> BOOL) -> io::Result<usize> {
        let pipe = self.pipe.as_raw_handle();
        // SAFETY: cria um evento sem nome, de que o OwnedHandle fica dono.
        let event = unsafe {
            let event = CreateEventW(ptr::null(), 1, 0, ptr::null());
            if event.is_null() {
                return Err(io::Error::last_os_error());
            }
            OwnedHandle::from_raw_handle(event)
        };
        let mut operation = OVERLAPPED { hEvent: event.as_raw_handle(), ..Default::default() };
        if start(pipe, &mut operation) == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                return Err(e);
            }
        }
        let mut transferred = 0;
        // SAFETY: `operation` é a que `start` começou neste pipe, e vive até ela acabar.
        unsafe {
            if GetOverlappedResultEx(pipe, &operation, &mut transferred, wait, 0) == 0 {
                let e = io::Error::last_os_error();
                if ![WAIT_TIMEOUT, ERROR_IO_INCOMPLETE].map(|code| Some(code as i32)).contains(&e.raw_os_error()) {
                    return Err(e);
                }
                CancelIoEx(pipe, &operation);
                // Ela pode ter acabado antes do cancelamento: aí o que foi transferido vale.
                if GetOverlappedResult(pipe, &operation, &mut transferred, 1) == 0 {
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
        }
        Ok(transferred as usize)
    }
}

fn length(buf: &[u8]) -> u32 {
    u32::try_from(buf.len()).unwrap_or(u32::MAX)
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = length(buf);
        // SAFETY: `transfer` só volta com a leitura encerrada, e até lá `buf` está emprestado.
        let read = self.transfer(self.read_timeout.load(Ordering::Relaxed), |pipe, operation| unsafe {
            ReadFile(pipe, buf.as_mut_ptr(), len, ptr::null_mut(), operation)
        });
        match read {
            // O Helper fechou o pipe, e o que ele mandou antes já foi lido.
            Err(e) if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) => Ok(0),
            r => r,
        }
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: `transfer` só volta com a escrita encerrada, e até lá `buf` está emprestado.
        self.transfer(self.write_timeout, |pipe, operation| unsafe {
            WriteFile(pipe, buf.as_ptr(), length(buf), ptr::null_mut(), operation)
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Stream for Pipe {
    fn set_read_timeout(&self, wait: Duration) {
        self.read_timeout.store(millis(wait), Ordering::Relaxed);
    }
}
