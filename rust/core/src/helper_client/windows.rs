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
    LocalFree, ERROR_BROKEN_PIPE, ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_PIPE_BUSY, ERROR_SUCCESS, HANDLE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_WRITE_DATA, SECURITY_IDENTIFICATION,
};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED};

use super::{HelperError, Stream};

/// Pipe do Helper; par de `SOCKET_PATH` em helper/src/server/windows.rs.
const SOCKET_PATH: &str = r"\\.\pipe\vpnconnect-helper";

/// Onde ficam os pipes desta máquina.
const PIPES: &str = r"\\.\pipe\";

/// Quem o Helper atende, para a mensagem da recusa; par de `authorizer` em helper/src/server/windows.rs.
pub const WHO_CAN_USE: &str = "only the system, an elevated administrator and the user of the active desktop, at this PC or over Remote Desktop, can use it";

/// Onde o Helper escuta; no diretório de teste, o pipe com o nome tirado do `helper.sock` de lá.
pub fn address(test_home: Option<PathBuf>) -> PathBuf {
    test_home.map_or_else(|| PathBuf::from(SOCKET_PATH), |home| home.join("helper.sock"))
}

/// O pipe de `path`: ele mesmo ou, para um arquivo do diretório de teste, um com o caminho no nome. Par do
/// `pipe_name` de fake-helper/src/channel/windows.rs.
fn pipe_name(path: &Path) -> OsString {
    if path.starts_with(PIPES) {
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
        // Só o que a permissão do pipe dá a um usuário comum. Com SECURITY_IDENTIFICATION quem atende sabe quem é o
        // cliente, mas não age em nome dele.
        let opened = OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | FILE_WRITE_DATA)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&name);
        match opened {
            // O pipe do diretório de teste é do Helper falso, que roda como quem testa.
            Ok(pipe) if path.starts_with(PIPES) && !is_from_the_helper(&pipe) => {
                return Err(HelperError::Unavailable("Another program is answering in place of the Helper: its pipe does not belong to the system".into()))
            }
            Ok(pipe) => return Ok(Box::new(Pipe { pipe, read_timeout: AtomicU32::new(INFINITE), write_timeout: millis(write_timeout) })),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            // O pipe existe, mas a permissão dele não inclui este usuário.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(HelperError::Unauthorized),
            Err(e) => return Err(HelperError::Unavailable(format!("Failed to connect to helper socket: {}", e))),
        }
    }
}

/// O dono do pipe é o SYSTEM ou os administradores, o que só um processo elevado consegue. Com o Helper parado, qualquer
/// programa pode criar um pipe com o nome do dele, e receberia a senha.
fn is_from_the_helper(pipe: &File) -> bool {
    let (mut owner, mut descriptor) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: o handle fica aberto enquanto `pipe` viver; `owner` aponta para dentro de `descriptor`, que é deste processo
    // até o `LocalFree`.
    unsafe {
        let read = GetSecurityInfo(
            pipe.as_raw_handle(), SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut descriptor,
        );
        let trusted = read == ERROR_SUCCESS && [WinLocalSystemSid, WinBuiltinAdministratorsSid].iter().any(|&sid| IsWellKnownSid(owner, sid) != 0);
        LocalFree(descriptor);
        trusted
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

#[cfg(test)]
mod tests {
    use super::*;
    use vpnconnect_fake_helper::channel;
    use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

    /// O pipe é deste processo: de um usuário comum, ou dos administradores se ele roda elevado, como no CI.
    #[test]
    fn a_pipe_of_another_user_is_not_the_helper() {
        let path = std::env::temp_dir().join(format!("ovg-{}.sock", uuid::Uuid::new_v4().simple()));
        let _listener = channel::listen(&path).unwrap();
        let real = PathBuf::from(pipe_name(&path));
        // SAFETY: não recebe nada.
        let elevated = unsafe { IsUserAnAdmin() } != 0;
        match open(&real, Duration::from_secs(1)) {
            Ok(_) => assert!(elevated),
            Err(e) => assert!(!elevated && matches!(&e, HelperError::Unavailable(m) if m.contains("Another program")), "{e}"),
        }
    }
}
