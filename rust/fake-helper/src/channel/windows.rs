//! O canal no Windows: um named pipe. A E/S é a do tokio, bloqueada em cada chamada: a de um handle comum não
//! deixaria escrever com outra thread lendo.

use std::io::{ErrorKind, Read, Result, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::runtime::Runtime;
use tokio::sync::watch;

use super::{Connection, Listener};

/// O runtime de todos os pipes, que fica no ar até o fim do processo para entregar o que já foi escrito.
fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap())
}

/// O pipe do arquivo `path` do diretório de teste. Par do `pipe_name` de core/src/helper_client/windows.rs.
fn pipe_name(path: &Path) -> String {
    format!(r"\\.\pipe\{}", path.display().to_string().replace(['\\', '/', ':'], "-"))
}

fn instance(name: &str, first: bool) -> Result<NamedPipeServer> {
    let _context = runtime().enter();
    ServerOptions::new().first_pipe_instance(first).create(name)
}

/// Escuta no pipe de `path`. O de um Helper falso que acabou de sumir ainda existe até a última thread dele soltar
/// a conexão, e o Windows recusa o novo: tenta de novo por até 5 s.
pub fn listen(path: &Path) -> Result<Box<dyn Listener>> {
    let name = pipe_name(path);
    let deadline = Instant::now() + Duration::from_secs(5);
    let first = loop {
        match instance(&name, true) {
            Err(e) if e.kind() == ErrorKind::PermissionDenied && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            r => break r?,
        }
    };
    Ok(Box::new(Pipes { name, next: Mutex::new(first) }))
}

/// Solta o `accept` de quem escuta em `path`, com uma conexão que não diz nada.
pub fn wake(path: &Path) {
    let _ = std::fs::OpenOptions::new().read(true).write(true).open(pipe_name(path));
}

struct Pipes {
    name: String,
    /// A instância à espera do próximo cliente.
    next: Mutex<NamedPipeServer>,
}

impl Listener for Pipes {
    fn accept(&self) -> Result<Box<dyn Connection>> {
        let mut next = self.next.lock().unwrap();
        runtime().block_on(next.connect())?;
        let connected = std::mem::replace(&mut *next, instance(&self.name, false)?);
        Ok(Box::new(Pipe(Arc::new(watch::Sender::new(Some(Arc::new(connected)))))))
    }
}

/// A conexão e os clones dela dividem o mesmo pipe, que vira `None` quando um deles a fecha.
struct Pipe(Arc<watch::Sender<Option<Arc<NamedPipeServer>>>>);

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let mut state = self.0.subscribe();
        let Some(pipe) = state.borrow_and_update().clone() else { return Ok(0) };
        runtime().block_on(async {
            loop {
                tokio::select! {
                    _ = state.changed() => return Ok(0),
                    ready = pipe.readable() => ready?,
                }
                match pipe.try_read(buf) {
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    r => return r,
                }
            }
        })
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        let Some(pipe) = self.0.borrow().clone() else { return Err(ErrorKind::BrokenPipe.into()) };
        runtime().block_on(async {
            loop {
                pipe.writable().await?;
                match pipe.try_write(buf) {
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    r => return r,
                }
            }
        })
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

impl Connection for Pipe {
    fn try_clone(&self) -> Result<Box<dyn Connection>> {
        Ok(Box::new(Pipe(self.0.clone())))
    }

    /// Só solta o pipe, sem desconectar o cliente: ele ainda lê o que foi escrito antes.
    fn close(&self) {
        self.0.send_replace(None);
    }
}
