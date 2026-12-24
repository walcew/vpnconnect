//! A interrupção no Windows: Ctrl+C, Ctrl+Break e o fechamento do console, do logon ou do sistema.

use std::sync::{Mutex, PoisonError};

use windows_sys::core::BOOL;
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

use super::EXIT_INTERRUPTED;

type Handler = Box<dyn FnOnce() + Send>;

/// O que a interrupção roda. Depois da primeira fica vazio, e as seguintes não fazem nada.
static HANDLER: Mutex<Option<Handler>> = Mutex::new(None);

/// O sistema chama numa thread só para isto, onde dá para falar com o Helper.
unsafe extern "system" fn on_event(_event: u32) -> BOOL {
    let handler = HANDLER.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(handler) = handler {
        handler();
    }
    1
}

/// Encerra o processo com `EXIT_INTERRUPTED`, sem mais nada.
pub fn exit_on_interrupt() {
    on_interrupt(|| std::process::exit(EXIT_INTERRUPTED));
}

/// Roda `handler` em vez do que [`exit_on_interrupt`] faz.
pub fn on_interrupt(handler: impl FnOnce() + Send + 'static) {
    *HANDLER.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(handler));
    // SAFETY: registra uma função que vive tanto quanto o processo; registrada de novo, a repetida nem roda.
    unsafe { SetConsoleCtrlHandler(Some(on_event), 1) };
}
