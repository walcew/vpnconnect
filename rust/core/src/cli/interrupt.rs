//! A interrupção do comando por quem está no terminal (Ctrl-C). Como o sistema a entrega fica em `system`.

use std::sync::atomic::{AtomicBool, Ordering};

use super::output::EXIT_INTERRUPTED;

#[cfg_attr(windows, path = "interrupt/windows.rs")]
mod system;

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Com a interrupção em curso, quem chama para aqui: a saída é a dela, e não a do fim que ela causou.
pub fn yield_if_interrupted() {
    while INTERRUPTED.load(Ordering::SeqCst) {
        std::thread::park();
    }
}

/// Ctrl-C sai com 130 em qualquer ponto. Comando que precisa desfazer algo antes (ex.: cancelar
/// um login pendente) troca este tratador pelo seu, com [`runs`].
pub fn exits_130() {
    system::exit_on_interrupt();
}

/// Ctrl-C roda `cleanup`, numa thread comum onde dá para falar com o Helper, e sai com 130.
pub fn runs(cleanup: impl FnOnce() + Send + 'static) {
    system::on_interrupt(move || {
        INTERRUPTED.store(true, Ordering::SeqCst);
        cleanup();
        std::process::exit(EXIT_INTERRUPTED);
    });
}
