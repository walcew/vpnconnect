//! A interrupção do comando por quem está no terminal (Ctrl-C). Como o sistema a entrega fica em `system`.

use super::output::EXIT_INTERRUPTED;

#[cfg_attr(windows, path = "interrupt/windows.rs")]
mod system;

/// Ctrl-C sai com 130 em qualquer ponto. Comando que precisa desfazer algo antes (ex.: cancelar
/// um login pendente) troca este tratador pelo seu, com [`runs`].
pub fn exits_130() {
    system::exit_on_interrupt();
}

/// Ctrl-C roda `cleanup`, numa thread comum onde dá para falar com o Helper, e sai com 130.
pub fn runs(cleanup: impl FnOnce() + Send + 'static) {
    system::on_interrupt(move || {
        cleanup();
        std::process::exit(EXIT_INTERRUPTED);
    });
}
