//! A interrupção no macOS: o SIGINT.

use super::EXIT_INTERRUPTED;

/// Encerra o processo com `EXIT_INTERRUPTED`, sem mais nada.
pub fn exit_on_interrupt() {
    extern "C" fn on_interrupt(_: libc::c_int) {
        // SAFETY: `_exit` é async-signal-safe.
        unsafe { libc::_exit(EXIT_INTERRUPTED) }
    }
    // SAFETY: troca o tratador de SIGINT por uma função `extern "C"` que só chama `_exit`.
    unsafe {
        libc::signal(libc::SIGINT, on_interrupt as extern "C" fn(libc::c_int) as libc::sighandler_t);
    }
}

/// Roda `handler` em vez do que [`exit_on_interrupt`] faz. O SIGINT fica bloqueado neste processo e uma
/// thread o espera com `sigwait`: no tratador do sinal não daria para falar com o socket.
pub fn on_interrupt(handler: impl FnOnce() + Send + 'static) {
    // SAFETY: só manipula a máscara de sinais; as threads criadas depois herdam o bloqueio.
    let set = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    };
    std::thread::spawn(move || {
        let mut sig = 0;
        // SAFETY: `set` é um sigset válido e `sig` recebe o sinal.
        unsafe { libc::sigwait(&set, &mut sig) };
        handler();
    });
}
