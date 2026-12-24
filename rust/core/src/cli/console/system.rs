//! A saída no macOS: o terminal e quem redireciona leem UTF-8, e nada muda.

/// A linha de JSON como ela sai.
pub fn json(line: String) -> String {
    line
}

/// O que vai antes de um texto na stdout.
pub fn stdout_mark(_text: &str) -> &'static str {
    ""
}

/// O que vai antes de um texto na stderr.
pub fn stderr_mark(_text: &str) -> &'static str {
    ""
}
