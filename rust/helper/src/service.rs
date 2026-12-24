//! Como o sistema põe o Helper no ar e o que ele aceita na linha de comando. O de cada um fica em `system`.

#[cfg_attr(windows, path = "service/windows.rs")]
mod system;

/// A entrada do executável. Devolve o código de saída do processo.
pub fn main() -> i32 {
    system::main()
}
