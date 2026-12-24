//! A escrita da CLI quando o texto tem o que não é ASCII, como o nome de um Profile ou o pedido de um gateway. O que um
//! sistema precisa para ele chegar inteiro a quem lê fica em `system`.

#[cfg_attr(windows, path = "console/windows.rs")]
mod system;

pub use system::{json, stderr_mark, stdout_mark};
