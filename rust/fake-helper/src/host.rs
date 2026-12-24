//! O que os testes pedem ao sistema para montar um caso. Como cada um o faz fica em `system`.

#[cfg_attr(windows, path = "host/windows.rs")]
mod system;

pub use system::{fake_admin_prompt, interrupt, interruptible, lock, shown_dns, unlock};
