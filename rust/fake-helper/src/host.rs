//! O que os testes pedem ao sistema para montar um caso. Como cada um o faz fica em `system`.

#[cfg_attr(windows, path = "host/windows.rs")]
mod system;

pub use system::{fake_admin_prompt, fake_browser, interrupt, interruptible, lock, per_system, shown_dns, unlock};
