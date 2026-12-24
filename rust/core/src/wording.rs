//! As expressões da GUI e da CLI que citam o sistema (ADR 0008). As do sistema em uso ficam em `system`; são
//! macros para o `concat!` juntá-las ao texto na compilação, também no help.

#[cfg_attr(windows, path = "wording/windows.rs")]
mod system;

pub(crate) use system::*;
