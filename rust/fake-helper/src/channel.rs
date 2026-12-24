//! O lado do Helper no canal, para os Helpers falsos dos testes. Como cada sistema o faz fica em `system`.

use std::io::{Read, Result, Write};

#[cfg_attr(windows, path = "channel/windows.rs")]
mod system;

pub use system::{listen, wake};

/// Onde o Helper falso escuta, aberto por [`listen`]. Solto, ninguém mais conecta.
pub trait Listener: Send {
    /// Espera o próximo cliente.
    fn accept(&self) -> Result<Box<dyn Connection>>;
}

/// A conexão de um cliente.
pub trait Connection: Read + Write + Send {
    /// A mesma conexão, para ler numa thread e escrever de outra.
    fn try_clone(&self) -> Result<Box<dyn Connection>>;
    /// Fecha a conexão, inclusive para os clones, e solta quem está lendo.
    fn close(&self);
}
