//! Observa trocas de rede e o wake do sleep e avisa quem chamou. Como o sistema os revela fica em
//! `system`.

#[cfg_attr(windows, path = "watch/windows.rs")]
mod system;

/// O tempo de máquina acordada, contado de um ponto fixo.
pub use system::awake;

/// Avisa `changed` a cada troca de rota default IPv4 e a cada wake; no Windows, também quando muda a interface por
/// onde ela sai. Avisos chegam em rajada: quem recebe agrupa.
pub async fn run(changed: impl Fn()) {
    system::run(changed).await
}
