//! Observa trocas de rede e o wake do sleep e avisa quem chamou. Como o sistema os revela fica em
//! `system`.

#[cfg_attr(windows, path = "watch/windows.rs")]
mod system;

/// Avisa `changed` a cada troca de rota default IPv4 e a cada wake. Avisos chegam em rajada:
/// quem recebe agrupa.
pub async fn run(changed: impl Fn()) {
    system::run(changed).await
}
