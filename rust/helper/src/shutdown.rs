//! O pedido de parada do Helper. Como o sistema o entrega fica em `system`.

#[cfg_attr(windows, path = "shutdown/windows.rs")]
pub mod system;

/// Volta quando o sistema pede para o Helper parar.
pub async fn requested() {
    system::requested().await
}
