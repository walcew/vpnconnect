mod browser_login;
mod checkpoint;
mod engine;
mod fortinet;
mod http;
mod net;
mod profile;
mod protocol;
mod server;
mod session;
mod shutdown;
#[cfg(test)]
mod testing;
mod tls;
mod validation;

use std::sync::Arc;

/// Emite uma linha como evento de log da sessão.
pub type LogFn = Arc<dyn Fn(String) + Send + Sync>;

#[tokio::main]
async fn main() {
    env_logger::init();
    log::info!(
        "vpnconnect-helper v{} starting",
        env!("CARGO_PKG_VERSION")
    );

    // Ao pedido de parada do sistema, o server encerra a sessão ativa antes de voltar.
    if let Err(e) = server::run(shutdown::requested()).await {
        log::error!("Server error: {}", e);
        std::process::exit(1);
    }

    log::info!("vpnconnect-helper stopped");
}
