mod browser_login;
mod checkpoint;
mod engine;
mod fortinet;
mod http;
mod net;
mod openvpn;
mod profile;
mod protocol;
mod server;
mod service;
mod session;
mod shutdown;
#[cfg(test)]
mod testing;
mod tls;
mod validation;

use std::future::Future;
use std::sync::Arc;

/// Emite uma linha como evento de log da sessão.
pub type LogFn = Arc<dyn Fn(String) + Send + Sync>;

fn main() {
    std::process::exit(service::main());
}

/// O Helper no ar até `shutdown`, o pedido de parada do sistema, voltar. Devolve o código de saída do processo.
#[tokio::main]
async fn run(shutdown: impl Future<Output = ()>) -> i32 {
    log::info!(
        "vpnconnect-helper v{} starting",
        env!("CARGO_PKG_VERSION")
    );

    // Ao pedido de parada, o server encerra a sessão ativa antes de voltar.
    if let Err(e) = server::run(shutdown).await {
        log::error!("Server error: {}", e);
        return 1;
    }

    log::info!("vpnconnect-helper stopped");
    0
}
