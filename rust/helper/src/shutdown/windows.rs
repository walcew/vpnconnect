//! A parada no Windows: a do serviço, ou, para quem roda o Helper num terminal, Ctrl+C, Ctrl+Break ou o fechamento
//! da janela.

use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
use tokio::sync::Notify;

static SERVICE_STOP: Notify = Notify::const_new();

/// O pedido de parada que o serviço recebeu do Windows. Vale também se [`requested`] ainda não espera por ele.
pub fn request() {
    SERVICE_STOP.notify_one();
}

pub async fn requested() {
    let mut interrupted = ctrl_c().expect("Failed to register the Ctrl+C handler");
    let mut broken = ctrl_break().expect("Failed to register the Ctrl+Break handler");
    let mut closed = ctrl_close().expect("Failed to register the console close handler");

    tokio::select! {
        _ = interrupted.recv() => log::info!("Received Ctrl+C"),
        _ = broken.recv() => log::info!("Received Ctrl+Break"),
        _ = closed.recv() => log::info!("The console was closed"),
        _ = SERVICE_STOP.notified() => log::info!("Windows asked the service to stop"),
    }
}
