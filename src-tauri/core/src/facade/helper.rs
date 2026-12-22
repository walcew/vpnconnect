//! O que a fachada faz com o Helper, fora da thread do estado: ouve os eventos e manda os pedidos.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;

use super::{Action, Password};
use crate::helper_client::{self, End, Incoming};
use crate::models::VpnProfile;
use crate::preconnect;
use crate::settings_store::SettingsStore;

/// Entrega os estados do Helper à fachada, reabrindo o canal sempre que ele cai.
pub(super) fn listen(socket: PathBuf, actions: Sender<Action>) {
    std::thread::spawn(move || {
        helper_client::run_events(&socket, |incoming| {
            if let Incoming::State { state, .. } = incoming {
                let _ = actions.send(Action::HelperState(state));
            }
        })
    });
}

enum Request {
    Connect(Box<VpnProfile>),
    Disconnect,
}

/// Os pedidos ao Helper, feitos um por vez e na ordem por uma thread própria: um Cancel nunca
/// chega ao Helper antes do `connect` que ele cancela.
pub(super) struct Requests {
    queue: Sender<(u64, Request)>,
    /// O id do pedido mais novo, para não mandar um `connect` que já foi cancelado na fila.
    latest: Arc<AtomicU64>,
}

impl Requests {
    pub fn start(home: Requester, answers: Sender<Action>) -> Self {
        let (queue, requests) = mpsc::channel();
        let latest = Arc::new(AtomicU64::new(0));
        let newest = latest.clone();
        std::thread::spawn(move || {
            for (id, request) in requests {
                let result = match request {
                    Request::Connect(profile) => home.connect(&profile, || newest.load(Ordering::Relaxed) != id),
                    Request::Disconnect => home.disconnect(),
                };
                let _ = answers.send(Action::Answer { id, result });
            }
        });
        Self { queue, latest }
    }

    pub fn connect(&self, id: u64, profile: VpnProfile) {
        self.push(id, Request::Connect(Box::new(profile)));
    }

    pub fn disconnect(&self, id: u64) {
        self.push(id, Request::Disconnect);
    }

    fn push(&self, id: u64, request: Request) {
        self.latest.store(id, Ordering::Relaxed);
        let _ = self.queue.send((id, request));
    }
}

/// O que um pedido precisa ler antes de falar com o Helper.
pub(super) struct Requester {
    pub settings: Result<SettingsStore, String>,
    pub password: Password,
    pub socket: PathBuf,
}

impl Requester {
    /// As mesmas checagens da CLI e da GUI em Tauri e o `connect`. O login segue pelos eventos.
    fn connect(&self, profile: &VpnProfile, cancelled: impl Fn() -> bool) -> Result<(), String> {
        preconnect::check_otp_provided(profile, None)?;
        let creds = preconnect::resolve_credentials(profile, &self.password)?;
        let settings = self.settings.as_ref().ok().and_then(|s| s.get().ok()).unwrap_or_default();
        let dns_fallback = preconnect::fallback_dns_servers(settings.dns_fallback);
        // O Keychain pode ter esperado pelo usuário, que cancelou enquanto isso.
        if cancelled() {
            return Ok(());
        }
        Ok(helper_client::connect(&self.socket, profile, &creds, None, &dns_fallback, settings.auto_reconnect)?)
    }

    fn disconnect(&self) -> Result<(), String> {
        match helper_client::end_session(&self.socket)? {
            End::NoSession(_) | End::Ended(_) => Ok(()),
            End::StillActive(message) => Err(message),
        }
    }
}
