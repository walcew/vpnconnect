//! O que a fachada faz com o Helper, fora da thread do estado: ouve os eventos e manda os pedidos.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;

use super::{Action, PasswordLookup};
use crate::helper_client::{self, Credentials, Incoming, SessionEnd};
use crate::models::{ConnectionState, VpnProfile};
use crate::preconnect;
use crate::settings_store::SettingsStore;

/// Entrega os estados do Helper à fachada, reabrindo o canal sempre que ele cai, e avisa se ele sumiu.
pub(super) fn listen(socket: PathBuf, actions: Sender<Action>) {
    std::thread::spawn(move || {
        helper_client::watch(&socket, |incoming| {
            let action = match incoming {
                Some(Incoming::State { state, .. }) => Action::HelperState(state),
                Some(_) => return,
                None => Action::HelperGone,
            };
            let _ = actions.send(action);
        })
    });
}

enum HelperRequest {
    /// Só lê as credenciais, para a troca saber que não falta nada antes de encerrar a Sessão atual.
    Prepare(Box<VpnProfile>),
    Connect(Box<VpnProfile>, Option<Credentials>),
    Disconnect,
    Status,
}

/// Os pedidos ao Helper, feitos um por vez e na ordem por uma thread própria: um Cancel nunca
/// chega ao Helper antes do `connect` que ele cancela.
pub(super) struct Requests {
    queue: Sender<(u64, HelperRequest)>,
    /// O id do `connect` que ainda pode ser cancelado, ou 0. Quem o troca por 0 primeiro decide: a
    /// thread dos pedidos, que então o manda, ou o cancelamento.
    unsent: Arc<AtomicU64>,
}

impl Requests {
    pub fn start(requester: Requester, answers: Sender<Action>) -> Self {
        let (queue, requests) = mpsc::channel();
        let unsent = Arc::new(AtomicU64::new(0));
        let taken = unsent.clone();
        std::thread::spawn(move || {
            for (id, request) in requests {
                let answer = match request {
                    HelperRequest::Prepare(profile) => Action::Prepared { id, result: requester.credentials(&profile) },
                    HelperRequest::Connect(profile, creds) => {
                        Action::Answer { id, result: requester.connect(&profile, creds, || take(&taken, id)) }
                    }
                    HelperRequest::Disconnect => Action::Answer { id, result: requester.disconnect() },
                    HelperRequest::Status => Action::Status { id, state: requester.status() },
                };
                let _ = answers.send(answer);
            }
        });
        Self { queue, unsent }
    }

    pub fn prepare(&self, id: u64, profile: VpnProfile) {
        self.push(id, HelperRequest::Prepare(Box::new(profile)));
    }

    pub fn connect(&self, id: u64, profile: VpnProfile, creds: Option<Credentials>) {
        self.unsent.store(id, SeqCst);
        self.push(id, HelperRequest::Connect(Box::new(profile), creds));
    }

    /// Desiste do `connect` do pedido `id`; `false` se ele já saiu para o Helper.
    pub fn cancel(&self, id: u64) -> bool {
        take(&self.unsent, id)
    }

    pub fn disconnect(&self, id: u64) {
        self.push(id, HelperRequest::Disconnect);
    }

    /// Pergunta o estado atual, para a tentativa do pedido `id`.
    pub fn status(&self, id: u64) {
        self.push(id, HelperRequest::Status);
    }

    fn push(&self, id: u64, request: HelperRequest) {
        let _ = self.queue.send((id, request));
    }
}

/// Só um dos lados consegue: ou o `connect` sai, ou é cancelado.
fn take(unsent: &AtomicU64, id: u64) -> bool {
    unsent.compare_exchange(id, 0, SeqCst, SeqCst).is_ok()
}

/// O que um pedido precisa ler antes de falar com o Helper.
pub(super) struct Requester {
    pub settings: Result<SettingsStore, String>,
    pub password: PasswordLookup,
    pub socket: PathBuf,
}

impl Requester {
    /// As mesmas checagens da CLI e da GUI em Tauri.
    fn credentials(&self, profile: &VpnProfile) -> Result<Credentials, String> {
        preconnect::check_otp_provided(profile, None)?;
        preconnect::resolve_credentials(profile, &self.password)
    }

    /// O `connect`; o login segue pelos eventos. O DNS do fallback é lido aqui, com a Sessão anterior
    /// já encerrada, para não levar o da VPN dela.
    fn connect(&self, profile: &VpnProfile, creds: Option<Credentials>, may_send: impl Fn() -> bool) -> Result<(), String> {
        let creds = match creds {
            Some(creds) => creds,
            None => self.credentials(profile)?,
        };
        let settings = self.settings.as_ref().ok().and_then(|s| s.get().ok()).unwrap_or_default();
        let dns_fallback = preconnect::fallback_dns_servers(settings.dns_fallback);
        // O Keychain pode ter esperado pelo usuário, que cancelou enquanto isso.
        if !may_send() {
            return Ok(());
        }
        Ok(helper_client::connect(&self.socket, profile, &creds, None, &dns_fallback, settings.auto_reconnect)?)
    }

    fn disconnect(&self) -> Result<(), String> {
        match helper_client::end_session(&self.socket)? {
            SessionEnd::NoSession(_) | SessionEnd::Ended(_) => Ok(()),
            SessionEnd::StillActive(message) => Err(message),
        }
    }

    fn status(&self) -> ConnectionState {
        helper_client::status(&self.socket).unwrap_or_else(|e| ConnectionState::Error { message: e.into() })
    }
}
