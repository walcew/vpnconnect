//! O que a fachada faz fora da thread do estado: ouve os eventos, usa o Keychain e manda os pedidos ao
//! Helper.

use std::cell::Cell;
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::Instant;

use super::settings::HelperJob;
use super::{Action, Keychain, Patience};
use crate::helper_installer::{refuse_in_session, Installer};
use crate::helper_client::{self, Cause, Credentials, Incoming, Question, SessionEnd, Watched};
use crate::keychain::Item;
use crate::models::{ConnectionState, VpnProfile};
use crate::preconnect;
use crate::profile_store::{delete_secrets, has_session, DeleteProfileError};
use crate::settings_store::SettingsStore;

/// Entrega os estados do Helper à fachada, reabrindo o canal sempre que ele cai, e avisa se ele sumiu. Um
/// sinal em `woken` encurta a espera entre as tentativas.
pub(super) fn listen(socket: PathBuf, woken: Receiver<()>, patience: Patience, actions: Sender<Action>) {
    std::thread::spawn(move || {
        // A fachada foi solta e já não recebe ações.
        let closed = Cell::new(false);
        let pause = |delay| {
            if closed.get() {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(match woken.recv_timeout(patience(delay)) {
                Ok(()) => true,
                Err(RecvTimeoutError::Timeout) => false,
                // Sem quem acorde, a espera é a de sempre.
                Err(RecvTimeoutError::Disconnected) => {
                    std::thread::sleep(delay);
                    false
                }
            })
        };
        helper_client::watch(&socket, pause, |watched| {
            let action = match watched {
                Watched::Opened => Action::HelperOpened,
                Watched::Frame(Incoming::State { state, question, cause }) => Action::HelperState(state, question, cause),
                Watched::Frame(Incoming::Bandwidth(totals)) => Action::HelperTotals(totals, Instant::now()),
                Watched::Frame(Incoming::Expiring(expires_at)) => Action::Expiring(expires_at),
                Watched::Frame(Incoming::Log(line)) => Action::HelperLog(line),
                Watched::Gone => Action::HelperGone,
            };
            closed.set(actions.send(action).is_err());
        })
    });
}

enum HelperRequest {
    Connect(Box<VpnProfile>, Credentials, Option<String>),
    /// Encerra a Sessão deste Profile, e só a dele.
    Disconnect(String),
    Code(String),
    Status,
    /// Se este Profile tem a Sessão, para a exclusão dele.
    HasSession(String),
    /// Encerra a Sessão ou o login que houver, de quem for.
    EndSession,
}

/// O que vai para a thread do Keychain, que faz um por vez e na ordem.
enum KeychainJob {
    Prepare(u64, Box<VpnProfile>),
    Save { id: u64, profile_id: String, secrets: Vec<(Item, Vec<u8>)>, is_new: bool },
    Undo(SavedSecrets),
    Delete { id: u64, profile_id: String },
}

/// Os segredos que acabaram de entrar no Keychain. Só a senha entra no lugar de outra: as chaves, só na criação.
pub(super) struct SavedSecrets {
    pub profile_id: String,
    items: Vec<Item>,
    /// O que havia no lugar da senha, se deu para ler.
    pub previous: Result<Option<String>, String>,
}

impl SavedSecrets {
    fn undo(self, keychain: &Keychain) {
        // Se o Keychain recusar também isto, não há mais o que fazer.
        match self.previous {
            Ok(Some(password)) => {
                let _ = (keychain.set)(&self.profile_id, Item::Password, password.as_bytes());
            }
            Ok(None) => {
                for item in self.items {
                    let _ = (keychain.delete)(&self.profile_id, item);
                }
            }
            Err(_) => {}
        }
    }
}

/// Uma gravação ou exclusão em curso: ao fim dela, por onde for, desconta-a e avisa a fachada.
struct Writing<'a> {
    pending: &'a AtomicUsize,
    done: &'a Sender<Action>,
}

impl Drop for Writing<'_> {
    fn drop(&mut self) {
        self.pending.fetch_sub(1, SeqCst);
        let _ = self.done.send(Action::KeychainIdle);
    }
}

/// Os pedidos ao Helper, feitos um por vez e na ordem por uma thread própria: um Cancel nunca
/// chega ao Helper antes do `connect` que ele cancela. As senhas são lidas em outra, porque o Keychain
/// pode esperar pelo usuário e não pode segurar essa fila.
pub(super) struct Requests {
    queue: Sender<(u64, HelperRequest)>,
    keychain: Sender<KeychainJob>,
    /// `None` só confere o Helper.
    installer: Sender<Option<HelperJob>>,
    /// Há uma checagem na fila do instalador, ainda não começada: outra seria a mesma, e uma instalação
    /// esperaria todas.
    check_queued: Arc<AtomicBool>,
    /// O id da sheet cujo Save ou exclusão ainda pode ser desistido, ou 0. Quem o troca por 0 primeiro
    /// decide: o Cancel ou a thread do Keychain, que então entrega a senha gravada (desistido, ela a
    /// desfaz) ou apaga a senha.
    cancellable: Arc<AtomicU64>,
    /// Quantas gravações e exclusões de senha ainda não terminaram.
    writes: Arc<AtomicUsize>,
    /// O id do pedido (`connect` ou `disconnect`) que ainda pode ser desistido, ou 0. Quem o troca por 0
    /// primeiro decide: a thread dos pedidos, que então o manda, ou a desistência.
    unsent: Arc<AtomicU64>,
}

impl Requests {
    /// `wake` acorda o canal de eventos ao fim de uma instalação: o Helper novo já responde, e o canal
    /// poderia levar até `RECONNECT_MAX` para tentar de novo.
    pub fn start(keychain: Keychain, installer: Installer, requester: Requester, wake: Sender<()>, answers: Sender<Action>) -> Self {
        // A terceira thread: o diálogo de administrador segura a instalação, e a checagem pode demorar. Um
        // por vez e na ordem, para uma checagem antiga não cobrir o que veio depois.
        let (installer_queue, jobs_of_installer) = mpsc::channel::<Option<HelperJob>>();
        let checked = answers.clone();
        let helper_socket = requester.socket.clone();
        let check_queued = Arc::new(AtomicBool::new(false));
        let queued = check_queued.clone();
        std::thread::spawn(move || {
            for job in jobs_of_installer {
                // Uma pedida daqui em diante pode ver o que esta já não vê.
                if job.is_none() {
                    queued.store(false, SeqCst);
                }
                let done = job.map(|job| {
                    let step = match job {
                        HelperJob::Install => &installer.install,
                        HelperJob::Uninstall => &installer.uninstall,
                    };
                    // Pergunta ao Helper: a CLI pode ter conectado sem o evento ter chegado.
                    refuse_in_session(&helper_socket).and_then(|()| step()).map_err(|e| e.to_string())
                });
                if done.is_some() {
                    let _ = wake.send(());
                }
                let _ = checked.send(Action::HelperChecked { done, status: (installer.status)() });
            }
        });
        let (keychain_queue, jobs) = mpsc::channel();
        let cancellable = Arc::new(AtomicU64::new(0));
        let wanted = cancellable.clone();
        let writes = Arc::new(AtomicUsize::new(0));
        let writing = writes.clone();
        let done = answers.clone();
        let socket = requester.socket.clone();
        std::thread::spawn(move || {
            for job in jobs {
                let _writing = (!matches!(job, KeychainJob::Prepare(..))).then(|| Writing { pending: &writing, done: &done });
                let action = match job {
                    // As mesmas checagens da CLI. O OTP a fachada pede depois.
                    KeychainJob::Prepare(id, profile) => {
                        Action::Prepared { id, result: preconnect::resolve_credentials(&profile, &keychain.get, &keychain.get_key) }
                    }
                    KeychainJob::Save { id, profile_id, secrets, is_new } => {
                        if wanted.load(SeqCst) != id {
                            continue;
                        }
                        let previous = if is_new { Ok(None) } else { (keychain.get)(&profile_id) };
                        let result = secrets.iter().try_for_each(|(item, secret)| (keychain.set)(&profile_id, *item, secret));
                        let saved = SavedSecrets { profile_id, items: secrets.into_iter().map(|(item, _)| item).collect(), previous };
                        let kept = take(&wanted, id);
                        let result = match result {
                            Ok(()) if kept => Ok(saved),
                            result => {
                                // Uma gravação recusada pode já ter apagado a senha de antes.
                                saved.undo(&keychain);
                                let Err(e) = result else { continue };
                                Err(e)
                            }
                        };
                        Action::SecretsSaved { id, result }
                    }
                    KeychainJob::Undo(saved) => {
                        saved.undo(&keychain);
                        continue;
                    }
                    KeychainJob::Delete { id, profile_id } => {
                        // De novo, logo antes de apagar: a CLI pode ter conectado enquanto o pedido esperava.
                        let held = has_session(&socket, &profile_id);
                        // Apagar não tem volta: a partir daqui o Cancel já não vale.
                        if !take(&wanted, id) {
                            continue;
                        }
                        let result = if held {
                            Err(DeleteProfileError::SessionActive.into())
                        } else {
                            let _ = done.send(Action::DeletionStarted(id));
                            delete_secrets(&profile_id, &keychain.delete)
                        };
                        Action::SecretsDeleted { id, result }
                    }
                };
                let _ = done.send(action);
            }
        });
        let (queue, requests) = mpsc::channel();
        let unsent = Arc::new(AtomicU64::new(0));
        let taken = unsent.clone();
        std::thread::spawn(move || {
            for (id, request) in requests {
                let answer = match request {
                    HelperRequest::Connect(profile, creds, otp) => {
                        let result = requester.connect(&profile, &creds, otp.as_deref(), || take(&taken, id));
                        Action::Answer { id, result: result.map(|()| false) }
                    }
                    // O desistido responde como feito: ninguém mais espera por ele.
                    HelperRequest::Disconnect(owner) => {
                        let result = if take(&taken, id) { requester.end_session(Some(&owner)) } else { Ok(false) };
                        Action::Answer { id, result }
                    }
                    HelperRequest::Code(code) => Action::CodeSent { id, result: requester.send_code(&code) },
                    HelperRequest::HasSession(profile_id) => {
                        Action::SessionChecked { id, held: has_session(&requester.socket, &profile_id) }
                    }
                    HelperRequest::Status => {
                        let (state, question, cause) = requester.status();
                        Action::Status { id, state, question, cause }
                    }
                    HelperRequest::EndSession => {
                        let result = requester.end_session(None);
                        if let Err(e) = &result {
                            log::error!("Couldn’t end the session before quitting: {e}");
                        }
                        Action::SessionEnded { confirmed: result.is_ok() }
                    }
                };
                let _ = answers.send(answer);
            }
        });
        Self { queue, keychain: keychain_queue, installer: installer_queue, check_queued, cancellable, writes, unsent }
    }

    pub fn check_helper(&self) {
        if !self.check_queued.swap(true, SeqCst) {
            let _ = self.installer.send(None);
        }
    }

    /// Instala ou remove o Helper, e confere o que ficou.
    pub fn change_helper(&self, job: HelperJob) {
        let _ = self.installer.send(Some(job));
    }

    pub fn prepare(&self, id: u64, profile: VpnProfile) {
        let _ = self.keychain.send(KeychainJob::Prepare(id, Box::new(profile)));
    }

    /// Grava os segredos da sheet `id`.
    pub fn save_secrets(&self, id: u64, profile_id: String, secrets: Vec<(Item, Vec<u8>)>, is_new: bool) {
        self.cancellable.store(id, SeqCst);
        self.write(KeychainJob::Save { id, profile_id, secrets, is_new });
    }

    /// O primeiro passo da exclusão da sheet `id`, que o Cancel ainda desfaz.
    pub fn check_session(&self, id: u64, profile_id: String) {
        self.cancellable.store(id, SeqCst);
        self.push(id, HelperRequest::HasSession(profile_id));
    }

    pub fn delete_secrets(&self, id: u64, profile_id: String) {
        self.write(KeychainJob::Delete { id, profile_id });
    }

    /// Desiste do Save ou da exclusão da sheet `id`: o Keychain fica como estava. `false` se já não dá.
    pub fn cancel_editor(&self, id: u64) -> bool {
        take(&self.cancellable, id)
    }

    pub fn undo_secrets(&self, saved: SavedSecrets) {
        self.write(KeychainJob::Undo(saved));
    }

    fn write(&self, job: KeychainJob) {
        self.writes.fetch_add(1, SeqCst);
        let _ = self.keychain.send(job);
    }

    /// Há senha sendo gravada ou apagada; cada uma avisa no fim, por [`Action::KeychainIdle`].
    pub fn writing(&self) -> bool {
        self.writes.load(SeqCst) > 0
    }

    /// Encerra o que houver no ar, depois do que já está na fila; ninguém desiste deste pedido.
    pub fn end_session(&self) {
        self.push(0, HelperRequest::EndSession);
    }

    pub fn connect(&self, id: u64, profile: VpnProfile, creds: Credentials, otp: Option<String>) {
        self.unsent.store(id, SeqCst);
        self.push(id, HelperRequest::Connect(Box::new(profile), creds, otp));
    }

    /// Desiste do pedido `id`; `false` se ele já saiu para o Helper.
    pub fn cancel(&self, id: u64) -> bool {
        take(&self.unsent, id)
    }

    /// Desiste do que ainda não saiu, seja o que for.
    pub fn discard(&self) {
        self.unsent.store(0, SeqCst);
    }

    pub fn disconnect(&self, id: u64, owner: String) {
        self.unsent.store(id, SeqCst);
        self.push(id, HelperRequest::Disconnect(owner));
    }

    pub fn send_code(&self, id: u64, code: String) {
        self.push(id, HelperRequest::Code(code));
    }

    /// Pergunta o estado atual, para a tentativa do pedido `id`.
    pub fn status(&self, id: u64) {
        self.push(id, HelperRequest::Status);
    }

    fn push(&self, id: u64, request: HelperRequest) {
        let _ = self.queue.send((id, request));
    }
}

/// Só um dos lados consegue: ou o pedido sai, ou é cancelado.
fn take(pending: &AtomicU64, id: u64) -> bool {
    pending.compare_exchange(id, 0, SeqCst, SeqCst).is_ok()
}

/// O que um pedido precisa para falar com o Helper.
pub(super) struct Requester {
    pub settings: Result<SettingsStore, String>,
    pub socket: PathBuf,
}

impl Requester {
    /// O `connect`; o login segue pelos eventos. O DNS do fallback é lido aqui, com a Sessão anterior
    /// já encerrada, para não levar o da VPN dela.
    fn connect(&self, profile: &VpnProfile, creds: &Credentials, otp: Option<&str>, may_send: impl Fn() -> bool) -> Result<(), String> {
        let settings = self.settings.as_ref().ok().and_then(|s| s.get().ok()).unwrap_or_default();
        let dns_fallback = preconnect::fallback_dns_servers(settings.dns_fallback);
        // O usuário pode ter cancelado enquanto o pedido esperava a vez.
        if !may_send() {
            return Ok(());
        }
        let otp = profile.otp_to_send(otp);
        Ok(helper_client::connect(&self.socket, profile, creds, otp, &dns_fallback, settings.auto_reconnect)?)
    }

    fn send_code(&self, code: &str) -> Result<(), String> {
        Ok(helper_client::send_otp(&self.socket, code)?)
    }

    /// Encerra a Sessão deste Profile, ou a que houver; `true` se havia uma.
    fn end_session(&self, only: Option<&str>) -> Result<bool, String> {
        match helper_client::end_session(&self.socket, only)? {
            SessionEnd::NoSession(_) => Ok(false),
            SessionEnd::Ended(_) => Ok(true),
            SessionEnd::StillActive(message) => Err(message),
        }
    }

    fn status(&self) -> (ConnectionState, Option<Question>, Option<Cause>) {
        let failed = |e: String| (ConnectionState::Error { message: e }, None, None);
        match helper_client::status_frame(&self.socket) {
            Ok(frame) => match helper_client::parse_frame(&frame) {
                Some(Incoming::State { state, question, cause }) => (state, question, cause),
                _ => failed("Helper returned no state".into()),
            },
            Err(e) => failed(e.into()),
        }
    }
}
