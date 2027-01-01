//! A fachada da ponte (ADR 0006): o que uma casca nativa enxerga do Rust. A casca cria a
//! [`Facade`] com um observador, desenha cada [`Snapshot`] que chega nele e devolve ações. Nada
//! aqui é de um toolkit, e todo texto já vem pronto.

mod editor;
mod from_file;
mod helper;
mod log_buffer;
mod menu;
mod session;
mod settings;
mod snapshot;
mod throughput;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, FixedOffset, Utc};

use crate::helper_client::{Cause, Credentials, Question, Totals};
use crate::helper_installer::{HelperStatus, Installer};
use crate::keychain::Item;
use crate::models::{encode_invalid, is_web_url, ConnectionState, VpnProfile};
use crate::notices::{expiring_notice, SessionNotices, STILL_UP_NOTICE};
use crate::paths::write_atomic;
use crate::plain_text::plain;
use crate::profile_store::{secrets_gone, DeleteProfileError, ProfileStore};
use crate::settings_store::SettingsStore;
use crate::{cli, helper_client, keychain, ovpn, preconnect, profile_file};
use editor::{Editor, Phase};
pub use editor::*;
pub use from_file::{FixedField, FromFile, ScriptNotice};
use helper::{Requester, Requests, SavedSecrets};
use log_buffer::Log;
pub use log_buffer::{log_texts, LogLine, LogPage, LogTexts};
pub use menu::{app_menu_texts, AboutCredits, AppMenuTexts, Menu, MenuIcon, MenuProfile};
use session::{still_lacks_option, CertAsk, Ending, Session, Status, Step};
use settings::{HelperJob, Settings};
pub use settings::{HelperPanel, SettingsPanel, Switch};
pub use snapshot::*;
use throughput::History;
pub use throughput::{ChartPoint, Throughput};

/// Quem desenha. É chamado sempre da mesma thread do Rust, nunca a da casca, que leva o snapshot
/// para a thread dela.
#[uniffi::export(callback_interface)]
pub trait FacadeObserver: Send {
    fn on_snapshot(&self, snapshot: Snapshot);
    /// A banda da Sessão mudou. Vem antes do snapshot que a mostra ou a esconde.
    fn on_throughput(&self, throughput: Throughput);
    /// Abrir este endereço no navegador padrão, uma vez. Só chega http ou https.
    fn on_open_url(&self, url: String);
    /// Há um pedido novo: trazer a janela principal para a frente. Uma vez por pedido, antes do
    /// snapshot que o mostra.
    fn on_show_window(&self);
    /// Mostrar esta notificação do sistema, uma vez. Vem antes do snapshot do que a causou.
    fn on_notify(&self, title: String, body: String);
    /// Mostrar este aviso na janela, uma vez: algo que a pessoa pediu não saiu, e nada no snapshot o diz.
    fn on_alert(&self, alert: Alert);
    /// O log mudou: ler com [`Facade::log_since`]. Até essa leitura não chega outro aviso.
    fn on_log_changed(&self);
    /// O [`Facade::quit`] terminou: o app pode sair. Uma vez só.
    fn on_ready_to_quit(&self);
}

/// Um aviso com um botão só.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Alert {
    pub title: String,
    pub message: String,
    pub close: String,
}

/// O que muda o estado: as ações da casca e o que o Helper conta.
enum Action {
    /// A casca soltou a fachada.
    Close,
    SelectProfile(String),
    WindowOpened,
    Reload,
    Perform(Command),
    /// A resposta ao pedido `id` com o que a pessoa digitou.
    SubmitCode(u64, String),
    CancelRequest(u64),
    Trust(u64),
    /// A opção de login escolhida no pedido `id`.
    ChooseLoginOption(u64, String),
    /// O Save da sheet `id`, com a senha digitada.
    SaveProfile { id: u64, draft: ProfileDraft, password: String },
    /// A pessoa escolheu este arquivo para importar, de um dos dois formatos.
    ImportProfile { path: String },
    /// O que havia nele. `into` é a sheet que estava aberta na escolha.
    FileRead { into: Option<u64>, file: String, result: Result<ovpn::Import, String> },
    ExportProfile { profile_id: String, path: String },
    /// O arquivo não foi gravado, por este motivo.
    ExportFailed(String),
    CloseEditor(u64),
    /// O fim da gravação da senha e das chaves da sheet `id`.
    SecretsSaved { id: u64, result: Result<SavedSecrets, String> },
    AskDelete(u64),
    CancelDelete(u64),
    /// A confirmação da exclusão do Profile da sheet `id`.
    Delete(u64),
    /// A resposta do Helper à exclusão da sheet `id`: se o Profile tem a Sessão.
    SessionChecked { id: u64, held: bool },
    /// A senha da sheet `id` começou a ser apagada: o Cancel já não vale.
    DeletionStarted(u64),
    /// O fim da exclusão da senha e das chaves, na sheet `id`.
    SecretsDeleted { id: u64, result: Result<(), String> },
    /// O fim do envio do código do pedido `id`.
    CodeSent { id: u64, result: Result<(), String> },
    /// Um estado do canal de eventos do Helper, o que o login que falhou pergunta, se pergunta, e o
    /// `cause` de um `disconnected`.
    HelperState(ConnectionState, Option<Question>, Option<Cause>),
    /// O canal de eventos abriu.
    HelperOpened,
    /// A Sessão no ar expira neste instante (RFC 3339).
    Expiring(String),
    /// O canal não reabriu: não há Helper no ar.
    HelperGone,
    /// Os totais da Sessão no ar, com o instante em que chegaram.
    HelperTotals(Totals, Instant),
    /// Uma linha do log do Helper.
    HelperLog(String),
    ClearLog,
    /// As credenciais de uma tentativa, lidas para o pedido `id`.
    Prepared { id: u64, result: Result<Credentials, String> },
    /// O fim do pedido `id` ao Helper.
    Answer { id: u64, result: Result<bool, String> },
    /// O estado que o Helper informou à pergunta feita para a tentativa do pedido `id`.
    Status { id: u64, state: ConnectionState, question: Option<Question>, cause: Option<Cause> },
    /// Venceu o prazo da dica do push `id`.
    PushHintDue(u64),
    /// O estado do Helper e, no fim de uma instalação ou remoção, como ela terminou.
    HelperChecked { done: Option<Result<(), String>>, status: HelperStatus },
    /// Venceu o prazo para conferir de novo um Helper que não respondeu.
    RecheckHelper,
    Quit,
    /// O Helper encerrou o que havia no ar, ou, sem `confirmed`, não conseguiu ou não respondeu.
    SessionEnded { confirmed: bool },
    /// Terminou uma gravação ou exclusão de senha: o Quit pode estar à espera dela.
    KeychainIdle,
    /// Venceu o prazo do Quit.
    QuitDue,
}

/// Onde a fachada lê os dados do usuário e com que Helper fala. Os testes trocam tudo por um
/// diretório próprio.
struct Home {
    profiles: Result<ProfileStore, String>,
    settings: Result<SettingsStore, String>,
    keychain: Keychain,
    installer: Installer,
    socket: PathBuf,
    patience: Patience,
    after: Timer,
    clock: Clock,
}

/// Quanto o canal de eventos espera, de fato, no lugar de cada espera entre tentativas. Os testes a
/// esticam.
type Patience = Box<dyn Fn(Duration) -> Duration + Send>;
/// Chama [`Expire`] depois do prazo. Os testes guardam a chamada e a fazem quando querem.
type Timer = Box<dyn Fn(Duration, Expire) + Send>;
type Expire = Box<dyn FnOnce() + Send>;
/// Agora, no fuso do Mac. Os testes escolhem os dois.
type Clock = Box<dyn Fn() -> DateTime<FixedOffset> + Send>;

/// Um login sem push costuma acabar antes disso.
const PUSH_HINT_AFTER: Duration = Duration::from_secs(5);
/// O motivo de uma queda ou expiração sem o que a frase com a hora já diz. São os textos do Helper
/// (`helper/src`): o "Tunnel dropped: " dos Engines e o "Session expired" do prazo, que não diz mais nada.
fn beyond_the_hour(reason: &str) -> Option<String> {
    if reason == "Session expired" {
        return None;
    }
    let Some(rest) = reason.strip_prefix("Tunnel dropped: ") else { return Some(reason.into()) };
    let mut chars = rest.chars();
    chars.next().map(|first| first.to_uppercase().chain(chars).collect())
}

/// Uma checagem que venceu o prazo é repetida depois disto.
const RECHECK_AFTER: Duration = Duration::from_secs(5);

/// Quanto o Quit espera. O Helper encerra uma Sessão em cerca de 3 s, com o gateway mudo; mais que
/// isto só seguraria a pessoa, ou o logout do sistema.
const QUIT_AFTER: Duration = Duration::from_secs(10);

/// O Quit pedido: o que falta para o app sair.
#[derive(Default)]
struct Quit {
    /// O Helper respondeu ao último pedido de encerrar a Sessão, ou desistiu-se de esperá-lo.
    session_answered: bool,
    /// E confirmou que não há mais Sessão.
    confirmed: bool,
    /// Depois da resposta, ainda se esperou uma gravação.
    waited: bool,
    overdue: bool,
    answered: bool,
}

/// Um login em `Connecting` que pode receber um push do FortiToken: passado o prazo, o painel manda olhar o
/// telefone.
struct PushHint {
    /// O do prazo: o de um login anterior não vale neste.
    id: u64,
    profile_id: String,
    due: bool,
}

/// O cofre de senhas, pelo id do Profile: a senha e as chaves do OpenVPN. Cada chamada pode esperar pelo usuário, num diálogo do sistema.
struct Keychain {
    get: Box<dyn Fn(&str) -> Result<Option<String>, String> + Send>,
    set: Box<dyn Fn(&str, Item, &[u8]) -> Result<(), String> + Send>,
    delete: Box<dyn Fn(&str, Item) -> Result<(), String> + Send>,
}

/// As ações voltam na hora: quem as aplica é a thread da fachada, dona do estado. O que bloqueia roda
/// fora dela (o Keychain numa thread, o socket do Helper em outras duas) e devolve o resultado como ação.
///
/// A casca cria uma só e fica com ela o tempo todo. Solta, ela encerra as próprias threads; a que ouve o
/// Helper só percebe quando ele fala ou fecha o canal.
#[derive(uniffi::Object)]
pub struct Facade {
    actions: Sender<Action>,
    /// Quem escreve é a thread da fachada; a casca só lê, na thread dela.
    log: SharedLog,
}

impl Drop for Facade {
    fn drop(&mut self) {
        let _ = self.actions.send(Action::Close);
    }
}

type SharedLog = Arc<Mutex<Log>>;

fn locked(log: &SharedLog) -> MutexGuard<'_, Log> {
    log.lock().unwrap_or_else(|e| e.into_inner())
}

#[uniffi::export]
impl Facade {
    /// Abre os Profiles deste usuário; o primeiro snapshot chega em seguida ao observador.
    #[uniffi::constructor]
    pub fn new(observer: Box<dyn FacadeObserver>) -> Arc<Self> {
        let home = Home {
            profiles: ProfileStore::new(),
            settings: SettingsStore::new(),
            keychain: Keychain {
                get: Box::new(keychain::get_password),
                set: Box::new(keychain::set),
                delete: Box::new(keychain::delete),
            },
            installer: Installer::current(),
            socket: helper_client::socket_path(),
            patience: Box::new(|wait| wait),
            after: Box::new(|wait, expire| {
                std::thread::spawn(move || {
                    std::thread::sleep(wait);
                    expire();
                });
            }),
            clock: Box::new(|| chrono::Local::now().fixed_offset()),
        };
        Self::start(home, observer)
    }

    pub fn select_profile(&self, id: String) {
        let _ = self.actions.send(Action::SelectProfile(id));
    }

    /// A janela principal abriu, na primeira vez ou de novo: seleciona o Profile da Sessão, ou da última
    /// tentativa.
    pub fn window_opened(&self) {
        let _ = self.actions.send(Action::WindowOpened);
    }

    /// Aciona um botão do snapshot. O que não cabe mais no estado atual é ignorado.
    pub fn perform(&self, command: Command) {
        let _ = self.actions.send(Action::Perform(command));
    }

    /// Responde ao pedido `id` de um código (o OTP ou o do gateway).
    pub fn submit_code(&self, id: u64, code: String) {
        let _ = self.actions.send(Action::SubmitCode(id, code));
    }

    /// Confia no certificado do pedido `id`: grava o digest no Profile e conecta de novo.
    pub fn trust_certificate(&self, id: u64) {
        let _ = self.actions.send(Action::Trust(id));
    }

    /// Conecta com a opção de login escolhida no pedido `id`. Ela só é gravada no Profile quando a Sessão sobe.
    pub fn choose_login_option(&self, id: u64, option: String) {
        let _ = self.actions.send(Action::ChooseLoginOption(id, option));
    }

    /// Fecha o pedido `id` sem responder, o que cancela o login dele.
    pub fn cancel_request(&self, id: u64) {
        let _ = self.actions.send(Action::CancelRequest(id));
    }

    /// Grava o que está na sheet `id`: ela fecha, ou o snapshot diz o que impediu. A senha vazia mantém a
    /// que está no Keychain.
    pub fn save_profile(&self, id: u64, draft: ProfileDraft, password: String) {
        let _ = self.actions.send(Action::SaveProfile { id, draft, password });
    }

    /// Preenche a sheet de New Profile, aberta se preciso, com o Arquivo de Profile ou o .ovpn em `path`, ou diz nela
    /// por que não deu. Nada é gravado antes do Save.
    pub fn import_profile(&self, path: String) {
        let _ = self.actions.send(Action::ImportProfile { path });
    }

    /// Grava o Arquivo de Profile em `path`, por cima do que houver. Se não der, avisa por
    /// [`FacadeObserver::on_alert`].
    pub fn export_profile(&self, profile_id: String, path: String) {
        let _ = self.actions.send(Action::ExportProfile { profile_id, path });
    }

    /// Pede a confirmação para excluir o Profile da sheet `id`.
    pub fn ask_delete_profile(&self, id: u64) {
        let _ = self.actions.send(Action::AskDelete(id));
    }

    /// Fecha a confirmação sem excluir.
    pub fn cancel_delete_profile(&self, id: u64) {
        let _ = self.actions.send(Action::CancelDelete(id));
    }

    /// Exclui o Profile da sheet `id` e a senha dele. Só vale com a confirmação aberta.
    pub fn delete_profile(&self, id: u64) {
        let _ = self.actions.send(Action::Delete(id));
    }

    /// Fecha a sheet `id` sem gravar.
    pub fn close_editor(&self, id: u64) {
        let _ = self.actions.send(Action::CloseEditor(id));
    }

    /// Relê os Profiles e os ajustes, que a CLI também grava, e confere o Helper.
    pub fn reload(&self) {
        let _ = self.actions.send(Action::Reload);
    }

    /// Encerra a Sessão ou o login, venha de onde vier, e termina o que está gravando ou apagando; então
    /// chama [`FacadeObserver::on_ready_to_quit`], com ou sem sucesso, dentro de um prazo. Daqui em diante
    /// nenhuma outra ação vale. `false` se a fachada parou e ninguém vai responder: o app sai já.
    pub fn quit(&self) -> bool {
        self.actions.send(Action::Quit).is_ok()
    }

    /// As linhas do log de `after` em diante; `0` traz todas as guardadas.
    pub fn log_since(&self, after: u64) -> LogPage {
        locked(&self.log).since(after)
    }

    /// O log inteiro, como o Copy o leva.
    pub fn log_text(&self) -> String {
        locked(&self.log).text()
    }

    /// Apaga as linhas guardadas. Como a linha nova, chega pelo aviso do log.
    pub fn clear_log(&self) {
        let _ = self.actions.send(Action::ClearLog);
    }
}

impl Facade {
    fn start(home: Home, observer: Box<dyn FacadeObserver>) -> Arc<Self> {
        let (actions, inbox) = mpsc::channel();
        let answers = actions.clone();
        let log = SharedLog::default();
        let written = log.clone();
        std::thread::spawn(move || {
            let mut state = State::new(home, answers, written);
            let mut shown = state.snapshot();
            let mut throughput = state.throughput();
            observer.on_throughput(throughput.clone());
            observer.on_snapshot(shown.clone());
            // O id do último pedido que mostrou a janela.
            let mut raised = None;
            for action in inbox.into_iter().take_while(|a| !matches!(a, Action::Close)) {
                let from_shell = matches!(
                    action,
                    Action::SelectProfile(_)
                        | Action::WindowOpened
                        | Action::Reload
                        | Action::Perform(_)
                        | Action::SubmitCode(..)
                        | Action::CancelRequest(_)
                        | Action::Trust(_)
                        | Action::ChooseLoginOption(..)
                        | Action::SaveProfile { .. }
                        // E não o `ImportProfile`, que só começa a leitura.
                        | Action::FileRead { .. }
                        | Action::ExportProfile { .. }
                        | Action::CloseEditor(_)
                        | Action::AskDelete(_)
                        | Action::CancelDelete(_)
                        | Action::Delete(_)
                );
                let sample = matches!(action, Action::HelperTotals(..));
                let log = matches!(action, Action::HelperLog(_) | Action::ClearLog);
                // Um clique durante a espera não começa nada novo.
                if !(from_shell && state.quit.is_some()) {
                    state.apply(action);
                }
                let leaving = state.take_ready_to_quit();
                // Antes da saída, que pode levar um aviso junto.
                for (title, body) in state.notify.drain(..) {
                    observer.on_notify(title, body);
                }
                for alert in state.alerts.drain(..) {
                    observer.on_alert(alert);
                }
                if leaving {
                    observer.on_ready_to_quit();
                }
                if std::mem::take(&mut state.log_changed) {
                    observer.on_log_changed();
                }
                // O log não muda o resto da janela, e as linhas chegam em rajada.
                if log {
                    continue;
                }
                state.watch_delete_confirmation();
                state.settings.watch_confirmation(state.session.holder().is_some());
                state.watch_push_hint();
                if let Some(url) = state.open_url.take().filter(|url| is_web_url(url)) {
                    observer.on_open_url(encode_invalid(&url));
                }
                if let Some(id) = state.session.asking().map(|a| a.id()).filter(|id| raised != Some(*id)) {
                    raised = Some(id);
                    observer.on_show_window();
                }
                let reading = state.throughput();
                if reading != throughput {
                    throughput = reading;
                    observer.on_throughput(throughput.clone());
                }
                // Uma amostra não muda o resto da janela.
                if sample {
                    continue;
                }
                let snapshot = state.snapshot();
                // O estado repetido do Helper não é uma transição. Já a ação da casca sempre tem
                // resposta: é por ela que a lista volta ao que o snapshot diz.
                if !from_shell && snapshot == shown {
                    continue;
                }
                shown = snapshot;
                observer.on_snapshot(shown.clone());
            }
        });
        Arc::new(Self { actions, log })
    }
}

/// O estado, só da thread da fachada: ela aplica uma ação por vez, na ordem em que chegam.
struct State {
    store: Result<ProfileStore, String>,
    profiles: Result<Vec<VpnProfile>, String>,
    selected_id: Option<String>,
    /// A seleção inicial já foi decidida, pelo primeiro estado do Helper ou pelo usuário.
    settled: bool,
    session: Session,
    settings: Settings,
    helper: Requests,
    history: History,
    log: SharedLog,
    /// A casca ainda tem de ser avisada de que o log mudou.
    log_changed: bool,
    /// O endereço que a casca ainda tem de abrir.
    open_url: Option<String>,
    notices: SessionNotices,
    /// Um estado do Helper já foi lido. O primeiro conta o que já estava no ar, e não notifica.
    read: bool,
    /// As notificações que a casca ainda tem de mostrar: título e corpo.
    notify: Vec<(String, String)>,
    /// Os avisos que a casca ainda tem de mostrar.
    alerts: Vec<Alert>,
    push_hint: Option<PushHint>,
    /// O canal de eventos está aberto. Sem Helper, o aviso de que ele sumiu se repete a cada tentativa.
    channel_open: bool,
    editor: Option<Editor>,
    quit: Option<Quit>,
    /// O id da última sheet aberta.
    last_editor: u64,
    /// O id do último prazo pedido.
    last_timer: u64,
    after: Timer,
    clock: Clock,
    actions: Sender<Action>,
}

impl State {
    fn new(home: Home, answers: Sender<Action>, log: SharedLog) -> Self {
        let (wake, woken) = mpsc::channel();
        let (socket, events) = (home.socket.clone(), answers.clone());
        let mut state = Self {
            after: home.after,
            clock: home.clock,
            actions: answers.clone(),
            push_hint: None,
            channel_open: false,
            editor: None,
            quit: None,
            last_editor: 0,
            last_timer: 0,
            settings: Settings::new(home.settings.clone()),
            helper: Requests::start(home.keychain, home.installer, Requester { settings: home.settings, socket: home.socket }, wake, answers),
            store: home.profiles,
            profiles: Ok(Vec::new()),
            selected_id: None,
            settled: false,
            session: Session::new(),
            history: History::default(),
            log,
            log_changed: false,
            open_url: None,
            notices: SessionNotices::default(),
            read: false,
            notify: Vec::new(),
            alerts: Vec::new(),
        };
        state.reload();
        state.helper.check_helper();
        helper::listen(socket, woken, home.patience, events);
        state
    }

    fn apply(&mut self, action: Action) {
        match action {
            Action::Close => {}
            Action::SelectProfile(id) => {
                // Clicar na linha que já é a selecionada não escolhe nada. E a clicada pode ter sumido
                // numa releitura: fica a seleção de antes.
                if self.selected_id.as_ref() != Some(&id) && self.has(&id) {
                    self.selected_id = Some(id);
                    self.settled = true;
                }
            }
            Action::WindowOpened => {
                let current = self.session.current().map(str::to_string);
                self.selected_id = current.filter(|id| self.has(id)).or(self.selected_id.take());
            }
            Action::Reload => {
                self.reload();
                self.settings.read();
                self.helper.check_helper();
            }
            Action::Perform(Command::Connect { profile_id }) => self.connect(&profile_id),
            Action::Perform(Command::Disconnect) => self.disconnect(),
            Action::Perform(Command::OpenBrowser { profile_id }) => {
                // O botão de um login que já acabou não abre o de outro.
                if let Some((owner, Status::WaitingSignIn(url))) = self.session.live() {
                    self.open_url = (owner == profile_id).then(|| url.to_string());
                }
            }
            Action::Perform(Command::CancelConnect { profile_id }) => {
                // Com o Connect já no Helper, o Cancel é o Disconnect dele.
                if !self.session.cancel_waiting(&profile_id) && self.session.live().is_some_and(|(owner, _)| owner == profile_id) {
                    self.disconnect();
                }
            }
            Action::Perform(Command::ShowLog | Command::ImportProfile | Command::ExportProfile { .. }) => {}
            Action::Perform(Command::SetAutoReconnect { on }) => self.settings.change(|s| s.auto_reconnect = on),
            Action::Perform(Command::SetDnsFallback { on }) => self.settings.change(|s| s.dns_fallback = on),
            Action::Perform(Command::InstallHelper) => {
                if !self.helper_locked() && self.settings.start(HelperJob::Install) {
                    self.helper.change_helper(HelperJob::Install);
                }
            }
            Action::Perform(Command::AskUninstallHelper) => {
                if !self.helper_locked() {
                    self.settings.ask_uninstall();
                }
            }
            Action::Perform(Command::CancelUninstallHelper) => self.settings.cancel_uninstall(),
            Action::Perform(Command::UninstallHelper) => {
                if !self.helper_locked() && self.settings.confirm_uninstall() {
                    self.helper.change_helper(HelperJob::Uninstall);
                }
            }
            Action::Perform(Command::NewProfile) => self.open_editor(|id, _| Some(Editor::create(id))),
            Action::Perform(Command::EditProfile { profile_id, focus_networks }) => {
                self.reload();
                self.open_editor(|id, profiles| profiles.iter().find(|p| p.id == profile_id).map(|p| Editor::edit(id, p, focus_networks)));
            }
            Action::SaveProfile { id, draft, password } => self.save(id, draft, password),
            Action::ExportProfile { profile_id, path } => {
                // O que está gravado agora: a CLI pode ter mudado o Profile com o seletor aberto.
                let found = self.store.as_ref().map_err(Clone::clone).and_then(|store| store.get_by_id(&profile_id));
                let actions = self.actions.clone();
                std::thread::spawn(move || {
                    let content = found.and_then(|p| p.ok_or("This Profile was removed.".into())).and_then(|p| profile_file::content(&p));
                    let written = content.and_then(|content| write_atomic(Path::new(&path), &format!("{content:#}\n")).map_err(|e| format!("{e}.")));
                    if let Err(reason) = written {
                        let _ = actions.send(Action::ExportFailed(reason));
                    }
                });
            }
            Action::ExportFailed(reason) => {
                self.alerts.push(Alert { title: "Couldn’t export this Profile".into(), message: reason, close: "OK".into() });
            }
            Action::ImportProfile { path } => {
                let into = self.editor.as_ref().map(|e| e.id);
                let actions = self.actions.clone();
                // O arquivo pode estar na nuvem ou na rede, e demorar.
                std::thread::spawn(move || {
                    let bytes = std::fs::File::open(&path).and_then(profile_file::read).map_err(|e| format!("{e}."));
                    let result = bytes.and_then(|bytes| read_import(&bytes, Path::new(&path)));
                    let file = Path::new(&path).file_name().unwrap_or_default().to_string_lossy();
                    let _ = actions.send(Action::FileRead { into, file: shortened(&plain(&file)), result });
                });
            }
            Action::FileRead { into, file, result } => {
                if into.is_none() {
                    // Um pedido de login, ou outra sheet, chegou antes.
                    if !snapshot::can_open_editor(self.editor.as_ref(), &self.session) {
                        let message = "Close what is open in the window and import it again.".into();
                        self.alerts.push(Alert { title: format!("Couldn’t import “{file}”"), message, close: "OK".into() });
                        return;
                    }
                    self.open_editor(|id, _| Some(Editor::create(id)));
                }
                // Fechada durante a leitura, a sheet não volta, nem o arquivo dela vai para outra.
                let Some(editor) = self.editor.as_mut().filter(|e| into.is_none_or(|id| e.id == id) && e.imports()) else { return };
                match result {
                    Ok(import) => editor.fill(&file, import),
                    Err(reason) => editor.refuse(format!("Couldn’t import “{file}”. {reason}")),
                }
            }
            Action::CloseEditor(id) => {
                // Com o Keychain já mexido, o resto do Save ou da exclusão está na fila: ele termina.
                let busy = self.editor.as_ref().is_some_and(Editor::busy);
                if !busy || self.helper.cancel_editor(id) {
                    self.editor.take_if(|e| e.id == id);
                }
            }
            Action::SecretsSaved { id, result } => self.on_secrets_saved(id, result),
            Action::AskDelete(id) => self.ask_delete(id),
            Action::CancelDelete(id) => {
                let Some(editor) = self.editor.as_mut().filter(|e| e.id == id) else { return };
                if let Phase::Confirming { cancel_closes } = editor.phase {
                    editor.phase = Phase::Idle;
                    // A sheet aberta só para excluir: desistir volta à janela como estava.
                    if cancel_closes {
                        self.editor = None;
                    }
                }
            }
            Action::Delete(id) => self.delete(id),
            Action::Perform(Command::DeleteProfile { profile_id }) => {
                // Excluir pelo menu ou pela tecla. O Profile em uso nem abre a sheet.
                self.reload();
                if !self.session.uses(&profile_id) {
                    self.open_editor(|id, profiles| profiles.iter().find(|p| p.id == profile_id).map(|p| Editor::deleting(id, p)));
                }
            }
            Action::SessionChecked { id, held } => self.on_session_checked(id, held),
            Action::DeletionStarted(id) => {
                if let Some(editor) = self.editor.as_mut().filter(|e| e.id == id && matches!(e.phase, Phase::Deleting { .. })) {
                    editor.phase = Phase::Deleting { erasing: true };
                }
            }
            Action::SecretsDeleted { id, result } => self.on_secrets_deleted(id, result),
            Action::SubmitCode(id, code) => {
                if check_code(code.clone()).ready {
                    self.reload();
                    let step = self.session.submit_code(id, code.trim().into(), self.profiles.as_deref().unwrap_or_default());
                    self.run(step);
                }
            }
            Action::CancelRequest(id) => {
                let step = self.session.cancel_request(id);
                self.run(step);
            }
            Action::Trust(id) => self.trust(id),
            Action::ChooseLoginOption(id, option) => {
                self.reload();
                let step = self.session.choose_login_option(id, option, self.profiles.as_deref().unwrap_or_default());
                self.run(step);
            }
            Action::CodeSent { id, result } => self.session.on_code_sent(id, result),
            Action::HelperState(state, question, cause) => {
                let notices = self.notices.on_state(&state, cause);
                if std::mem::replace(&mut self.read, true) {
                    self.notify.extend(notices.into_iter().map(|(title, body)| (title.into(), body.into())));
                }
                if self.session.is_leftover(&state) {
                    return;
                }
                // Outra Sessão começou: autorizar o Keychain mais tarde não pode conectar esta.
                if state.profile_id().is_some() {
                    self.cancel_unsent();
                }
                // Nem um `disconnect` na fila, pedido para a anterior, pode sair depois dela.
                if self.session.is_another(&state) {
                    self.helper.discard();
                }
                let lost = self.lost(&state, cause);
                if let Some(id) = self.session.on_state(state, question, lost, (self.clock)()) {
                    self.helper.status(id);
                }
                self.open_url = self.session.take_url_to_open();
                // A Sessão pode ser de um Profile que a CLI acabou de criar.
                self.reload();
                if let Some(to) = self.session.take_option_to_save() {
                    self.keep_login_option(to);
                }
                if !std::mem::replace(&mut self.settled, true) {
                    let owner = self.session.live().map(|(id, _)| id.to_string());
                    self.selected_id = owner.filter(|id| self.has(id)).or(self.selected_id.take());
                }
            }
            Action::HelperOpened => {
                self.session.on_helper_opened();
                // Instalado, atualizado ou reiniciado fora do app.
                self.channel_open = true;
                self.helper.check_helper();
            }
            Action::HelperGone => {
                self.session.on_helper_gone();
                if std::mem::take(&mut self.channel_open) {
                    self.helper.check_helper();
                }
            }
            Action::HelperChecked { done, status } => {
                self.settings.on_checked(done, status);
                if self.settings.wants_recheck() {
                    let actions = self.actions.clone();
                    let recheck = move || {
                        let _ = actions.send(Action::RecheckHelper);
                    };
                    (self.after)(RECHECK_AFTER, Box::new(recheck));
                }
            }
            Action::RecheckHelper => self.helper.check_helper(),
            Action::Quit => self.begin_quit(),
            Action::SessionEnded { confirmed } => {
                if let Some(quit) = &mut self.quit {
                    (quit.session_answered, quit.confirmed) = (true, confirmed);
                }
            }
            Action::KeychainIdle => {}
            Action::QuitDue => {
                if let Some(quit) = &mut self.quit {
                    quit.overdue = true;
                }
            }
            Action::Expiring(expires_at) => {
                // shortcut: o fuso é o de agora; uma mudança de horário nos minutos do aviso erraria a hora.
                let notice = expiring_notice(&expires_at, (self.clock)().offset());
                self.notify.extend(notice.map(|(title, body)| (title, body.into())));
            }
            Action::HelperTotals(totals, at) => {
                if let Some(since) = self.up_since() {
                    self.history.push(since, totals, at);
                }
            }
            Action::HelperLog(text) => self.log_changed |= locked(&self.log).push((self.clock)(), &text),
            Action::ClearLog => self.log_changed |= locked(&self.log).clear(),
            Action::Prepared { id, result } => {
                let step = self.session.on_prepared(id, result);
                self.run(step);
            }
            Action::Answer { id, result } => {
                let step = self.session.on_answer(id, result);
                self.run(step);
            }
            Action::Status { id, state, question, cause } => {
                let lost = self.lost(&state, cause);
                self.session.on_status(id, state, question, lost);
            }
            Action::PushHintDue(id) => {
                if let Some(hint) = self.push_hint.as_mut().filter(|h| h.id == id) {
                    hint.due = true;
                }
            }
        }
    }

    fn begin_quit(&mut self) {
        if self.quit.is_some() {
            return;
        }
        self.quit = Some(Quit::default());
        let actions = self.actions.clone();
        let due = move || {
            let _ = actions.send(Action::QuitDue);
        };
        (self.after)(QUIT_AFTER, Box::new(due));
        // Desiste do que ainda não saiu, e a janela mostra o fim.
        self.disconnect();
        // Pergunta ao Helper, porque a CLI pode ter conectado sem o evento ter chegado.
        self.helper.end_session();
    }

    /// Uma vez, quando não falta mais nada para sair. A instalação do Helper não conta: quem a faz é o
    /// sistema, que segue sem o app.
    fn take_ready_to_quit(&mut self) -> bool {
        let writing = self.editor.as_ref().is_some_and(Editor::busy) || self.helper.writing();
        let Some(quit) = &mut self.quit else { return false };
        if quit.session_answered {
            quit.waited |= writing;
            // Outro cliente pode ter conectado enquanto o Quit esperava a gravação.
            if quit.waited && !writing {
                (quit.waited, quit.session_answered) = (false, false);
                self.helper.end_session();
            }
        }
        let ready = (quit.overdue || quit.session_answered && !writing) && !std::mem::replace(&mut quit.answered, true);
        // No prazo vencido, a confirmação pode ser de antes de outro cliente conectar.
        if ready && (quit.overdue || !quit.confirmed) && self.session.live().is_some() {
            let (title, body) = STILL_UP_NOTICE;
            self.notify.push((title.into(), body.into()));
        }
        ready
    }

    /// A queda ou a expiração que um `cause` declara. O Helper não manda a hora: vale a em que a Sessão
    /// saiu do ar (na Reconexão automática, antes de ela desistir) ou a em que a fachada soube, e nunca
    /// depois da expiração prevista, que com o Mac dormindo pode ter passado há horas.
    fn lost(&self, state: &ConnectionState, cause: Option<Cause>) -> Option<Ending> {
        let now = (self.clock)();
        let hour = |at: DateTime<FixedOffset>| at.format("%H:%M").to_string();
        let live = self.session.live();
        let reason = match state {
            ConnectionState::Error { message } => Some(message.as_str()),
            _ => None,
        };
        // Sem `cause` e com motivo, a reconexão desistiu (a rede do túnel reaberto não se aplicou, por
        // exemplo): é uma queda. O Disconnect pedido não traz motivo.
        let gave_up = matches!(live, Some((_, Status::Reconnecting(_)))) && reason.is_some();
        let cause = cause.or(gave_up.then_some(Cause::TunnelDropped))?;
        let why = reason.and_then(beyond_the_hour);
        let (cause, at) = match live {
            Some((_, Status::Reconnecting(Some(before)))) => match before.expired() {
                Some(due) => (Cause::Expired, due),
                None => (cause, before.at),
            },
            Some((_, Status::Connected(up))) if cause == Cause::Expired => {
                (cause, up.expires_at.map_or(now, |due| now.min(due.with_timezone(now.offset()))))
            }
            _ => (cause, now),
        };
        match cause {
            Cause::TunnelDropped => Some(Ending::Dropped(hour(at), why)),
            Cause::Expired => Some(Ending::Expired(hour(at), why)),
            Cause::LoginFailed => None,
        }
    }

    /// Pede o prazo quando começa um login que pode receber push, e o esquece quando ele sai de `Connecting`.
    fn watch_push_hint(&mut self) {
        let login = self
            .session
            .live()
            .filter(|(_, status)| matches!(status, Status::Connecting))
            .and_then(|(owner, _)| self.list().iter().find(|p| p.id == owner && p.may_push()))
            .map(|p| p.id.clone());
        if login.as_deref() == self.push_hint.as_ref().map(|h| h.profile_id.as_str()) {
            return;
        }
        self.push_hint = login.map(|profile_id| {
            self.last_timer += 1;
            let (id, actions) = (self.last_timer, self.actions.clone());
            let due = move || {
                let _ = actions.send(Action::PushHintDue(id));
            };
            (self.after)(PUSH_HINT_AFTER, Box::new(due));
            PushHint { id, profile_id, due: false }
        });
    }

    /// Desiste do `connect` que ainda não saiu para o Helper; `false` se não há um.
    fn cancel_unsent(&mut self) -> bool {
        let cancelled = self.session.connect_request().is_some_and(|id| self.helper.cancel(id));
        if cancelled {
            self.session.drop_request();
        }
        cancelled
    }

    fn helper_locked(&self) -> bool {
        self.settings.locked(self.session.holder().is_some())
    }

    fn connect(&mut self, profile_id: &str) {
        // Vale também para o duplo clique e para a troca, que não passam pelo botão.
        if self.settings.blocks_connect() {
            return;
        }
        // Um Profile que está sendo excluído não conecta.
        if self.editor.as_ref().is_some_and(|e| e.deletes(profile_id)) {
            return;
        }
        self.settled = true;
        // O Profile como está gravado agora, que a CLI pode ter mudado.
        self.reload();
        let Some(profile) = self.list().iter().find(|p| p.id == profile_id).cloned() else { return };
        // O login que nem saiu para o Helper não tem o que encerrar lá.
        if self.session.live().is_some_and(|(owner, _)| owner != profile_id) {
            self.cancel_unsent();
        }
        let step = self.session.connect(profile);
        self.run(step);
    }

    /// Grava o digest no Profile como ele está agora, que a CLI pode ter mudado, e conecta de novo.
    fn trust(&mut self, request: u64) {
        let Some((profile_id, CertAsk { digest, gateway, .. })) = self.session.take_certificate(request) else { return };
        self.reload();
        // Um Profile que a CLI apontou para outro gateway não recebe o digest deste.
        let same = |p: &&VpnProfile| p.id == profile_id && (p.host.as_str(), p.port) == (gateway.0.as_str(), gateway.1);
        let Some(mut profile) = self.list().iter().find(same).cloned() else { return };
        let Ok(store) = &self.store else { return };
        if !profile.trusted_certs.contains(&digest) {
            profile.trusted_certs.push(digest);
            if let Err(e) = store.save_profile(profile, None) {
                return self.session.fail(profile_id, format!("Couldn’t save the certificate: {e}"));
            }
        }
        // Sem Helper que sirva o `connect` não sai: o digest fica gravado, e o painel diz por que parou.
        if self.settings.blocks_connect() {
            return self.session.fail(profile_id, "The certificate was saved. Connect once the Helper is ready.".into());
        }
        self.connect(&profile_id);
    }

    /// Grava a opção de login com que a Sessão subiu no Profile como ele está agora, que a CLI pode ter mudado.
    /// Um que já não é o da escolha, ou que ganhou uma opção, fica como está.
    fn keep_login_option(&mut self, to: VpnProfile) {
        let Some(mut profile) = self.list().iter().find(|p| still_lacks_option(p, &to)).cloned() else { return };
        let Ok(store) = &self.store else { return };
        profile.realm = to.realm;
        // A Sessão está no ar: sem a opção gravada, o próximo Connect só pergunta de novo.
        if let Err(e) = store.save_profile(profile, None) {
            self.log_changed |= locked(&self.log).warn((self.clock)(), &format!("couldn’t save the login option: {e}"));
        }
        self.reload();
    }

    fn open_editor(&mut self, open: impl FnOnce(u64, &[VpnProfile]) -> Option<Editor>) {
        if !snapshot::can_open_editor(self.editor.as_ref(), &self.session) {
            return;
        }
        self.last_editor += 1;
        self.editor = open(self.last_editor, self.list());
    }

    /// Primeiro o que pode ser recusado, depois os segredos e por último o Profile: assim ele nunca
    /// fica gravado sem a senha que a pessoa digitou, nem sem as chaves do arquivo.
    fn save(&mut self, id: u64, draft: ProfileDraft, password: String) {
        let Some(editor) = self.editor.as_mut().filter(|e| e.id == id && matches!(e.phase, Phase::Idle)) else { return };
        editor.error = None;
        let with_password = draft.keeps_password(&password);
        let checked = self.store.as_ref().map_err(Clone::clone).and_then(|store| editor.merge(&draft, with_password, store));
        match checked {
            Err(reason) => editor.refuse(reason),
            Ok(profile) => {
                let secrets = editor.secrets(&draft, &password);
                if secrets.is_empty() {
                    self.write(&draft, false);
                } else {
                    self.helper.save_secrets(id, profile.id, secrets, editor.is_new);
                    editor.phase = Phase::Saving(draft, with_password);
                }
            }
        }
    }

    fn on_secrets_saved(&mut self, id: u64, result: Result<SavedSecrets, String>) {
        let Some(editor) = self.editor.as_mut().filter(|e| e.id == id) else { return };
        let Phase::Saving(draft, with_password) = std::mem::replace(&mut editor.phase, Phase::Idle) else { return };
        match result {
            Err(reason) => editor.refuse(reason),
            Ok(mut saved) => {
                if !self.write(&draft, with_password) {
                    if self.profiles.is_ok() && !self.has(&saved.profile_id) {
                        saved.previous = Ok(None);
                    }
                    self.helper.undo_secrets(saved);
                }
            }
        }
    }

    /// Grava o Profile da sheet e a fecha, ou mostra nela o que impediu, e devolve `false`.
    fn write(&mut self, draft: &ProfileDraft, with_password: bool) -> bool {
        let Some(editor) = &mut self.editor else { return false };
        let store = self.store.as_ref().map_err(Clone::clone);
        // De novo a partir do arquivo: a CLI pode tê-lo mudado enquanto o Keychain esperava.
        let result = store.and_then(|store| store.save_profile(editor.merge(draft, with_password, store)?, None));
        let (is_new, saved) = (editor.is_new, result.is_ok());
        match result {
            Err(reason) => editor.refuse(reason),
            Ok(profile) => {
                self.editor = None;
                if is_new {
                    self.selected_id = Some(profile.id);
                    self.settled = true;
                }
            }
        }
        self.reload();
        saved
    }

    fn ask_delete(&mut self, id: u64) {
        // O nome como está gravado agora, que a CLI pode ter mudado.
        self.reload();
        if let Some(editor) = self.editor.as_mut().filter(|e| e.id == id && !e.is_new && !e.busy()) {
            // Pedida pela sheet, o Cancel volta a ela.
            editor.phase = Phase::Confirming { cancel_closes: false };
            editor.error = None;
        }
    }

    /// Um Profile que entrou em uso, ou um login que pede algo, fecha a confirmação: ela não volta sozinha.
    fn watch_delete_confirmation(&mut self) {
        let Some(editor) = self.editor.as_mut().filter(|e| matches!(e.phase, Phase::Confirming { .. })) else { return };
        if self.session.uses(&editor.profile_id) || self.session.asking().is_some() {
            editor.phase = Phase::Idle;
        }
    }

    /// Antes de apagar, pergunta ao Helper: a CLI pode ter conectado sem o evento ter chegado.
    fn delete(&mut self, id: u64) {
        let Some(editor) = self.editor.as_mut().filter(|e| e.id == id && !e.is_new && !e.busy()) else { return };
        // O clique atrasado, com a confirmação já fechada porque o Profile entrou em uso, ainda diz por quê.
        if self.session.uses(&editor.profile_id) {
            return editor.refuse(DeleteProfileError::SessionActive.into());
        }
        if !matches!(editor.phase, Phase::Confirming { .. }) {
            return;
        }
        editor.phase = Phase::Deleting { erasing: false };
        editor.error = None;
        self.helper.check_session(id, editor.profile_id.clone());
    }

    /// A senha e as chaves saem primeiro: recusada a senha, nada foi apagado. O Profile sai depois, e só se o arquivo aceita
    /// escrita, para ele não ficar sem elas.
    fn on_session_checked(&mut self, id: u64, held: bool) {
        let Some(editor) = self.editor.as_mut().filter(|e| e.id == id && matches!(e.phase, Phase::Deleting { .. })) else { return };
        let checked = if held || self.session.uses(&editor.profile_id) {
            Err(DeleteProfileError::SessionActive.into())
        } else {
            self.store.as_ref().map_err(Clone::clone).and_then(ProfileStore::probe_write)
        };
        match checked {
            Ok(()) => self.helper.delete_secrets(id, editor.profile_id.clone()),
            Err(reason) => editor.refuse(reason),
        }
    }

    fn on_secrets_deleted(&mut self, id: u64, result: Result<(), String>) {
        let Some(editor) = self.editor.as_mut().filter(|e| e.id == id && matches!(e.phase, Phase::Deleting { .. })) else { return };
        let gone = secrets_gone(editor.engine());
        let profile_id = editor.profile_id.clone();
        let removed = result.and_then(|()| {
            if self.session.uses(&profile_id) {
                let in_use: String = DeleteProfileError::SessionActive.into();
                return Err(format!("{in_use} {gone}"));
            }
            let store = self.store.as_ref().map_err(Clone::clone);
            store.and_then(|store| store.delete(&profile_id)).map_err(|e| format!("{e}. {gone}"))
        });
        match removed {
            Ok(()) => {
                self.editor = None;
                self.session.forget(&profile_id);
            }
            Err(reason) => editor.refuse(reason),
        }
        self.reload();
    }

    fn disconnect(&mut self) {
        if self.cancel_unsent() {
            return;
        }
        let step = self.session.disconnect();
        self.run(step);
    }

    fn run(&mut self, step: Option<Step>) {
        match step {
            Some(Step::Prepare(id, profile)) => self.helper.prepare(id, profile),
            Some(Step::Connect(id, profile, creds, otp)) => {
                // Aqui, e não no clique: uma vez por `connect` que vai ao Helper, também depois de uma troca.
                if let Some(notice) = preconnect::extra_args_notice(&profile) {
                    self.log_changed |= locked(&self.log).warn((self.clock)(), &notice);
                }
                self.helper.connect(id, profile, creds, otp)
            }
            Some(Step::Disconnect(id, owner)) => self.helper.disconnect(id, owner),
            Some(Step::SendCode(id, code)) => self.helper.send_code(id, code),
            None => {}
        }
    }

    fn reload(&mut self) {
        self.profiles = self.store.as_ref().map_err(Clone::clone).and_then(ProfileStore::get_all);
        // Uma leitura que falhou não diz que o Profile sumiu.
        if self.profiles.is_ok() && !self.selected_id.as_ref().is_some_and(|id| self.has(id)) {
            self.selected_id = self.list().first().map(|p| p.id.clone());
        }
    }

    fn list(&self) -> &[VpnProfile] {
        self.profiles.as_deref().unwrap_or_default()
    }

    fn has(&self, id: &str) -> bool {
        self.list().iter().any(|p| p.id == id)
    }

    /// Quando começou a Sessão no ar; `None` fora dela, inclusive na Reconexão automática e no
    /// Disconnect, em que uma amostra atrasada não vale.
    fn up_since(&self) -> Option<DateTime<Utc>> {
        let (_, Status::Connected(up)) = self.session.live()? else { return None };
        Some(up.since)
    }

    fn throughput(&self) -> Throughput {
        match self.session.live() {
            Some((_, Status::Reconnecting(Some(before)))) => self.history.stopped(before.up.since),
            _ => self.history.view(self.up_since()),
        }
    }

    fn snapshot(&self) -> Snapshot {
        let hinted = self.push_hint.as_ref().filter(|h| h.due).map(|h| h.profile_id.as_str());
        snapshot::snapshot(self.profiles.as_deref(), self.selected_id.as_deref(), &self.session, hinted, self.editor.as_ref(), &self.settings)
    }
}

/// O que há num arquivo de um dos dois formatos, que se distinguem pelo conteúdo.
fn read_import(bytes: &[u8], path: &Path) -> Result<ovpn::Import, String> {
    let text = profile_file::decoded(bytes).ok_or(profile_file::UNREADABLE)?;
    if ovpn::recognize(&text) {
        ovpn::parse(&text, Some(path)).map_err(|refusal| refusal.to_string())
    } else if profile_file::is_json(&text) {
        profile_file::parse(bytes).map(Into::into)
    } else {
        Err(profile_file::UNKNOWN.into())
    }
}

/// O executável foi chamado como CLI. A casca pergunta antes de criar a aplicação (ADR 0003).
#[uniffi::export]
pub fn wants_cli() -> bool {
    cli::wants_cli()
}

/// Roda a CLI e encerra o processo com o código de saída dela.
#[uniffi::export]
pub fn run_cli() {
    // O pânico (stdout fechada no meio da saída, por exemplo) já se explicou na stderr. Sai com 101
    // como num executável Rust; atravessando a ponte, derrubaria o processo com um crash report.
    let code = std::panic::catch_unwind(cli::main).unwrap_or(101);
    std::process::exit(code.into())
}
