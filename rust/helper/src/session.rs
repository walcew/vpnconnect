use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;
use tokio::sync::{broadcast, mpsc, Notify};
use tokio::task::JoinSet;

use crate::checkpoint::CheckPoint;
use crate::engine::{Credentials, Engine, Hopeless, LoginError, LoginOption, Tuning, Tunnel, TunnelError, Waiting};
use crate::fortinet::Fortinet;
use crate::net::{self, Os, Packets, TunnelConfig};
use crate::openvpn::OpenVpn;
use crate::profile::{Auth, EngineKind, Profile};
use crate::tls::{CertTrust, GatewayTls};
use crate::LogFn;

const GOOGLE_DNS: [Ipv4Addr; 2] = [Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(8, 8, 4, 4)];
/// Prazo do logout no disconnect pedido pelo usuário, despedida pelo túnel inclusive: gateway
/// mudo não segura a desconexão.
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(2);
/// Parte do `LOGOUT_TIMEOUT` da despedida pelo túnel antes de abortá-lo: TCP meio aberto não a segura.
const TUNNEL_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
/// Prazo do encerramento no SIGTERM: despedida e logout, com folga, bem abaixo dos 20 s
/// que o launchd espera antes do SIGKILL.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Resolução da velocidade que a GUI calcula; mais curto pesa sem ganho visível.
const BANDWIDTH_INTERVAL: Duration = Duration::from_secs(1);
/// Janela que agrupa a rajada de avisos de uma troca de rede num único refazer.
const NETWORK_SETTLE: Duration = Duration::from_secs(1);
/// Antecedência do aviso de expiração da sessão.
const EXPIRY_WARNING: Duration = Duration::from_secs(15 * 60);
/// Intervalo em que a expiração confere o relógio de parede.
const CLOCK_CHECK: Duration = Duration::from_secs(10);
/// Teto do OTP pedido no meio do login; folga sobre os códigos que se conhecem.
const MAX_OTP: usize = 256;

/// Prazos da Reconexão automática (ADR 0007); os testes os encurtam.
#[derive(Clone, Copy)]
pub struct Reconnect {
    /// Tempo de máquina acordada para o túnel voltar.
    pub window: Duration,
    /// Espera depois da primeira tentativa que falhou; dobra a cada falha até `max_wait`.
    pub first_wait: Duration,
    pub max_wait: Duration,
    /// Tempo de túnel de pé que recomeça a janela.
    pub stable: Duration,
    /// Logins silenciosos por janela.
    pub max_logins: u32,
}

impl Default for Reconnect {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(5 * 60),
            first_wait: Duration::from_secs(1),
            max_wait: Duration::from_secs(15),
            stable: Duration::from_secs(60),
            max_logins: 3,
        }
    }
}

/// Relógio de parede da sessão; o teste o adianta para simular o sleep do Mac.
type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;
/// Tempo de máquina acordada, que o repouso não faz andar.
type AwakeClock = Arc<dyn Fn() -> Duration + Send + Sync>;

/// Como uma sessão terminou.
enum End {
    /// Pedido do usuário (`disconnect` ou `cancel`).
    Stopped,
    /// Falha antes de conectar (login, túnel, camada de rede).
    Failed(String),
    /// O gateway recusou o login: `disconnected` com `cause: login-failed`.
    Refused(String),
    /// O gateway oferece várias opções de login e o Profile não diz qual: `disconnected` com `login_options`.
    NeedsOption(String, Vec<LoginOption>),
    /// Já conectada, caiu ou expirou.
    Lost(String, Cause),
    /// Já conectada, caiu por um motivo que outra conexão não resolve: sem Reconexão automática.
    Hopeless(String, Cause),
}

/// O túnel aberto pelo Engine: a configuração do gateway, os pacotes e a task.
type Opened = (TunnelConfig, Packets, Tunnel);

/// Razão do fim quando o gateway recusa a autenticação de um Profile sem login silencioso.
const SESSION_ENDED: &str = "The session ended at the gateway; connect again to log in";

/// A janela da Reconexão automática: até quando tentar e quantos logins silenciosos já houve nela.
struct Window {
    /// No relógio de máquina acordada.
    deadline: Duration,
    /// Os que deram certo e os que falharam depois de a senha sair.
    logins: u32,
    /// A espera antes da primeira tentativa da próxima queda, só depois de um túnel que a pede (`Tunnel::with_pause`): um
    /// que volta e logo cai não gira no ritmo da rede.
    pause: Option<Duration>,
}

/// Uma tentativa da reconexão que não trouxe o túnel de volta.
enum Retry {
    /// Falha de rede ou de prazo: tenta de novo depois da espera.
    Later(String),
    /// A reconexão desiste e a Sessão termina assim.
    GiveUp(End),
}

/// Por que a sessão terminou sem o usuário pedir. `TunnelDropped` e `Expired` são de uma sessão
/// conectada, e a GUI oferece reconectar; `LoginFailed` é a recusa do login, sem reconectar.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Cause {
    /// Túnel morto: sondagem sem resposta, conexão fechada ou sessão encerrada pelo gateway; na
    /// Reconexão automática, a janela acabou sem o túnel voltar ou o túnel caiu depois do teto de logins.
    TunnelDropped,
    /// Precisa de um login que o Helper não faz sozinho: chegou o `expires_at` (`auth-timeout` do
    /// gateway) ou, na Reconexão automática, o gateway recusou a autenticação ou a senha, ou pediu algo ao usuário.
    Expired,
    /// O gateway recusou o login (senha, OTP, push, provedor de identidade): nunca chegou a conectar.
    LoginFailed,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum State {
    Disconnected {
        /// Ausente numa desconexão normal.
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        /// sha256 hex do certificado recusado, quando a causa é certificado não confiável.
        #[serde(skip_serializing_if = "Option::is_none")]
        cert_digest: Option<String>,
        /// Quando uma sessão conectada caiu ou expirou, ou o gateway recusou o login; ausente nas
        /// outras falhas antes de conectar e na desconexão normal.
        #[serde(skip_serializing_if = "Option::is_none")]
        cause: Option<Cause>,
        /// As opções de login entre as quais a pessoa escolhe, na ordem do gateway, quando é essa a causa.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        login_options: Vec<LoginOption>,
    },
    Connecting {
        profile_id: String,
        /// A Reconexão automática traz de volta uma Sessão que já esteve `connected`; só sai quando true.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        resuming: bool,
    },
    /// Listener SAML de pé; a GUI abre `url` no navegador e o usuário faz o login lá.
    WaitingSaml {
        profile_id: String,
        url: String,
    },
    /// Push do FortiToken enviado; o usuário aprova no celular.
    WaitingPush {
        profile_id: String,
    },
    /// O gateway pediu um OTP no meio do login (Check Point por senha, OpenVPN); um cliente o manda com o
    /// comando `otp`. `prompt` é o texto do gateway.
    WaitingOtp {
        profile_id: String,
        prompt: String,
        /// O gateway pede que o código não apareça enquanto se digita; só sai quando true.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        hidden: bool,
    },
    Connected {
        profile_id: String,
        ip: Ipv4Addr,
        since: String,
        dns_servers: Vec<Ipv4Addr>,
        dns_suffixes: Vec<String>,
        expires_at: Option<String>,
        /// Todo o tráfego IPv4 da máquina passa pela VPN. Questão de privacidade: a GUI e a CLI
        /// avisam o usuário enquanto for verdade.
        full_tunnel: bool,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum Event {
    State(State),
    Log { line: String },
    /// Totais da sessão, em bytes de pacotes IP, a cada intervalo (também sem tráfego, para a GUI ver a velocidade cair a zero).
    Bandwidth { rx_bytes: u64, tx_bytes: u64 },
    /// A sessão expira em até `EXPIRY_WARNING`; sai uma vez por sessão.
    Expiring { expires_at: String },
}

/// Bytes IP que passaram pelo túnel desde o início da sessão (rx = do gateway, tx = para ele).
#[derive(Default)]
struct Traffic {
    rx: Arc<AtomicU64>,
    tx: Arc<AtomicU64>,
}

/// Repassa os pacotes de `from` para `to`, somando os bytes em `counter`. Termina quando
/// qualquer um dos lados fecha, o que propaga o fechamento para o outro lado do canal.
async fn pump(mut from: mpsc::Receiver<Vec<u8>>, to: mpsc::Sender<Vec<u8>>, counter: Arc<AtomicU64>) {
    loop {
        tokio::select! {
            packet = from.recv() => match packet {
                Some(packet) => {
                    counter.fetch_add(packet.len() as u64, Ordering::Relaxed);
                    if to.send(packet).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
            _ = to.closed() => break,
        }
    }
}

/// Troca o canal de pacotes por outro, de mesmo formato, que conta o que passa por ele.
// shortcut: um salto extra por pacote em cada sentido, para não mexer nos Engines; mover a contagem para o túnel de cada Engine se pesar.
fn meter(packets: Packets, traffic: &Traffic, tasks: &mut JoinSet<()>) -> Packets {
    let (os_tx, from_os) = mpsc::channel(256);
    let (to_os, os_rx) = mpsc::channel(256);
    tasks.spawn(pump(from_os, packets.tx, traffic.tx.clone()));
    tasks.spawn(pump(packets.rx, to_os, traffic.rx.clone()));
    Packets { tx: os_tx, rx: os_rx }
}

struct Inner {
    state: State,
    /// Presente enquanto uma sessão roda, do `connect` até o fim do teardown.
    cancel: Option<Arc<Notify>>,
    /// `disconnect` ou `cancel` já pedido nesta sessão; marcado sob o lock junto com o aviso,
    /// para o `drive` não anunciar `connected` depois de um cancelamento que chegou antes.
    stopping: bool,
    /// Por onde o OTP do `waiting-otp` chega ao Engine; só existe durante essa espera.
    otp: Option<tokio::sync::oneshot::Sender<String>>,
}

/// Dono do estado da VPN e da fonte de eventos do protocolo. Cada `connect` roda
/// numa task própria, que conduz o Engine e a camada de rede e emite os eventos.
pub struct Session {
    os: Arc<dyn Os>,
    trust: Arc<CertTrust>,
    inner: Mutex<Inner>,
    /// O que a camada de rede aplicou e ainda não foi desfeito.
    applied: Mutex<net::Applied>,
    events: broadcast::Sender<Event>,
    /// Troca de rede ou wake durante uma sessão conectada.
    network: Notify,
    tuning: Tuning,
    clock_check: Duration,
    expiry_warning: Duration,
    clock: Clock,
    awake: AwakeClock,
    bandwidth_interval: Duration,
    reconnect: Reconnect,
    /// O último `expires_at` avisado: a volta com a mesma autenticação não avisa de novo.
    warned: Mutex<Option<DateTime<Utc>>>,
}

impl Session {
    pub fn new(os: Arc<dyn Os>) -> Self {
        Self::build(os, CertTrust::system())
    }

    /// Só o teste injeta raízes próprias; a produção usa as do sistema.
    #[cfg(test)]
    pub fn with_trust(os: Arc<dyn Os>, trust: CertTrust) -> Self {
        Self::build(os, trust)
    }

    fn build(os: Arc<dyn Os>, trust: CertTrust) -> Self {
        net::recover(&*os);
        Self {
            os,
            trust: Arc::new(trust),
            inner: Mutex::new(Inner { state: State::Disconnected { reason: None, cert_digest: None, cause: None, login_options: Vec::new() }, cancel: None, stopping: false, otp: None }),
            applied: Mutex::default(),
            events: broadcast::channel(256).0,
            network: Notify::new(),
            tuning: Tuning::default(),
            clock_check: CLOCK_CHECK,
            expiry_warning: EXPIRY_WARNING,
            clock: Arc::new(Utc::now),
            awake: Arc::new(net::watch::awake),
            bandwidth_interval: BANDWIDTH_INTERVAL,
            reconnect: Reconnect::default(),
            warned: Mutex::new(None),
        }
    }

    /// Intervalo curto da banda, só para testes.
    #[cfg(test)]
    pub fn with_bandwidth_interval(mut self, interval: Duration) -> Self {
        self.bandwidth_interval = interval;
        self
    }

    /// Intervalos e prazos curtos dos Engines, só para testes.
    #[cfg(test)]
    pub fn with_tuning(mut self, tuning: Tuning) -> Self {
        self.tuning = tuning;
        self
    }

    /// Conferência curta do relógio de parede na expiração, só para testes.
    #[cfg(test)]
    pub fn with_clock_check(mut self, interval: Duration) -> Self {
        self.clock_check = interval;
        self
    }

    /// Antecedência curta do aviso de expiração, só para testes.
    #[cfg(test)]
    pub fn with_expiry_warning(mut self, warning: Duration) -> Self {
        self.expiry_warning = warning;
        self
    }

    /// Prazos curtos da Reconexão automática, só para testes.
    #[cfg(test)]
    pub fn with_reconnect(mut self, reconnect: Reconnect) -> Self {
        self.reconnect = reconnect;
        self
    }

    /// Relógio de parede controlado, só para testes.
    #[cfg(test)]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Relógio de máquina acordada controlado, só para testes.
    #[cfg(test)]
    pub fn with_awake_clock(mut self, awake: AwakeClock) -> Self {
        self.awake = awake;
        self
    }

    pub fn state(&self) -> State {
        self.inner.lock().unwrap().state.clone()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    pub fn emit(&self, event: Event) {
        // Sem assinantes o envio falha, o que é esperado.
        let _ = self.events.send(event);
    }

    fn log(&self, line: impl Into<String>) {
        let line = line.into();
        log::info!("{}", line);
        self.emit(Event::Log { line });
    }

    /// Estado e evento mudam sob o mesmo lock, para a ordem dos eventos seguir a do estado.
    fn set_state(inner: &mut Inner, events: &broadcast::Sender<Event>, state: State) {
        inner.state = state.clone();
        let _ = events.send(Event::State(state));
    }

    /// Começa a conexão e volta logo; o progresso chega pelos eventos de estado.
    pub fn connect(self: &Arc<Self>, mut profile: Profile, credentials: Credentials, auto_reconnect: bool) -> Result<(), String> {
        // Rede inválida recusa o connect antes de qualquer login, como o realm.
        profile.tunnel_networks = net::parse_tunnel_routes(&profile.tunnel_routes)?;
        let events = self.events.clone();
        let log: LogFn = Arc::new(move |line| {
            let _ = events.send(Event::Log { line });
        });
        let tls = Arc::new(GatewayTls::new(&profile, &self.trust, log.clone())?);
        match profile.engine {
            EngineKind::Fortinet => {
                let engine = Fortinet::new(&profile, tls.clone(), log, self.tuning)?;
                self.start(profile, engine, credentials, auto_reconnect, tls)
            }
            EngineKind::Checkpoint => {
                let engine = CheckPoint::new(&profile, tls.clone(), log, self.tuning)?;
                self.start(profile, engine, credentials, auto_reconnect, tls)
            }
            EngineKind::Openvpn => {
                let engine = OpenVpn::new(&profile, &credentials, log, self.tuning)?;
                self.start(profile, engine, credentials, auto_reconnect, tls)
            }
        }
    }

    /// Reserva a sessão e conduz o Engine numa task supervisionada.
    fn start<E: Engine + 'static>(self: &Arc<Self>, profile: Profile, mut engine: E, credentials: Credentials, auto_reconnect: bool, tls: Arc<GatewayTls>) -> Result<(), String> {
        let cancel = Arc::new(Notify::new());
        {
            let mut inner = self.inner.lock().unwrap();
            if inner.cancel.is_some() {
                return Err("A session is already active".into());
            }
            inner.cancel = Some(cancel.clone());
            inner.stopping = false;
            let connecting = State::Connecting { profile_id: profile.id.clone(), resuming: false };
            Self::set_state(&mut inner, &self.events, connecting);
        }
        let session = self.clone();
        tokio::spawn(async move {
            // A sessão roda numa task supervisionada: um pânico não deixa rede aplicada
            // nem a sessão presa em connecting/connected.
            let s = session.clone();
            let run = tokio::spawn(async move { s.drive(&profile, &mut engine, &credentials, auto_reconnect, &cancel).await });
            let mut login_options = Vec::new();
            let (reason, cause) = match run.await {
                Ok(End::Stopped) => (None, None),
                Ok(End::Failed(reason)) => (Some(reason), None),
                Ok(End::Refused(reason)) => (Some(reason), Some(Cause::LoginFailed)),
                Ok(End::NeedsOption(reason, options)) => {
                    login_options = options;
                    (Some(reason), None)
                }
                Ok(End::Lost(reason, cause) | End::Hopeless(reason, cause)) => (Some(reason), Some(cause)),
                Err(e) => {
                    session.teardown();
                    (Some(format!("Session task failed: {}", e)), None)
                }
            };
            if let Some(r) = &reason {
                session.log(format!("disconnected: {}", r));
            }
            let mut inner = session.inner.lock().unwrap();
            inner.cancel = None;
            inner.otp = None;
            // Só a recusa de certificado deste connect põe o digest no estado.
            let cert_digest = reason.as_ref().and_then(|_| tls.refused_digest());
            Self::set_state(&mut inner, &session.events, State::Disconnected { reason, cert_digest, cause, login_options });
        });
        Ok(())
    }

    /// Aviso do observador de rede (troca de rota default ou wake). Só conta com o /32 do gateway
    /// aplicado, mesmo antes do `connected`, ou durante a Reconexão automática; a rajada é agrupada na sessão.
    pub fn network_changed(&self) {
        let resuming = matches!(self.inner.lock().unwrap().state, State::Connecting { resuming: true, .. });
        if resuming || net::has_gateway_route(&self.applied) {
            self.network.notify_one();
        }
    }

    /// Volta quando a rede para de mudar por `NETWORK_SETTLE` depois de um aviso.
    async fn network_settled(&self) {
        self.network.notified().await;
        while tokio::time::timeout(NETWORK_SETTLE, self.network.notified()).await.is_ok() {}
    }

    pub fn disconnect(&self) {
        if !Self::stop(&mut self.inner.lock().unwrap()) {
            self.log("disconnect: no active session");
        }
    }

    /// Helper saindo (SIGTERM/SIGINT): para a sessão como o `disconnect` e espera o fim. Se ela não
    /// acabar no prazo, desfaz a rede direto, porque o processo vai sair de qualquer jeito.
    pub async fn shutdown(&self) {
        let mut events = self.subscribe();
        if !Self::stop(&mut self.inner.lock().unwrap()) {
            return;
        }
        self.log("shutdown: ending the active session");
        let ended = async {
            // `cancel` volta a None sob o lock antes do evento `disconnected`; Lagged só repete a checagem.
            while self.inner.lock().unwrap().cancel.is_some() {
                let _ = events.recv().await;
            }
        };
        if tokio::time::timeout(SHUTDOWN_TIMEOUT, ended).await.is_err() {
            self.log("shutdown: session did not end in time, undoing the network");
            self.teardown();
        }
    }

    /// Entrega ao Engine o OTP do `waiting-otp`; a sessão volta a `connecting` enquanto o gateway o confere.
    pub fn answer_otp(&self, otp: &str) -> Result<(), String> {
        let otp = otp.trim();
        // Vai ofuscado ao gateway, que só preserva ASCII: nada de controle nem fora do ASCII.
        if otp.is_empty() || otp.len() > MAX_OTP || !otp.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
            return Err("Invalid OTP".into());
        }
        let mut inner = self.inner.lock().unwrap();
        let (Some(answer), State::WaitingOtp { profile_id, .. }) = (inner.otp.take(), inner.state.clone()) else {
            return Err("No login is waiting for an OTP".into());
        };
        if answer.send(otp.to_string()).is_err() {
            return Err("No login is waiting for an OTP".into());
        }
        Self::set_state(&mut inner, &self.events, State::Connecting { profile_id, resuming: false });
        Ok(())
    }

    /// Cancela um login pendente (SAML, push, OTP, ainda conectando ou reconectando). Conectada ou sem sessão, nada muda.
    pub fn cancel(&self) {
        let stopped = {
            let mut inner = self.inner.lock().unwrap();
            matches!(inner.state, State::Connecting { .. } | State::WaitingSaml { .. } | State::WaitingPush { .. } | State::WaitingOtp { .. })
                && Self::stop(&mut inner)
        };
        if !stopped {
            self.log("cancel: no pending login");
        }
    }

    /// Avisa a sessão ativa para parar, sob o lock que o chamador segura. false sem sessão.
    fn stop(inner: &mut Inner) -> bool {
        let Some(cancel) = inner.cancel.clone() else { return false };
        inner.stopping = true;
        // notify_one guarda a permissão se a task ainda não estiver esperando.
        cancel.notify_one();
        true
    }

    /// Desfaz o que estiver aplicado na camada de rede, se houver.
    fn teardown(&self) {
        net::teardown(&*self.os, &self.applied);
    }

    fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    /// Volta quando o relógio de máquina acordada chega a `at`. O do tokio anda no repouso do Windows, e
    /// não no do macOS: ao fim da espera, confere o que ainda falta.
    async fn awake_until(&self, at: Duration) {
        loop {
            let left = at.saturating_sub((self.awake)());
            if left.is_zero() {
                return;
            }
            tokio::time::sleep(left).await;
        }
    }

    /// Conduz a sessão até o fim e diz como ela terminou.
    async fn drive<E: Engine>(&self, profile: &Profile, engine: &mut E, credentials: &Credentials, auto_reconnect: bool, cancel: &Notify) -> End {
        self.log(format!("connecting to {}:{}", profile.host, profile.port));
        // O prazo de autenticação conta do login: push e navegador podem levar minutos antes do túnel.
        let mut login_started = self.now();
        // Login que esperou o usuário (OTP, push, navegador) não se refaz em silêncio.
        let asked = AtomicBool::new(false);
        let waiting = |waiting: Waiting| {
            asked.store(true, Ordering::Relaxed);
            let state = match waiting {
                Waiting::Browser(url) => {
                    self.log("waiting for SAML login in the browser");
                    State::WaitingSaml { profile_id: profile.id.clone(), url }
                }
                Waiting::Push => {
                    self.log("waiting for push approval");
                    State::WaitingPush { profile_id: profile.id.clone() }
                }
                Waiting::Otp { prompt, hidden, answer } => {
                    self.log("waiting for the OTP the gateway asked for");
                    let mut inner = self.inner.lock().unwrap();
                    inner.otp = Some(answer);
                    Self::set_state(&mut inner, &self.events, State::WaitingOtp { profile_id: profile.id.clone(), prompt, hidden });
                    return;
                }
            };
            Self::set_state(&mut self.inner.lock().unwrap(), &self.events, state);
        };
        tokio::select! {
            r = engine.login(credentials, &waiting) => match r {
                Ok(()) => {}
                Err(LoginError::Refused(e)) => return End::Refused(e),
                Err(LoginError::NeedsOption(e, options)) => return End::NeedsOption(e, options),
                Err(error) => return End::Failed(error.reason()),
            },
            _ = cancel.notified() => return End::Stopped,
        };
        let opened = tokio::select! {
            r = engine.open_tunnel(login_started) => r,
            _ = cancel.notified() => {
                self.logout(&*engine, LOGOUT_TIMEOUT).await;
                return End::Stopped;
            }
        };
        let mut opened = match opened {
            Ok(t) => t,
            Err(TunnelError::Refused(e) | TunnelError::Unwanted(e) | TunnelError::Failed(e)) => {
                self.logout(&*engine, LOGOUT_TIMEOUT).await;
                return End::Failed(e);
            }
        };
        let otp = credentials.otp.as_deref().is_some_and(|o| !o.trim().is_empty());
        let silent = profile.auth == Auth::Password && !otp && !asked.load(Ordering::Relaxed);
        // A janela da reconexão em curso; nenhuma até a primeira queda.
        let mut current: Option<Window> = None;
        loop {
            let up = (self.awake)();
            let (reason, cause) = match self.serve(profile, &*engine, opened, cancel).await {
                End::Lost(reason, cause) if auto_reconnect => (reason, cause),
                end => return end,
            };
            if (self.awake)().saturating_sub(up) >= self.reconnect.stable {
                current = None;
            }
            let window = current.get_or_insert_with(|| Window { deadline: (self.awake)() + self.reconnect.window, logins: 0, pause: None });
            opened = match self.resume(profile, engine, credentials, silent, cause, reason, &mut login_started, window, cancel).await {
                Ok(opened) => opened,
                Err(end) => return end,
            };
            if opened.2.pauses() {
                window.pause = Some(self.longer(window.pause));
            }
        }
    }

    /// A espera que vem depois desta.
    fn longer(&self, wait: Option<Duration>) -> Duration {
        wait.map_or(self.reconnect.first_wait, |wait| (wait * 2).min(self.reconnect.max_wait))
    }

    /// Aplica a rede do túnel aberto, anuncia `connected` e acompanha o túnel até ele cair, expirar ou
    /// o usuário parar. Na volta, a rede já foi desfeita.
    async fn serve<E: Engine>(&self, profile: &Profile, engine: &E, opened: Opened, cancel: &Notify) -> End {
        let (mut config, packets, mut tunnel) = opened;
        let vpn_dns = !config.dns_servers.is_empty();
        // O fallback (DNS do sistema + Google) só entra sem DNS do gateway, para
        // resolvedores públicos não pegarem nomes internos do split DNS.
        if !vpn_dns && !profile.dns_fallback_servers.is_empty() {
            for s in profile.dns_fallback_servers.iter().chain(&GOOGLE_DNS) {
                if !config.dns_servers.contains(s) {
                    config.dns_servers.push(*s);
                }
            }
        }
        if !profile.dns_match_domains.is_empty() {
            config.dns_suffixes = profile.dns_match_domains.clone();
        }
        // Ao sair do `serve`, o JoinSet aborta o medidor e o emissor de banda.
        let mut tasks = JoinSet::new();
        let traffic = Traffic::default();
        let packets = meter(packets, &traffic, &mut tasks);
        self.log(format!(
            "routes from the gateway: {}",
            if config.full_tunnel { "full tunnel".to_string() } else { net::describe_routes(&config) }
        ));
        // As redes do Profile valem no lugar das rotas do gateway, inclusive da default e do full
        // tunnel: o usuário decide o que passa pela VPN, como `dns_match_domains` faz com o DNS.
        if !profile.tunnel_networks.is_empty() {
            config.routes = profile.tunnel_networks.clone();
            config.full_tunnel = false;
            self.log("using the Profile's networks instead of the gateway's routes");
        }
        for r in net::drop_gateway_routes(&mut config) {
            self.log(format!("ignoring advertised route {}/{}: it is the gateway's own address", r.addr, r.mask));
        }
        let full_tunnel = net::is_full_tunnel(&config);
        self.log(format!("routes through the tunnel: {}", net::describe_routes(&config)));
        if full_tunnel {
            let warning = "full tunnel: all of this machine's traffic goes through the VPN";
            log::warn!("{}", warning);
            self.emit(Event::Log { line: warning.into() });
        }
        match net::apply(&*self.os, &mut config, vpn_dns, packets, &self.applied) {
            Ok(None) => {}
            Ok(Some(warning)) => {
                log::warn!("{}", warning);
                self.log(warning);
            }
            Err(e) => {
                self.finish(tunnel, engine, true).await;
                return End::Failed(e);
            }
        }
        // Em full tunnel o `net::apply` põe o DNS da VPN para todos os nomes; o estado diz isso como
        // sempre disse o DNS global: sem sufixos.
        if full_tunnel && !config.dns_servers.is_empty() {
            self.log("full tunnel: the VPN DNS resolves every name");
            config.dns_suffixes.clear();
        }
        let stopped = {
            let mut inner = self.inner.lock().unwrap();
            if !inner.stopping {
                let connected = State::Connected {
                    profile_id: profile.id.clone(),
                    ip: config.ip,
                    since: rfc3339(self.now()),
                    dns_servers: config.dns_servers.clone(),
                    dns_suffixes: config.dns_suffixes.clone(),
                    expires_at: config.expires_at.map(rfc3339),
                    full_tunnel,
                };
                Self::set_state(&mut inner, &self.events, connected);
            }
            inner.stopping
        };
        if stopped {
            self.finish(tunnel, engine, true).await;
            return End::Stopped;
        }
        let events = self.events.clone();
        let mut ticker = tokio::time::interval(self.bandwidth_interval);
        tasks.spawn(async move {
            loop {
                ticker.tick().await;
                let _ = events.send(Event::Bandwidth {
                    rx_bytes: traffic.rx.load(Ordering::Relaxed),
                    tx_bytes: traffic.tx.load(Ordering::Relaxed),
                });
            }
        });

        let expiry = self.expiry(config.expires_at);
        tokio::pin!(expiry);
        let end = loop {
            tokio::select! {
                r = tunnel.closed() => break match tunnel.hopeless() {
                    Some(Hopeless::Tunnel) => End::Hopeless(r, Cause::TunnelDropped),
                    Some(Hopeless::Login) => End::Hopeless(r, Cause::Expired),
                    Some(Hopeless::Token) => End::Lost(r, Cause::Expired),
                    None => End::Lost(r, Cause::TunnelDropped),
                },
                _ = &mut expiry => break End::Lost("Session expired".into(), Cause::Expired),
                _ = cancel.notified() => break End::Stopped,
                _ = self.network_settled() => {
                    self.log("network changed: moving the gateway route to the current default and checking the tunnel");
                    if let Err(e) = net::rehome_gateway_route(&*self.os, config.gateway, &self.applied) {
                        self.log(format!("gateway route not restored, the tunnel may drop: {}", e));
                    }
                    tunnel.probe();
                }
            }
        };
        // Sem logout na queda nem na expiração: o gateway não responde, já encerrou a sessão ou já teve o
        // aviso do Engine que desistiu do túnel, e o prazo do logout só atrasaria o `disconnected`.
        self.finish(tunnel, engine, matches!(end, End::Stopped)).await;
        end
    }

    /// Traz de volta a Sessão cujo túnel caiu ou cuja autenticação expirou (ADR 0007), ou diz como ela
    /// terminou. `silent` permite refazer o login com as credenciais do `connect`.
    #[allow(clippy::too_many_arguments)]
    async fn resume<E: Engine>(
        &self,
        profile: &Profile,
        engine: &mut E,
        credentials: &Credentials,
        silent: bool,
        cause: Cause,
        reason: String,
        login_started: &mut DateTime<Utc>,
        window: &mut Window,
        cancel: &Notify,
    ) -> Result<Opened, End> {
        let expired = matches!(cause, Cause::Expired);
        if expired && !silent {
            return Err(End::Lost(reason, cause));
        }
        if window.logins >= self.reconnect.max_logins {
            return Err(self.too_many_logins());
        }
        {
            let mut inner = self.inner.lock().unwrap();
            if !inner.stopping {
                Self::set_state(&mut inner, &self.events, State::Connecting { profile_id: profile.id.clone(), resuming: true });
            }
        }
        self.log(format!("reconnecting: {}", reason));
        tokio::select! {
            r = self.retry(engine, credentials, silent, expired, reason, login_started, window) => r,
            _ = cancel.notified() => {
                self.logout(&*engine, LOGOUT_TIMEOUT).await;
                Err(End::Stopped)
            }
        }
    }

    /// Tenta até o túnel voltar, a reconexão desistir ou a janela acabar: a primeira tentativa na hora, salvo com
    /// `Window::pause`, as seguintes depois de uma espera que dobra, ou logo depois de uma troca de rede.
    #[allow(clippy::too_many_arguments)]
    async fn retry<E: Engine>(
        &self,
        engine: &mut E,
        credentials: &Credentials,
        silent: bool,
        expired: bool,
        reason: String,
        login_started: &mut DateTime<Utc>,
        window: &mut Window,
    ) -> Result<Opened, End> {
        // Na expiração a autenticação já acabou: direto ao login.
        let mut need_login = expired;
        let (deadline, mut last) = (window.deadline, reason);
        // A pausa nunca toma todo o resto da janela: a queda tem ao menos uma tentativa.
        let mut wait = window.pause.map(|pause| pause.min(deadline.saturating_sub((self.awake)()) / 2));
        loop {
            if let Some(wait) = wait {
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = self.network_settled() => self.log("network changed: trying to reconnect now"),
                    _ = self.awake_until(deadline) => break,
                }
            }
            wait = Some(self.longer(wait));
            let attempt = tokio::select! {
                biased;
                r = self.attempt(engine, credentials, silent, &mut need_login, login_started, window) => r,
                _ = self.awake_until(deadline) => break,
            };
            match attempt {
                Ok(opened) => return Ok(opened),
                Err(Retry::GiveUp(end)) => return Err(end),
                Err(Retry::Later(e)) => last = e,
            }
            self.log(format!("reconnect attempt failed: {}", last));
        }
        Err(End::Lost(format!("Could not reconnect: {}", last), Cause::TunnelDropped))
    }

    /// Uma tentativa: abre o túnel com a autenticação que o Engine tem e, se o gateway a recusa e
    /// `silent` permite, refaz o login e abre de novo.
    async fn attempt<E: Engine>(
        &self,
        engine: &mut E,
        credentials: &Credentials,
        silent: bool,
        need_login: &mut bool,
        login_started: &mut DateTime<Utc>,
        window: &mut Window,
    ) -> Result<Opened, Retry> {
        let mut fresh = false;
        loop {
            if *need_login {
                if window.logins >= self.reconnect.max_logins {
                    return Err(Retry::GiveUp(self.too_many_logins()));
                }
                let started = self.now();
                self.silent_login(engine, credentials, &mut window.logins).await?;
                self.log("logged in again with the saved password");
                (*need_login, *login_started, fresh) = (false, started, true);
            }
            match engine.open_tunnel(*login_started).await {
                Ok(opened) => return Ok(opened),
                // A recusa logo depois de um login novo fica para a próxima tentativa, sem outro login agora.
                Err(TunnelError::Refused(e)) if fresh => return Err(Retry::Later(e)),
                Err(TunnelError::Refused(e)) if silent => {
                    self.log(format!("{}: logging in again", e));
                    *need_login = true;
                }
                Err(TunnelError::Refused(e)) => {
                    self.log(e);
                    return Err(Retry::GiveUp(End::Lost(SESSION_ENDED.into(), Cause::Expired)));
                }
                Err(TunnelError::Unwanted(e)) => return Err(Retry::GiveUp(End::Lost(format!("Could not reconnect: {}", e), Cause::TunnelDropped))),
                Err(TunnelError::Failed(e)) => return Err(Retry::Later(e)),
            }
        }
    }

    /// Refaz o login com as credenciais do `connect` sem nunca esperar o usuário: se o gateway pede
    /// navegador, push, código ou a escolha da opção de login, a reconexão desiste, sem estado `waiting-*`.
    /// `logins` conta os da janela.
    async fn silent_login<E: Engine>(&self, engine: &mut E, credentials: &Credentials, logins: &mut u32) -> Result<(), Retry> {
        let asked = Mutex::new(None);
        let abort = Notify::new();
        // Soltar o `Waiting` já encerra a espera do OTP; o `abort` para as outras.
        let waiting = |waiting: Waiting| {
            let what = match waiting {
                Waiting::Browser(_) => "a browser login",
                Waiting::Push => "a push approval",
                Waiting::Otp { .. } => "an OTP code",
            };
            *asked.lock().unwrap() = Some(what);
            abort.notify_one();
        };
        let r = tokio::select! {
            r = engine.login(credentials, &waiting) => r,
            _ = abort.notified() => Ok(()),
        };
        let what = asked.lock().unwrap().take().or(match r {
            Err(LoginError::NeedsOtp(_)) => Some("an OTP code"),
            Err(LoginError::NeedsOption(..)) => Some("a login option"),
            Err(LoginError::Unsupported(_)) => Some("a step that is not supported"),
            _ => None,
        });
        if let Some(what) = what {
            self.log(format!("automatic login needs {}: giving up", what));
            return Err(Retry::GiveUp(End::Lost(format!("The gateway asked for {} to log in again; connect again", what), Cause::Expired)));
        }
        if matches!(r, Ok(()) | Err(LoginError::Spent(_))) {
            *logins += 1;
        }
        match r {
            Ok(()) => Ok(()),
            Err(LoginError::Spent(e)) if *logins >= self.reconnect.max_logins => {
                Err(Retry::GiveUp(End::Lost(format!("Could not reconnect after {} automatic logins: {}", logins, e), Cause::TunnelDropped)))
            }
            Err(LoginError::Unwanted(e)) => Err(Retry::GiveUp(End::Lost(format!("Could not reconnect: {}", e), Cause::TunnelDropped))),
            Err(LoginError::Refused(e)) => {
                self.log(format!("automatic login refused: {}", e));
                // Nunca outra tentativa: repetir a senha recusada pode bloquear a conta.
                Err(Retry::GiveUp(End::Lost("The gateway refused the saved password; connect again".into(), Cause::Expired)))
            }
            Err(LoginError::MaybeRefused(e)) => {
                self.log(format!("automatic login without an answer: {}", e));
                Err(Retry::GiveUp(End::Lost("The gateway may have refused the saved password; connect again".into(), Cause::Expired)))
            }
            Err(error) => Err(Retry::Later(error.reason())),
        }
    }

    fn too_many_logins(&self) -> End {
        End::Lost(format!("The tunnel kept dropping after {} automatic logins; connect again", self.reconnect.max_logins), Cause::TunnelDropped)
    }

    /// Emite `expiring` na antecedência do aviso e volta no horário de expiração (nunca, sem
    /// horário). Além de dormir até o próximo prazo, confere o relógio de parede a cada
    /// `CLOCK_CHECK`: o relógio monotônico para durante o sleep do macOS, e assim o aviso e a
    /// expiração saem no primeiro tick depois de acordar.
    async fn expiry(&self, expires_at: Option<DateTime<Utc>>) {
        let Some(at) = expires_at else { return std::future::pending().await };
        let warn_at = at - chrono::Duration::from_std(self.expiry_warning).unwrap_or_default();
        let mut warned = *self.warned.lock().unwrap() == Some(at);
        let mut tick = tokio::time::interval(self.clock_check);
        loop {
            let now = self.now();
            if now >= at {
                return;
            }
            if !warned && now >= warn_at {
                warned = true;
                *self.warned.lock().unwrap() = Some(at);
                self.emit(Event::Expiring { expires_at: rfc3339(at) });
            }
            let next = if warned { at } else { warn_at };
            tokio::select! {
                _ = tokio::time::sleep((next - now).to_std().unwrap_or_default()) => {}
                _ = tick.tick() => {}
            }
        }
    }

    /// Fecha o túnel (com despedida), desfaz a rede e, com `logout`, encerra a sessão no gateway.
    /// Despedida e logout dividem o `LOGOUT_TIMEOUT`.
    async fn finish<E: Engine>(&self, tunnel: Tunnel, engine: &E, logout: bool) {
        let started = tokio::time::Instant::now();
        tunnel.close(TUNNEL_CLOSE_TIMEOUT).await;
        self.teardown();
        if logout {
            self.logout(engine, LOGOUT_TIMEOUT.saturating_sub(started.elapsed())).await;
        }
    }

    async fn logout<E: Engine>(&self, engine: &E, deadline: Duration) {
        match tokio::time::timeout(deadline, engine.logout()).await {
            Ok(Ok(())) => self.log("logged out"),
            Ok(Err(e)) => self.log(format!("logout failed: {}", e)),
            Err(_) => self.log("logout timed out"),
        }
    }
}

fn rfc3339(t: chrono::DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use serde_json::{json, Value};

    use crate::net::Route;
    use super::{Clock, Reconnect, Session};
    use crate::testing::fake_gateway::*;
    use crate::testing::fake_os::{Failure, FakeOs, OsCall, FIRST_VIA, NEW_VIA};
    use crate::testing::{allow_all, assert_counts_from_the_login, client, disconnect, quick_reconnect, start_session, SAML_PORTS, start_with_bandwidth_interval, start_with_keepalive, start_with_os, start_with_push_timeout, start_with_roots, Client};

    fn connect_cmd(gw: &FakeGateway, password: &str) -> Value {
        json!({"v": 2, "cmd": "connect", "profile": gw.profile(), "password": password, "otp": null})
    }

    /// Manda o connect e espera `connecting` e o estado seguinte.
    async fn connect_with(c: &mut Client, gw: &FakeGateway, password: &str) -> Value {
        connect_with_otp(c, gw, password, None).await
    }

    async fn connect_with_otp(c: &mut Client, gw: &FakeGateway, password: &str, otp: Option<&str>) -> Value {
        let mut cmd = connect_cmd(gw, password);
        cmd["otp"] = json!(otp);
        send_connect(c, cmd).await
    }

    async fn send_connect(c: &mut Client, cmd: Value) -> Value {
        c.send(cmd).await;
        let mut seen_response = false;
        let mut connecting = false;
        loop {
            let v = c.recv_skipping_logs().await;
            if v["type"] == "response" {
                assert_eq!(v["ok"], true, "{}", v);
                seen_response = true;
            } else if v["state"] == "connecting" {
                assert_eq!(v["profile_id"], PROFILE_ID);
                connecting = true;
            } else {
                assert!(seen_response && connecting, "{}", v);
                return v;
            }
        }
    }

    async fn connected(options: GatewayOptions) -> (FakeGateway, Client, std::sync::Arc<FakeOs>, Value) {
        let (gw, c, os, state, _) = connected_session(crate::fortinet::ECHO_INTERVAL, options).await;
        (gw, c, os, state)
    }

    /// Conectada com o echo neste intervalo; devolve também a sessão, para injetar a troca de rede.
    async fn connected_session(echo: Duration, options: GatewayOptions) -> (FakeGateway, Client, std::sync::Arc<FakeOs>, Value, std::sync::Arc<Session>) {
        let gw = FakeGateway::start(options).await;
        let (path, session, os) = start_with_keepalive(echo).await;
        let mut c = client(&path).await;
        let state = connect_with(&mut c, &gw, PASSWORD).await;
        assert_eq!(state["state"], "connected", "{}", state);
        (gw, c, os, state, session)
    }

    fn assert_connected_state(state: &Value) {
        assert_eq!(state["profile_id"], PROFILE_ID);
        assert_eq!(state["ip"], ASSIGNED_IP.to_string());
        assert_eq!(state["dns_servers"], json!(XML_DNS.map(|d| d.to_string())));
        assert_eq!(state["dns_suffixes"], json!(DNS_SUFFIXES));
        assert_counts_from_the_login(&state, AUTH_TIMEOUT, 0);
    }

    /// As chamadas de SO esperadas num connect, em ordem.
    fn applied_calls(routes: &[Route]) -> Vec<OsCall> {
        let mut calls = vec![
            OsCall::AddGatewayRoute(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            OsCall::Up { ip: ASSIGNED_IP, peer: PEER_IP, mtu: 1354 },
        ];
        calls.extend(routes.iter().map(|r| OsCall::AddRoute(*r)));
        // Com as duas metades no túnel (full tunnel), o DNS da VPN resolve todos os nomes.
        let global = routes.contains(&route("0.0.0.0", "128.0.0.0")) && routes.contains(&route("128.0.0.0", "128.0.0.0"));
        if global {
            calls.extend(XML_DNS.map(|addr| OsCall::AddRoute(Route { addr, mask: Ipv4Addr::BROADCAST })));
        }
        calls.push(OsCall::SetDns { servers: XML_DNS.to_vec(), suffixes: DNS_SUFFIXES.map(String::from).to_vec(), global });
        calls
    }

    fn route(addr: &str, mask: &str) -> Route {
        Route { addr: addr.parse().unwrap(), mask: mask.parse().unwrap() }
    }

    #[tokio::test]
    async fn password_connect_applies_split_tunnel() {
        let (_gw, _c, os, state) = connected(GatewayOptions::default()).await;
        assert_connected_state(&state);
        let routes: Vec<Route> = SPLIT_ROUTES.iter().map(|(a, m)| route(a, m)).collect();
        assert_eq!(os.calls(), applied_calls(&routes));
    }

    #[tokio::test]
    async fn password_connect_applies_full_tunnel_without_touching_the_default_route() {
        let (_gw, _c, os, state) = connected(GatewayOptions { full_tunnel: true, ..Default::default() }).await;
        // Em full tunnel o DNS da VPN é global: o estado não lista sufixos.
        assert_eq!(state["dns_suffixes"], json!([]), "{}", state);
        // Duas metades no túnel; nenhuma rota com máscara 0.0.0.0.
        let halves = [route("0.0.0.0", "128.0.0.0"), route("128.0.0.0", "128.0.0.0")];
        assert_eq!(os.calls(), applied_calls(&halves));
    }

    #[tokio::test]
    async fn default_route_from_the_gateway_becomes_the_two_halves() {
        let (_gw, _c, os, _state) = connected(GatewayOptions { default_route_in_split: true, ..Default::default() }).await;
        let mut routes: Vec<Route> = SPLIT_ROUTES.iter().map(|(a, m)| route(a, m)).collect();
        routes.extend([route("0.0.0.0", "128.0.0.0"), route("128.0.0.0", "128.0.0.0")]);
        assert_eq!(os.calls(), applied_calls(&routes));
    }

    /// Connect com log: as chamadas de SO e as linhas de log vistas até o estado conectado.
    async fn connect_logging_to(options: GatewayOptions) -> (std::sync::Arc<FakeOs>, Vec<String>) {
        let gw = FakeGateway::start(options).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let (state, lines) = connect_logging(&mut c, connect_cmd(&gw, PASSWORD)).await;
        assert_eq!(state["state"], "connected", "{}", state);
        (os, lines)
    }

    #[tokio::test]
    async fn route_to_the_gateway_itself_is_not_applied_through_the_tunnel() {
        let (os, lines) = connect_logging_to(GatewayOptions { gateway_route_in_split: true, ..Default::default() }).await;
        // As outras rotas e o /32 físico do gateway ficam como antes.
        let routes: Vec<Route> = SPLIT_ROUTES.iter().map(|(a, m)| route(a, m)).collect();
        assert_eq!(os.calls(), applied_calls(&routes));
        assert!(lines.iter().any(|l| l.contains("ignoring") && l.contains("127.0.0.1/255.255.255.255")), "{:?}", lines);
    }

    #[tokio::test]
    async fn larger_route_containing_the_gateway_is_still_applied() {
        let (os, lines) = connect_logging_to(GatewayOptions { gateway_net_in_split: true, ..Default::default() }).await;
        let mut routes: Vec<Route> = SPLIT_ROUTES.iter().map(|(a, m)| route(a, m)).collect();
        routes.push(route("127.0.0.0", "255.0.0.0"));
        assert_eq!(os.calls(), applied_calls(&routes));
        assert!(!lines.iter().any(|l| l.contains("ignoring")), "{:?}", lines);
    }

    /// Connect com campos extras no Profile: as chamadas de SO, o estado conectado e o log.
    async fn connect_profile(options: GatewayOptions, profile: Value) -> (std::sync::Arc<FakeOs>, Value, Vec<String>) {
        let gw = FakeGateway::start(options).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let mut cmd = connect_cmd(&gw, PASSWORD);
        cmd["profile"].as_object_mut().unwrap().extend(profile.as_object().unwrap().clone());
        let (state, lines) = connect_logging(&mut c, cmd).await;
        assert_eq!(state["state"], "connected", "{}", state);
        (os, state, lines)
    }

    const FULL_TUNNEL_WARNING: &str = "full tunnel: all of this machine's traffic goes through the VPN";

    #[tokio::test]
    async fn split_tunnel_is_not_flagged_as_full_tunnel() {
        let (_os, state, lines) = connect_profile(GatewayOptions::default(), json!({})).await;
        assert_eq!(state["full_tunnel"], false, "{}", state);
        assert!(!lines.iter().any(|l| l == FULL_TUNNEL_WARNING), "{:?}", lines);
        assert!(lines.iter().any(|l| l.starts_with("routes through the tunnel: ")), "{:?}", lines);
    }

    #[tokio::test]
    async fn full_tunnel_from_the_gateway_is_flagged_and_logged() {
        for options in [GatewayOptions { full_tunnel: true, ..Default::default() }, GatewayOptions { default_route_in_split: true, ..Default::default() }] {
            let (_os, state, lines) = connect_profile(options, json!({})).await;
            assert_eq!(state["full_tunnel"], true, "{}", state);
            assert!(lines.iter().any(|l| l == FULL_TUNNEL_WARNING), "{:?}", lines);
        }
        let (_os, _state, lines) = connect_profile(GatewayOptions { full_tunnel: true, ..Default::default() }, json!({})).await;
        assert!(lines.iter().any(|l| l == "routes from the gateway: full tunnel"), "{:?}", lines);
    }

    #[tokio::test]
    async fn profile_networks_replace_a_full_tunnel_from_the_gateway() {
        let networks = json!({"tunnel_routes": ["10.0.0.0/8", "172.16.0.0/12"]});
        for options in [GatewayOptions { full_tunnel: true, ..Default::default() }, GatewayOptions { default_route_in_split: true, ..Default::default() }] {
            let (os, state, lines) = connect_profile(options, networks.clone()).await;
            // Só as redes do Profile entram; a default do sistema e as metades ficam de fora.
            assert_eq!(os.calls(), applied_calls(&[route("10.0.0.0", "255.0.0.0"), route("172.16.0.0", "255.240.0.0")]));
            assert_eq!(state["full_tunnel"], false, "{}", state);
            assert!(lines.iter().any(|l| l == "using the Profile's networks instead of the gateway's routes"), "{:?}", lines);
            assert!(lines.iter().any(|l| l == "routes through the tunnel: 10.0.0.0/8, 172.16.0.0/12"), "{:?}", lines);
            assert!(!lines.iter().any(|l| l == FULL_TUNNEL_WARNING), "{:?}", lines);
        }
    }

    #[tokio::test]
    async fn full_tunnel_makes_the_vpn_dns_resolve_every_name_even_with_profile_domains() {
        let options = GatewayOptions { full_tunnel: true, ..Default::default() };
        let (os, state, lines) = connect_profile(options, json!({"dns_match_domains": ["intra.example"]})).await;
        assert!(os.calls().contains(&OsCall::SetDns { servers: XML_DNS.to_vec(), suffixes: vec!["intra.example".into()], global: true }), "{:?}", os.calls());
        assert_eq!(state["dns_suffixes"], json!([]), "{}", state);
        assert!(lines.iter().any(|l| l == "full tunnel: the VPN DNS resolves every name"), "{:?}", lines);
    }

    #[tokio::test]
    async fn profile_networks_keep_the_split_dns() {
        let options = GatewayOptions { full_tunnel: true, ..Default::default() };
        let (os, state, lines) = connect_profile(options, json!({"tunnel_routes": ["10.0.0.0/8"]})).await;
        assert!(os.calls().contains(&OsCall::SetDns { servers: XML_DNS.to_vec(), suffixes: DNS_SUFFIXES.map(String::from).to_vec(), global: false }));
        assert_eq!(state["dns_suffixes"], json!(DNS_SUFFIXES), "{}", state);
        assert!(!lines.iter().any(|l| l.contains("VPN DNS resolves every name")), "{:?}", lines);
    }

    #[tokio::test]
    async fn profile_networks_also_replace_the_split_routes_of_the_gateway() {
        let (os, _state, _lines) = connect_profile(GatewayOptions::default(), json!({"tunnel_routes": ["192.0.2.0/24"]})).await;
        assert_eq!(os.calls(), applied_calls(&[route("192.0.2.0", "255.255.255.0")]));
    }

    #[tokio::test]
    async fn profile_networks_that_cover_everything_are_still_flagged_as_full_tunnel() {
        let (_os, state, lines) = connect_profile(GatewayOptions::default(), json!({"tunnel_routes": ["0.0.0.0/1", "128.0.0.0/1"]})).await;
        assert_eq!(state["full_tunnel"], true, "{}", state);
        assert!(lines.iter().any(|l| l == FULL_TUNNEL_WARNING), "{:?}", lines);
    }

    #[tokio::test]
    async fn profile_network_equal_to_the_gateway_address_is_not_applied_through_the_tunnel() {
        let (os, _state, lines) = connect_profile(GatewayOptions::default(), json!({"tunnel_routes": ["127.0.0.1/32", "10.0.0.0/8"]})).await;
        assert_eq!(os.calls(), applied_calls(&[route("10.0.0.0", "255.0.0.0")]));
        assert!(lines.iter().any(|l| l.contains("ignoring") && l.contains("127.0.0.1/255.255.255.255")), "{:?}", lines);
    }

    #[tokio::test]
    async fn profile_network_containing_the_gateway_keeps_the_gateway_out_of_the_tunnel() {
        // O /32 do gateway pela interface física entra antes e é mais específico que a rede.
        let (os, _state, _lines) = connect_profile(GatewayOptions::default(), json!({"tunnel_routes": ["127.0.0.0/8"]})).await;
        assert_eq!(os.calls(), applied_calls(&[route("127.0.0.0", "255.0.0.0")]));
    }

    #[tokio::test]
    async fn invalid_tunnel_route_is_refused_before_any_login() {
        for bad in ["0.0.0.0/0", "10.0.0.0/33", "intranet"] {
            let gw = FakeGateway::start(GatewayOptions::default()).await;
            let (path, _session, os) = start_with_os(FakeOs::default()).await;
            let mut c = client(&path).await;
            let mut cmd = connect_cmd(&gw, PASSWORD);
            cmd["profile"]["tunnel_routes"] = json!(["10.0.0.0/8", bad]);
            c.send(cmd).await;
            let r = c.recv_skipping_logs().await;
            assert_eq!(r["ok"], false, "{}", r);
            assert_eq!(r["error"], format!("Invalid tunnel route: {bad}"), "{}", r);
            assert!(gw.realms().is_empty());
            assert!(os.calls().is_empty());
        }
    }

    #[tokio::test]
    async fn wrong_password_disconnects_with_a_reason_and_applies_nothing() {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let state = connect_with(&mut c, &gw, "wrong").await;
        assert_eq!(state["state"], "disconnected");
        assert!(state["reason"].as_str().unwrap().contains("invalid username or password"), "{}", state);
        assert_eq!(state["cause"], "login-failed", "{}", state);
        assert!(state.get("cert_digest").is_none(), "{}", state);
        assert!(os.calls().is_empty());
    }

    async fn connect_with_realm(realm: Option<&str>) -> (FakeGateway, Value) {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, _os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let mut cmd = connect_cmd(&gw, PASSWORD);
        if let Some(realm) = realm {
            cmd["profile"]["realm"] = json!(realm);
        }
        let state = send_connect(&mut c, cmd).await;
        (gw, state)
    }

    #[tokio::test]
    async fn profile_realm_goes_urlencoded_in_the_logincheck() {
        let (gw, state) = connect_with_realm(Some("corp&x=1 \u{e7}")).await;
        assert_eq!(state["state"], "connected", "{}", state);
        assert_eq!(gw.realms(), ["corp&x=1 \u{e7}"]);
    }

    #[tokio::test]
    async fn profile_without_realm_sends_it_empty_as_before() {
        for realm in [None, Some("")] {
            let (gw, state) = connect_with_realm(realm).await;
            assert_eq!(state["state"], "connected", "{}", state);
            assert_eq!(gw.realms(), [""]);
        }
    }

    #[tokio::test]
    async fn invalid_realm_is_refused_before_any_login() {
        for realm in ["a\r\nb", "tab\there", &"x".repeat(65)] {
            let gw = FakeGateway::start(GatewayOptions::default()).await;
            let (path, _session, os) = start_with_os(FakeOs::default()).await;
            let mut c = client(&path).await;
            let mut cmd = connect_cmd(&gw, PASSWORD);
            cmd["profile"]["realm"] = json!(realm);
            c.send(cmd).await;
            let r = c.recv_skipping_logs().await;
            assert_eq!(r["ok"], false, "{}", r);
            assert!(r["error"].as_str().unwrap().contains("Invalid realm"), "{}", r);
            assert!(gw.realms().is_empty());
            assert!(os.calls().is_empty());
        }
    }

    #[tokio::test]
    async fn untrusted_certificate_is_refused_with_its_digest() {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let mut cmd = connect_cmd(&gw, PASSWORD);
        cmd["profile"]["trusted_certs"] = json!(["00"]);
        c.send(cmd).await;
        let state = loop {
            let v = c.recv_skipping_logs().await;
            if v["state"] == "disconnected" {
                break v;
            }
        };
        assert!(state["reason"].as_str().unwrap().contains(&gw.digest), "{}", state);
        assert_eq!(state["cert_digest"], gw.digest);
        assert!(state.get("cause").is_none(), "{}", state);
        assert!(os.calls().is_empty());
    }

    /// Manda o connect e devolve o primeiro estado depois de `connecting`, com as linhas de log vistas.
    async fn connect_logging(c: &mut Client, cmd: Value) -> (Value, Vec<String>) {
        c.send(cmd).await;
        let mut lines = Vec::new();
        loop {
            let v = c.recv().await.expect("server closed the connection");
            if v["event"] == "log" {
                lines.push(v["line"].as_str().unwrap().to_string());
            } else if v["type"] != "response" && v["state"] != "connecting" {
                return (v, lines);
            }
        }
    }

    fn pinless(gw: &FakeGateway) -> Value {
        let mut cmd = connect_cmd(gw, PASSWORD);
        cmd["profile"]["trusted_certs"] = json!([]);
        cmd
    }

    #[tokio::test]
    async fn chain_valid_by_the_roots_connects_without_a_pinned_digest() {
        let gw = FakeGateway::start(GatewayOptions { ca_signed: true, ..Default::default() }).await;
        let (path, _session) = start_with_roots(gw.roots()).await;
        let mut c = client(&path).await;
        let (state, _) = connect_logging(&mut c, pinless(&gw)).await;
        assert_eq!(state["state"], "connected", "{}", state);
    }

    #[tokio::test]
    async fn chain_outside_the_roots_is_refused_with_its_digest() {
        let gw = FakeGateway::start(GatewayOptions { ca_signed: true, ..Default::default() }).await;
        // Raízes do sistema: a CA de teste não está lá.
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let (state, _) = connect_logging(&mut c, pinless(&gw)).await;
        assert_eq!(state["state"], "disconnected");
        let reason = state["reason"].as_str().unwrap();
        assert!(reason.contains(&gw.digest) && reason.contains("UnknownIssuer"), "{}", state);
        assert_eq!(state["cert_digest"], gw.digest);
        assert!(state.get("cause").is_none(), "{}", state);
        assert!(os.calls().is_empty());
    }

    #[tokio::test]
    async fn chain_valid_for_another_name_is_refused_with_its_digest() {
        let gw = FakeGateway::start(GatewayOptions { ca_signed: true, wrong_name: true, ..Default::default() }).await;
        let (path, _session) = start_with_roots(gw.roots()).await;
        let mut c = client(&path).await;
        let (state, _) = connect_logging(&mut c, pinless(&gw)).await;
        assert_eq!(state["state"], "disconnected");
        let reason = state["reason"].as_str().unwrap();
        assert!(reason.contains(&gw.digest) && reason.to_lowercase().contains("name"), "{}", state);
        assert_eq!(state["cert_digest"], gw.digest);
        assert!(state.get("cause").is_none(), "{}", state);
    }

    #[tokio::test]
    async fn failed_handshake_does_not_count_as_a_digest_change() {
        let good = FakeGateway::start(GatewayOptions::default()).await;
        // Mesmo host, certificado diferente e sem a chave dele: o handshake não termina.
        let mitm = FakeGateway::start(GatewayOptions { mismatched_key: true, ..Default::default() }).await;
        let (path, _session, _os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let auto_trust = |gw: &FakeGateway| {
            let mut cmd = pinless(gw);
            cmd["profile"]["ignore_cert_errors"] = json!(true);
            cmd
        };
        assert_eq!(connect_logging(&mut c, auto_trust(&good)).await.0["state"], "connected");
        disconnect(&mut c).await;

        let (state, lines) = connect_logging(&mut c, auto_trust(&mitm)).await;
        assert_eq!(state["state"], "disconnected");
        assert!(state.get("cert_digest").is_none(), "{}", state);
        assert!(!lines.iter().any(|l| l.contains("changed")), "{:?}", lines);

        // O digest guardado continua o do certificado que provou a chave.
        let (state, lines) = connect_logging(&mut c, auto_trust(&good)).await;
        assert_eq!(state["state"], "connected", "{}", state);
        assert!(!lines.iter().any(|l| l.contains("changed")), "{:?}", lines);
    }

    #[tokio::test]
    async fn auto_trust_connects_with_any_certificate_and_logs_a_digest_change() {
        let (first, second) = (FakeGateway::start(GatewayOptions::default()).await, FakeGateway::start(GatewayOptions::default()).await);
        assert_ne!(first.digest, second.digest);
        let (path, _session, _os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let auto_trust = |gw: &FakeGateway| {
            let mut cmd = pinless(gw);
            cmd["profile"]["ignore_cert_errors"] = json!(true);
            cmd
        };

        let (state, lines) = connect_logging(&mut c, auto_trust(&first)).await;
        assert_eq!(state["state"], "connected", "{}", state);
        assert!(!lines.iter().any(|l| l.contains("changed")), "{:?}", lines);
        disconnect(&mut c).await;

        // Mesmo host (127.0.0.1), outro certificado.
        let (state, lines) = connect_logging(&mut c, auto_trust(&second)).await;
        assert_eq!(state["state"], "connected", "{}", state);
        let change = lines.iter().find(|l| l.contains("changed")).unwrap_or_else(|| panic!("no change log in {:?}", lines));
        assert!(change.contains(&first.digest) && change.contains(&second.digest), "{}", change);
    }

    #[tokio::test]
    async fn auto_trust_of_one_profile_does_not_apply_to_another_host() {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, _os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let mut auto = pinless(&gw);
        auto["profile"]["ignore_cert_errors"] = json!(true);
        assert_eq!(connect_logging(&mut c, auto).await.0["state"], "connected");
        disconnect(&mut c).await;

        // Mesmo gateway, mas outro Profile (host diferente) sem auto-trust.
        let mut other = pinless(&gw);
        other["profile"]["host"] = json!("localhost");
        let (state, _) = connect_logging(&mut c, other).await;
        assert_eq!(state["state"], "disconnected");
        assert!(state["reason"].as_str().unwrap().contains(&gw.digest), "{}", state);
    }

    #[tokio::test]
    async fn ip_packets_flow_both_ways_and_lcp_echo_is_answered() {
        let (gw, _c, os, _state) = connected(GatewayOptions::default()).await;
        let mut iface = os.take_packets();

        let outbound = vec![0x45, 0, 0, 20, 1, 2, 3, 4];
        iface.tx.send(outbound.clone()).await.unwrap();
        assert_eq!(gw.recv_ip().await, outbound);

        let inbound = vec![0x45, 0, 0, 20, 9, 8, 7, 6];
        gw.send_ip(inbound.clone());
        let got = tokio::time::timeout(Duration::from_secs(5), iface.rx.recv()).await.unwrap();
        assert_eq!(got, Some(inbound));

        assert!(gw.echo_replies() >= 1, "gateway echo request was not answered");
    }

    /// Próximo evento de banda, como (rx, tx).
    async fn next_bandwidth(c: &mut Client) -> (u64, u64) {
        loop {
            let v = c.recv().await.expect("server closed the connection");
            if v["event"] == "bandwidth" {
                assert_eq!(v["type"], "event");
                return (v["rx_bytes"].as_u64().unwrap(), v["tx_bytes"].as_u64().unwrap());
            }
        }
    }

    #[tokio::test]
    async fn bandwidth_stops_counting_the_gateway_once_the_os_side_closes() {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, os) = start_with_bandwidth_interval(Duration::from_millis(20)).await;
        let mut c = client(&path).await;
        assert_eq!(connect_with(&mut c, &gw, PASSWORD).await["state"], "connected");
        drop(os.take_packets());
        // O runtime do teste tem uma thread só: ceder a vez deixa o medidor ver o fechamento antes do pacote.
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }

        gw.send_ip(vec![0x45; 40]);
        // Dá tempo ao pacote de chegar e descarta os eventos acumulados no socket até lá.
        tokio::time::sleep(Duration::from_millis(100)).await;
        while tokio::time::timeout(Duration::from_millis(5), c.recv()).await.is_ok() {}
        for _ in 0..4 {
            assert_eq!(next_bandwidth(&mut c).await, (0, 0));
        }
    }

    #[tokio::test]
    async fn bandwidth_events_carry_the_growing_ip_byte_totals() {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, os) = start_with_bandwidth_interval(Duration::from_millis(50)).await;
        let mut c = client(&path).await;
        assert_eq!(connect_with(&mut c, &gw, PASSWORD).await["state"], "connected");
        let mut iface = os.take_packets();

        iface.tx.send(vec![0x45; 100]).await.unwrap();
        gw.recv_ip().await;
        gw.send_ip(vec![0x45; 40]);
        assert!(tokio::time::timeout(Duration::from_secs(5), iface.rx.recv()).await.unwrap().is_some());
        // Um tick pode cair entre os dois sentidos; o total final é o que importa.
        loop {
            let (rx, tx) = next_bandwidth(&mut c).await;
            assert!(rx <= 40 && tx <= 100, "{} {}", rx, tx);
            if (rx, tx) == (40, 100) {
                break;
            }
        }

        gw.send_ip(vec![0x45; 60]);
        assert!(tokio::time::timeout(Duration::from_secs(5), iface.rx.recv()).await.unwrap().is_some());
        assert_eq!(next_bandwidth(&mut c).await, (100, 100));
    }

    #[tokio::test]
    async fn profile_match_domains_replace_the_gateway_suffixes() {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let mut cmd = connect_cmd(&gw, PASSWORD);
        cmd["profile"]["dns_match_domains"] = json!(["intra.example"]);
        c.send(cmd).await;
        let state = loop {
            let v = c.recv_skipping_logs().await;
            if v["state"] == "connected" {
                break v;
            }
        };
        // Servidores continuam os do gateway; só os domínios de match vêm do Profile.
        assert_eq!(state["dns_servers"], json!(XML_DNS.map(|d| d.to_string())));
        assert_eq!(state["dns_suffixes"], json!(["intra.example"]));
        assert!(os.calls().contains(&OsCall::SetDns { servers: XML_DNS.to_vec(), suffixes: vec!["intra.example".into()], global: false }));
        disconnect(&mut c).await;
        assert!(os.calls().contains(&OsCall::RemoveDns));
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
    }

    /// Conecta num gateway sem DNS e devolve o estado `connected` e o fake.
    async fn connect_without_gateway_dns(profile: Value) -> (Value, std::sync::Arc<FakeOs>) {
        let gw = FakeGateway::start(GatewayOptions { no_dns: true, ..Default::default() }).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let mut cmd = connect_cmd(&gw, PASSWORD);
        cmd["profile"].as_object_mut().unwrap().extend(profile.as_object().unwrap().clone());
        let (state, _) = connect_logging(&mut c, cmd).await;
        assert_eq!(state["state"], "connected", "{}", state);
        (state, os)
    }

    fn set_dns(servers: &[&str], suffixes: &[&str]) -> OsCall {
        OsCall::SetDns {
            servers: servers.iter().map(|s| s.parse().unwrap()).collect(),
            suffixes: suffixes.iter().map(|s| s.to_string()).collect(),
            global: false,
        }
    }

    #[tokio::test]
    async fn fallback_dns_is_used_only_when_the_gateway_sends_none() {
        let (_, os) = connect_without_gateway_dns(json!({"dns_fallback_servers": ["192.168.0.1"]})).await;
        assert!(os.calls().contains(&set_dns(&["192.168.0.1", "8.8.8.8", "8.8.4.4"], &DNS_SUFFIXES)));
    }

    #[tokio::test]
    async fn fallback_dns_does_not_go_through_the_tunnel_by_its_own_route() {
        let options = GatewayOptions { full_tunnel: true, no_dns: true, ..Default::default() };
        let (os, state, _) = connect_profile(options, json!({"dns_fallback_servers": ["192.168.0.1"]})).await;
        assert_eq!(state["dns_servers"], json!(["192.168.0.1", "8.8.8.8", "8.8.4.4"]));
        let routes = os.calls().iter().filter(|c| matches!(c, OsCall::AddRoute(_))).count();
        assert_eq!(routes, 2, "only the two halves: {:?}", os.calls());
    }

    #[tokio::test]
    async fn fallback_dns_skips_a_system_server_that_is_also_google() {
        let (_, os) = connect_without_gateway_dns(json!({"dns_fallback_servers": ["8.8.8.8"]})).await;
        assert!(os.calls().contains(&set_dns(&["8.8.8.8", "8.8.4.4"], &DNS_SUFFIXES)));
    }

    #[tokio::test]
    async fn fallback_dns_combines_with_the_profile_match_domains() {
        let (state, os) =
            connect_without_gateway_dns(json!({"dns_fallback_servers": ["192.168.0.1"], "dns_match_domains": ["intra.example"]})).await;
        assert!(os.calls().contains(&set_dns(&["192.168.0.1", "8.8.8.8", "8.8.4.4"], &["intra.example"])));
        assert_eq!(state["dns_servers"], json!(["192.168.0.1", "8.8.8.8", "8.8.4.4"]));
        assert_eq!(state["dns_suffixes"], json!(["intra.example"]));
    }

    #[tokio::test]
    async fn no_fallback_servers_means_no_dns_applied() {
        let (state, os) = connect_without_gateway_dns(json!({"dns_fallback_servers": []})).await;
        assert!(!os.calls().iter().any(|c| matches!(c, OsCall::SetDns { .. })), "{:?}", os.calls());
        assert_eq!(state["dns_servers"], json!([]));
    }

    #[tokio::test]
    async fn fallback_dns_does_not_mix_with_the_gateway_dns() {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let mut cmd = connect_cmd(&gw, PASSWORD);
        cmd["profile"]["dns_fallback_servers"] = json!(["192.168.0.1"]);
        assert_eq!(connect_logging(&mut c, cmd).await.0["state"], "connected");
        assert!(os.calls().contains(&OsCall::SetDns { servers: XML_DNS.to_vec(), suffixes: DNS_SUFFIXES.map(String::from).to_vec(), global: false }));
    }

    #[tokio::test]
    async fn dns_failure_keeps_the_tunnel_up_without_dns() {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, os) = start_with_os(FakeOs::failing_set_dns(Failure::Error)).await;
        let mut c = client(&path).await;
        let mut cmd = connect_cmd(&gw, PASSWORD);
        cmd["profile"]["dns_match_domains"] = json!(["corp_x.local"]);
        let (state, lines) = connect_logging(&mut c, cmd).await;
        assert_eq!(state["state"], "connected", "{}", state);
        assert_eq!(state["dns_servers"], json!([]));
        assert_eq!(state["dns_suffixes"], json!([]));
        assert!(lines.iter().any(|l| l.contains("DNS setup failed")), "{:?}", lines);
        disconnect(&mut c).await;
        assert!(!os.calls().contains(&OsCall::RemoveDns));
        assert!(os.calls().contains(&OsCall::Down));
    }

    #[tokio::test]
    async fn vpn_dns_server_left_out_is_told_and_the_others_stay() {
        let gw = FakeGateway::start(GatewayOptions { full_tunnel: true, ..Default::default() }).await;
        let (path, _session, _os) = start_with_os(FakeOs::refusing_dns_route(XML_DNS[0])).await;
        let mut c = client(&path).await;
        let (state, lines) = connect_logging(&mut c, connect_cmd(&gw, PASSWORD)).await;
        assert_eq!(state["dns_servers"], json!([XML_DNS[1]]), "{}", state);
        assert!(lines.iter().any(|l| l.contains(&format!("VPN DNS server {} left out", XML_DNS[0]))), "{:?}", lines);
        disconnect(&mut c).await;
    }

    #[tokio::test]
    async fn disconnect_logs_out_and_tears_everything_down() {
        let (gw, mut c, os, _state) = connected(GatewayOptions::default()).await;
        // O arquivo de estado da recuperação de crash guarda o /32 e o DNS aplicados.
        assert_eq!(os.saved_state(), Some(json!({"gateway_route": "127.0.0.1", "gateway_via": "192.0.2.1", "dns": true})));
        let state = disconnect(&mut c).await;
        assert_eq!(state, json!({"v": 2, "type": "event", "event": "state", "state": "disconnected"}));
        assert_eq!(gw.logouts(), 1);
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
        assert_eq!(os.saved_state(), None);
        assert!(os.calls().contains(&OsCall::Down));
    }

    #[tokio::test]
    async fn shutdown_logs_out_and_tears_everything_down_before_returning() {
        let (gw, _c, os, _state, session) = connected_session(crate::fortinet::ECHO_INTERVAL, GatewayOptions::default()).await;
        session.shutdown().await;
        assert_eq!(gw.logouts(), 1);
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
        assert_eq!(os.saved_state(), None);
        assert!(matches!(session.state(), super::State::Disconnected { .. }));
    }

    #[tokio::test]
    async fn shutdown_without_session_returns_at_once() {
        let (_path, session, os) = start_with_keepalive(crate::fortinet::ECHO_INTERVAL).await;
        session.shutdown().await;
        assert!(os.calls().is_empty(), "{:?}", os.calls());
    }

    #[tokio::test]
    async fn mute_gateway_does_not_hold_the_disconnect() {
        let (gw, mut c, os, _state) = connected(GatewayOptions { mute_logout: true, ..Default::default() }).await;
        let started = Instant::now();
        let state = disconnect(&mut c).await;
        assert!(started.elapsed() < Duration::from_millis(2500), "took {:?}", started.elapsed());
        assert!(state.get("reason").is_none());
        assert_eq!(gw.logouts(), 1);
        assert!(os.applied().is_empty());
    }

    #[tokio::test]
    async fn connect_while_active_is_refused() {
        let (gw, mut c, _os, _state) = connected(GatewayOptions::default()).await;
        c.send(connect_cmd(&gw, PASSWORD)).await;
        let r = c.recv_skipping_logs().await;
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("already active"));
    }

    #[tokio::test]
    async fn disconnect_while_connecting_returns_to_disconnected() {
        // Um gateway que aceita o TCP e nunca fala TLS deixa o connect pendurado.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                held.push(listener.accept().await.unwrap());
            }
        });
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let mut cmd = connect_cmd(&gw, PASSWORD);
        cmd["profile"]["port"] = json!(port);
        c.send(cmd).await;
        loop {
            if c.recv_skipping_logs().await["state"] == "connecting" {
                break;
            }
        }
        let state = disconnect(&mut c).await;
        assert!(state.get("reason").is_none(), "{}", state);
        assert!(os.calls().is_empty());

        // E a sessão fica livre para um novo connect.
        assert_eq!(connect_with(&mut c, &gw, PASSWORD).await["state"], "connected");
    }

    /// Connect contra um gateway que pede token: devolve o primeiro estado depois de `connecting`.
    async fn connect_to_token_gateway(options: GatewayOptions, otp: Option<&str>) -> (FakeGateway, Client, std::sync::Arc<FakeOs>, Value) {
        let gw = FakeGateway::start(options).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let state = connect_with_otp(&mut c, &gw, PASSWORD, otp).await;
        (gw, c, os, state)
    }

    #[tokio::test]
    async fn correct_otp_connects() {
        let (_gw, _c, os, state) = connect_to_token_gateway(GatewayOptions { require_otp: true, ..Default::default() }, Some(OTP)).await;
        assert_eq!(state["state"], "connected", "{}", state);
        assert_connected_state(&state);
        assert!(!os.calls().is_empty());
    }

    #[tokio::test]
    async fn wrong_otp_disconnects_with_a_reason_and_applies_nothing() {
        let (_gw, _c, os, state) = connect_to_token_gateway(GatewayOptions { require_otp: true, ..Default::default() }, Some("000000")).await;
        assert_eq!(state["state"], "disconnected");
        assert!(state["reason"].as_str().unwrap().contains("invalid or expired OTP"), "{}", state);
        assert_eq!(state["cause"], "login-failed", "{}", state);
        assert!(os.calls().is_empty());
    }

    #[tokio::test]
    async fn token_requested_without_an_otp_disconnects_with_a_reason() {
        let (_gw, _c, os, state) = connect_to_token_gateway(GatewayOptions { require_otp: true, ..Default::default() }, None).await;
        assert_eq!(state["state"], "disconnected");
        assert!(state["reason"].as_str().unwrap().contains("requires an OTP"), "{}", state);
        assert!(state.get("cause").is_none(), "{}", state);
        assert!(os.calls().is_empty());
    }

    /// O estado seguinte do cliente, sem logs.
    async fn next_state(c: &mut Client) -> Value {
        c.recv_skipping_logs().await
    }

    #[tokio::test]
    async fn approved_push_waits_and_then_connects() {
        let (_gw, mut c, _os, waiting) = connect_to_token_gateway(GatewayOptions { push: Some(Push::Approve), ..Default::default() }, None).await;
        assert_eq!(waiting, json!({"v": 2, "type": "event", "event": "state", "state": "waiting-push", "profile_id": PROFILE_ID}));
        let started = Instant::now();
        let state = next_state(&mut c).await;
        assert_eq!(state["state"], "connected", "{}", state);
        assert!(started.elapsed() >= PUSH_DELAY / 2, "connected before the gateway approved");
    }

    #[tokio::test]
    async fn denied_push_disconnects_with_a_reason() {
        let (_gw, mut c, os, waiting) = connect_to_token_gateway(GatewayOptions { push: Some(Push::Deny), ..Default::default() }, None).await;
        assert_eq!(waiting["state"], "waiting-push");
        let state = next_state(&mut c).await;
        assert_eq!(state["state"], "disconnected");
        assert!(state["reason"].as_str().unwrap().contains("push"), "{}", state);
        assert_eq!(state["cause"], "login-failed", "{}", state);
        assert!(os.calls().is_empty());
    }

    #[tokio::test]
    async fn disconnect_while_waiting_for_push_returns_to_disconnected() {
        let (_gw, mut c, os, waiting) = connect_to_token_gateway(GatewayOptions { push: Some(Push::Approve), ..Default::default() }, None).await;
        assert_eq!(waiting["state"], "waiting-push");
        let state = disconnect(&mut c).await;
        assert!(state.get("reason").is_none(), "{}", state);
        assert!(os.calls().is_empty());
    }

    #[tokio::test]
    async fn push_that_never_gets_an_answer_expires_with_a_clear_reason() {
        let gw = FakeGateway::start(GatewayOptions { push: Some(Push::Silent), ..Default::default() }).await;
        let (path, _session, os) = start_with_push_timeout(Duration::from_millis(300)).await;
        let mut c = client(&path).await;
        let waiting = connect_with(&mut c, &gw, PASSWORD).await;
        assert_eq!(waiting["state"], "waiting-push");
        let state = next_state(&mut c).await;
        assert_eq!(state["state"], "disconnected");
        assert!(state["reason"].as_str().unwrap().contains("push notification expired"), "{}", state);
        assert_eq!(state["cause"], "login-failed", "{}", state);
        assert!(os.calls().is_empty());
    }

    #[tokio::test]
    async fn incomplete_challenge_is_reported_instead_of_a_wrong_otp() {
        let options = GatewayOptions { require_otp: true, incomplete_challenge: true, ..Default::default() };
        let (_gw, _c, os, state) = connect_to_token_gateway(options, Some(OTP)).await;
        assert_eq!(state["state"], "disconnected");
        assert!(state["reason"].as_str().unwrap().contains("incomplete login challenge"), "{}", state);
        assert_eq!(state["cause"], "login-failed", "{}", state);
        assert!(os.calls().is_empty());
    }

    /// Connect contra um fake de SO que falha no `add_route`: devolve o estado final.
    async fn connect_with_failing_os(failure: Failure) -> (FakeGateway, std::sync::Arc<FakeOs>, Value) {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, os) = start_with_os(FakeOs::failing_add_route(failure)).await;
        let mut c = client(&path).await;
        let state = connect_with(&mut c, &gw, PASSWORD).await;
        (gw, os, state)
    }

    #[tokio::test]
    async fn failed_apply_tears_down_logs_out_and_reports_the_reason() {
        let (gw, os, state) = connect_with_failing_os(Failure::Error).await;
        assert_eq!(state["state"], "disconnected");
        assert!(state["reason"].as_str().unwrap().contains("fake add_route failure"), "{}", state);
        assert!(os.calls().iter().any(|c| matches!(c, OsCall::AddRoute(_))), "apply did not reach the failure");
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
        assert_eq!(gw.logouts(), 1);
    }

    #[tokio::test]
    async fn failed_gateway_route_is_not_removed_by_the_teardown() {
        // O /32 que não entrou pode ser de outro dono: o teardown só desfaz o que deu certo.
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, os) = start_with_os(FakeOs::failing_add_gateway_route()).await;
        let mut c = client(&path).await;
        let state = connect_with(&mut c, &gw, PASSWORD).await;
        assert!(state["reason"].as_str().unwrap().contains("fake add_gateway_route failure"), "{}", state);
        assert_eq!(os.calls(), [OsCall::AddGatewayRoute(IpAddr::V4(Ipv4Addr::LOCALHOST))]);
        assert_eq!(gw.logouts(), 1);
    }

    #[tokio::test]
    async fn panic_in_the_session_tears_down_and_frees_the_session() {
        let (_gw, os, state) = connect_with_failing_os(Failure::Panic).await;
        assert_eq!(state["state"], "disconnected");
        assert!(state["reason"].as_str().unwrap().contains("Session task failed"), "{}", state);
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
        assert_eq!(os.saved_state(), None);
    }

    #[tokio::test]
    async fn connect_with_an_unsupported_auth_method_is_refused() {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let mut cmd = connect_cmd(&gw, PASSWORD);
        cmd["profile"]["auth"] = json!("certificate");
        c.send(cmd).await;
        let r = c.recv_skipping_logs().await;
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("certificate"), "{}", r);
        assert!(os.calls().is_empty());
    }

    // ---- SAML ----

    /// `connect` de um Profile SAML: sem username nem senha.
    fn saml_cmd(gw: &FakeGateway) -> Value {
        let mut profile = gw.profile();
        profile["auth"] = json!("saml");
        profile.as_object_mut().unwrap().remove("username");
        json!({"v": 2, "cmd": "connect", "profile": profile})
    }

    /// Connect SAML: devolve o estado seguinte a `connecting`.
    async fn saml_connect(options: GatewayOptions) -> (FakeGateway, Client, std::sync::Arc<FakeOs>, Value) {
        let gw = FakeGateway::start(options).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let state = send_connect(&mut c, saml_cmd(&gw)).await;
        (gw, c, os, state)
    }

    /// Navegador falso: abre conexões vazias e um pedido sem `id` antes da real, como o
    /// navegador de verdade, e depois `GET /?id=<id>`. Devolve a resposta da real.
    async fn browser(port: u16, id: &str) -> String {
        use tokio::net::TcpStream;
        let addr = ("127.0.0.1", port);
        let _idle = TcpStream::connect(addr).await.unwrap();
        drop(TcpStream::connect(addr).await.unwrap());
        let favicon = local_request(port, "GET /favicon.ico").await;
        assert!(favicon.starts_with("HTTP/1.1 400"), "{}", favicon);
        local_request(port, &format!("GET /?id={}", id)).await
    }

    /// Manda `<método> <alvo> HTTP/1.1` ao listener SAML e devolve a resposta (vazia se ele fechar sem responder).
    async fn local_request(port: u16, line: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!("{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/html\r\n\r\n", line, port);
        let _ = s.write_all(req.as_bytes()).await;
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut resp)).await.unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    }

    #[tokio::test]
    async fn saml_browser_url_carries_the_profile_realm() {
        let _ports = SAML_PORTS.lock().await;
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, _os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let mut cmd = saml_cmd(&gw);
        cmd["profile"]["realm"] = json!("corp&x=1 \u{e7}");
        let state = send_connect(&mut c, cmd).await;
        assert_eq!(state["state"], "waiting-saml");
        assert_eq!(
            state["url"],
            format!("https://127.0.0.1:{}/remote/saml/start?redirect=1&realm=corp%26x%3D1+%C3%A7", gw.port)
        );
        disconnect(&mut c).await;
    }

    #[tokio::test]
    async fn saml_login_through_the_browser_connects_without_leaking_the_cookie() {
        let _ports = SAML_PORTS.lock().await;
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        c.send(saml_cmd(&gw)).await;
        let mut frames = Vec::new();
        loop {
            let v = c.recv().await.unwrap();
            frames.push(v.clone());
            if v["state"] == "waiting-saml" {
                let url = format!("https://127.0.0.1:{}/remote/saml/start?redirect=1", gw.port);
                assert_eq!(v, json!({"v": 2, "type": "event", "event": "state", "state": "waiting-saml", "profile_id": PROFILE_ID, "url": url}));
                let resp = browser(gw.sso_port, SAML_ID).await;
                assert!(resp.starts_with("HTTP/1.1 200 OK"), "{}", resp);
                assert!(resp.contains("close this tab"), "{}", resp);
            }
            if v["state"] == "connected" {
                break;
            }
            assert_ne!(v["state"], "disconnected", "{}", v);
        }
        assert!(frames.iter().any(|f| f["state"] == "waiting-saml"));
        assert_connected_state(frames.last().unwrap());
        assert_eq!(os.calls(), applied_calls(&SPLIT_ROUTES.map(|(a, m)| route(a, m))));
        // O listener fecha depois do `id`.
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", gw.sso_port)).await.is_err());
        disconnect(&mut c).await;
        for f in &frames {
            assert!(!f.to_string().contains(COOKIE), "cookie leaked: {}", f);
        }
    }

    #[tokio::test]
    async fn saml_cookie_that_only_comes_from_logincheck_also_connects() {
        let _ports = SAML_PORTS.lock().await;
        let (gw, mut c, _os, waiting) = saml_connect(GatewayOptions { saml_cookie_on_logincheck: true, ..Default::default() }).await;
        assert_eq!(waiting["state"], "waiting-saml");
        browser(gw.sso_port, SAML_ID).await;
        assert_connected_state(&next_state(&mut c).await);
    }

    #[tokio::test]
    async fn requests_other_than_a_valid_id_get_400_and_the_login_goes_on() {
        let _ports = SAML_PORTS.lock().await;
        let (gw, mut c, _os, waiting) = saml_connect(GatewayOptions::default()).await;
        assert_eq!(waiting["state"], "waiting-saml");
        // Como um `<img src="http://127.0.0.1:<porta>/?id=...">` de uma página qualquer.
        for line in [
            "GET /?id=abc;rm%20-rf".to_string(),
            format!("GET /?id={}", "a".repeat(2000)),
            format!("POST /?id={}", SAML_ID),
            format!("GET /other?id={}", SAML_ID),
            "GET /".to_string(),
        ] {
            let resp = local_request(gw.sso_port, &line).await;
            assert!(resp.starts_with("HTTP/1.1 400"), "{}: {}", line, resp);
        }
        assert!(browser(gw.sso_port, SAML_ID).await.starts_with("HTTP/1.1 200 OK"));
        assert_connected_state(&next_state(&mut c).await);
    }

    #[tokio::test]
    async fn connections_above_the_limit_are_closed_without_an_answer() {
        let _ports = SAML_PORTS.lock().await;
        let (gw, mut c, _os, waiting) = saml_connect(GatewayOptions::default()).await;
        assert_eq!(waiting["state"], "waiting-saml");
        let mut idle = Vec::new();
        for _ in 0..16 {
            idle.push(tokio::net::TcpStream::connect(("127.0.0.1", gw.sso_port)).await.unwrap());
        }
        assert_eq!(local_request(gw.sso_port, &format!("GET /?id={}", SAML_ID)).await, "");
        drop(idle);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(browser(gw.sso_port, SAML_ID).await.starts_with("HTTP/1.1 200 OK"));
        assert_connected_state(&next_state(&mut c).await);
    }

    #[tokio::test]
    async fn well_formed_id_refused_by_the_gateway_disconnects_with_a_reason() {
        let _ports = SAML_PORTS.lock().await;
        let (gw, mut c, os, waiting) = saml_connect(GatewayOptions::default()).await;
        assert_eq!(waiting["state"], "waiting-saml");
        assert!(browser(gw.sso_port, "unknown-id").await.starts_with("HTTP/1.1 200 OK"));
        let state = next_state(&mut c).await;
        assert_eq!(state["state"], "disconnected");
        assert!(state["reason"].as_str().unwrap().contains("no session cookie"), "{}", state);
        assert_eq!(state["cause"], "login-failed", "{}", state);
        assert!(os.calls().is_empty());
    }

    #[tokio::test]
    async fn failed_saml_step_tells_the_reason_without_the_id() {
        let _ports = SAML_PORTS.lock().await;
        let (gw, mut c, _os, waiting) = saml_connect(GatewayOptions { hang_up_on_saml_id: true, ..Default::default() }).await;
        assert_eq!(waiting["state"], "waiting-saml");
        browser(gw.sso_port, SAML_ID).await;
        // Todos os frames até o fim: o motivo também sai no log.
        loop {
            let frame = c.recv().await.unwrap();
            assert!(!frame.to_string().contains(SAML_ID), "id leaked: {}", frame);
            if frame["state"] == "disconnected" {
                assert!(frame["reason"].as_str().unwrap().contains("GET /remote/saml/auth_id failed"), "{}", frame);
                break;
            }
        }
    }

    #[tokio::test]
    async fn disconnect_while_waiting_for_saml_returns_to_disconnected_and_closes_the_listener() {
        let _ports = SAML_PORTS.lock().await;
        let (gw, mut c, os, waiting) = saml_connect(GatewayOptions::default()).await;
        assert_eq!(waiting["state"], "waiting-saml");
        let state = disconnect(&mut c).await;
        assert!(state.get("reason").is_none(), "{}", state);
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", gw.sso_port)).await.is_err());
        assert!(os.calls().is_empty());
    }

    #[tokio::test]
    async fn saml_login_times_out_after_the_gateway_remoteauthtimeout() {
        let _ports = SAML_PORTS.lock().await;
        let (_gw, mut c, os, waiting) = saml_connect(GatewayOptions { remoteauthtimeout: Some(1), ..Default::default() }).await;
        assert_eq!(waiting["state"], "waiting-saml");
        let state = next_state(&mut c).await;
        assert_eq!(state["state"], "disconnected");
        assert!(state["reason"].as_str().unwrap().contains("SAML login timed out after 1 s"), "{}", state);
        assert!(state.get("cause").is_none(), "{}", state);
        assert!(os.calls().is_empty());
    }

    #[tokio::test]
    async fn cancel_while_waiting_for_saml_returns_to_disconnected_and_closes_the_listener() {
        let _ports = SAML_PORTS.lock().await;
        let (gw, mut c, os, waiting) = saml_connect(GatewayOptions::default()).await;
        assert_eq!(waiting["state"], "waiting-saml");
        c.send(json!({"v": 2, "cmd": "cancel"})).await;
        assert_eq!(c.recv_skipping_logs().await["ok"], true);
        assert_eq!(next_state(&mut c).await, json!({"v": 2, "type": "event", "event": "state", "state": "disconnected"}));
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", gw.sso_port)).await.is_err());
        assert!(os.calls().is_empty());
    }

    #[tokio::test]
    async fn cancel_without_a_pending_login_is_a_no_op() {
        let (_gw, mut c, os, _state) = connected(GatewayOptions::default()).await;
        c.send(json!({"v": 2, "cmd": "cancel"})).await;
        assert_eq!(c.recv_skipping_logs().await["ok"], true);
        c.send(json!({"v": 2, "cmd": "status"})).await;
        assert_eq!(c.recv_skipping_logs().await["state"], "connected");
        assert!(!os.applied().is_empty());
    }

    #[tokio::test]
    async fn busy_sso_port_disconnects_with_a_clear_reason() {
        let _ports = SAML_PORTS.lock().await;
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let _busy = std::net::TcpListener::bind(("127.0.0.1", gw.sso_port)).unwrap();
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let state = send_connect(&mut c, saml_cmd(&gw)).await;
        assert_eq!(state["state"], "disconnected");
        let reason = state["reason"].as_str().unwrap();
        assert!(reason.contains(&format!("port {} is already in use", gw.sso_port)) && reason.contains("FortiClient"), "{}", reason);
        assert!(state.get("cause").is_none(), "{}", state);
        assert!(os.calls().is_empty());
    }

    // ---- Túnel morto e expiração ----

    /// Keepalive curto nos testes (o LCP echo do Fortinet); a produção usa 10 s.
    const KEEPALIVE: Duration = Duration::from_millis(50);

    /// Conecta numa sessão montada por `session` sobre um fake de SO novo.
    async fn connected_on(
        session: impl FnOnce(std::sync::Arc<dyn crate::net::Os>) -> Session,
        options: GatewayOptions,
    ) -> (FakeGateway, Client, std::sync::Arc<FakeOs>, Value) {
        let gw = FakeGateway::start(options).await;
        let os = std::sync::Arc::new(FakeOs::default());
        let (path, _session) = start_session(allow_all(), session(os.clone())).await;
        let mut c = client(&path).await;
        let state = connect_with(&mut c, &gw, PASSWORD).await;
        assert_eq!(state["state"], "connected", "{}", state);
        (gw, c, os, state)
    }

    async fn connected_with_keepalive(options: GatewayOptions) -> (FakeGateway, Client, std::sync::Arc<FakeOs>, Value) {
        let (gw, c, os, state, _) = connected_session(KEEPALIVE, options).await;
        (gw, c, os, state)
    }

    fn assert_dropped(state: &Value, cause: &str, reason: &str) {
        assert_eq!(state["state"], "disconnected", "{}", state);
        assert_eq!(state["cause"], cause, "{}", state);
        assert!(state["reason"].as_str().unwrap().contains(reason), "{}", state);
    }

    #[tokio::test]
    async fn gateway_that_stops_answering_echo_drops_three_intervals_after_its_last_lcp() {
        let (gw, mut c, os, _) = connected_with_keepalive(GatewayOptions { mute_echo: true, ..Default::default() }).await;
        let started = Instant::now();
        let state = c.recv_skipping_logs().await;
        assert_dropped(&state, "tunnel-dropped", "Tunnel dropped: no response from the gateway");
        // O último LCP do gateway é o Echo-Request dele, logo depois do IPCP: echos nos ticks 1 e 2,
        // queda no 3. Sob carga, o Echo-Request do gateway pode chegar depois do tick 1 e adiar a
        // queda em um tick. Os ticks contam do IPCP, antes do `connected` que `started` marca: daí
        // o piso de um intervalo, e não de dois.
        let echoes = gw.echo_requests();
        assert!((2..=3).contains(&echoes), "{} echo requests", echoes);
        assert!(started.elapsed() >= KEEPALIVE && started.elapsed() < KEEPALIVE * 8, "took {:?}", started.elapsed());
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
        assert_eq!(os.saved_state(), None);
        assert!(os.calls().contains(&OsCall::Down));
        assert_eq!(gw.logouts(), 0);
    }

    #[tokio::test]
    async fn gateway_closing_the_tunnel_tears_down_at_once() {
        // Echo no intervalo de produção (10 s): só o TLS fechado explica a queda dentro do prazo do recv.
        let (gw, mut c, os, _) = connected(GatewayOptions::default()).await;
        gw.close_tunnel();
        let state = c.recv_skipping_logs().await;
        assert_dropped(&state, "tunnel-dropped", "Tunnel dropped: connection closed by the gateway");
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
        assert_eq!(gw.logouts(), 0);
    }

    #[tokio::test]
    async fn gateway_terminating_ppp_is_a_dropped_tunnel() {
        let (gw, mut c, os, _) = connected(GatewayOptions::default()).await;
        gw.terminate();
        let state = c.recv_skipping_logs().await;
        assert_dropped(&state, "tunnel-dropped", "Tunnel dropped: the gateway terminated the PPP session");
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
    }

    #[tokio::test]
    async fn write_stuck_on_a_half_open_tunnel_is_a_dropped_tunnel() {
        let (gw, mut c, os, _) = connected_with_keepalive(GatewayOptions::default()).await;
        let iface = os.take_packets();
        gw.stop_reading();
        // Tráfego até o buffer de envio encher e a escrita travar; para quando a sessão cair.
        tokio::spawn(async move { while iface.tx.send(vec![0x45; 1300]).await.is_ok() {} });
        let state = c.recv_skipping_logs().await;
        assert_dropped(&state, "tunnel-dropped", "Tunnel dropped: write timed out");
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
    }

    #[tokio::test]
    async fn short_auth_timeout_warns_and_then_expires_the_session() {
        let (gw, mut c, os, connected) = connected(GatewayOptions { auth_timeout: Some(1), ..Default::default() }).await;
        // Faltando menos que a antecedência do aviso, ele sai logo depois do connected.
        let warning = c.recv_skipping_logs().await;
        assert_eq!(warning["event"], "expiring", "{}", warning);
        assert_eq!(warning["expires_at"], connected["expires_at"]);
        assert!(!os.applied().is_empty(), "torn down before the expiry");

        let state = c.recv_skipping_logs().await;
        assert_dropped(&state, "expired", "Session expired");
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
        assert_eq!(os.saved_state(), None);
        assert_eq!(gw.logouts(), 0);
    }

    #[tokio::test]
    async fn warning_comes_the_warning_lead_before_the_expiry() {
        let warning = Duration::from_millis(400);
        let options = GatewayOptions { auth_timeout: Some(1), ..Default::default() };
        let (_gw, mut c, _os, _) = connected_on(|os| Session::new(os).with_expiry_warning(warning), options).await;
        let started = Instant::now();
        let event = c.recv_skipping_logs().await;
        assert_eq!(event["event"], "expiring", "{}", event);
        // Expira ~1 s depois do login: o aviso sai ~0,6 s depois dele, não logo no connected.
        assert!(started.elapsed() >= Duration::from_millis(300), "warned after {:?}", started.elapsed());
        let state = c.recv_skipping_logs().await;
        assert_dropped(&state, "expired", "Session expired");
        assert!(started.elapsed() <= Duration::from_millis(1500), "expired after {:?}", started.elapsed());
    }

    /// Relógio de parede adiantável: `skew` segundos à frente do real.
    fn skewed_clock() -> (Clock, std::sync::Arc<std::sync::atomic::AtomicI64>) {
        let skew = std::sync::Arc::new(std::sync::atomic::AtomicI64::new(0));
        let s = skew.clone();
        let clock: Clock = std::sync::Arc::new(move || chrono::Utc::now() + chrono::Duration::seconds(s.load(std::sync::atomic::Ordering::SeqCst)));
        (clock, skew)
    }

    #[tokio::test]
    async fn wall_clock_jump_after_sleep_warns_and_expires_on_the_next_keepalive_tick() {
        use std::sync::atomic::Ordering::SeqCst;
        let (clock, skew) = skewed_clock();
        let tuning = crate::engine::Tuning { keepalive: Some(KEEPALIVE), ..Default::default() };
        let session = move |os| Session::new(os).with_tuning(tuning).with_clock_check(KEEPALIVE).with_clock(clock);
        let (gw, mut c, os, connected) = connected_on(session, GatewayOptions::default()).await;

        // Mac dormiu até 10 min antes da expiração: o relógio monotônico não andou.
        skew.store(AUTH_TIMEOUT as i64 - 600, SeqCst);
        let warning = c.recv_skipping_logs().await;
        assert_eq!(warning["event"], "expiring", "{}", warning);
        assert_eq!(warning["expires_at"], connected["expires_at"]);

        skew.store(AUTH_TIMEOUT as i64 + 1, SeqCst);
        let state = c.recv_skipping_logs().await;
        assert_dropped(&state, "expired", "Session expired");
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
        assert_eq!(gw.logouts(), 0);
    }

    #[tokio::test]
    async fn auth_timeout_counts_from_the_start_of_the_login() {
        use std::sync::atomic::Ordering::SeqCst;
        let (clock, skew) = skewed_clock();
        let gw = FakeGateway::start(GatewayOptions { push: Some(Push::Approve), ..Default::default() }).await;
        let os = std::sync::Arc::new(FakeOs::default());
        let (path, _session) = start_session(allow_all(), Session::new(os.clone()).with_clock(clock)).await;
        let mut c = client(&path).await;
        assert_eq!(connect_with(&mut c, &gw, PASSWORD).await["state"], "waiting-push");
        // Aprovação do push demorou 10 min.
        skew.store(600, SeqCst);
        let state = next_state(&mut c).await;
        assert_eq!(state["state"], "connected", "{}", state);
        assert_counts_from_the_login(&state, AUTH_TIMEOUT, 600);
    }

    #[tokio::test]
    async fn healthy_session_stays_connected_past_three_echo_intervals() {
        // Expiração em 8 h (sem aviso agora) e sem expiração (`auth-timeout` 0).
        for auth_timeout in [None, Some(0)] {
            let (gw, mut c, os, state) = connected_with_keepalive(GatewayOptions { auth_timeout, ..Default::default() }).await;
            assert_eq!(state["expires_at"].is_null(), auth_timeout == Some(0), "{}", state);
            // Os echos saem a cada intervalo ou mais: o 6º prova que ele passou de três. Contar os que cabem num
            // tempo fixo falharia com o relógio do Windows, que atrasa cada um em até 16 ms.
            wait_for_echoes(&gw, 6).await;
            c.send(json!({"v": 2, "cmd": "status"})).await;
            // Nem `expiring` nem `disconnected` antes da resposta.
            let resp = c.recv_skipping_logs().await;
            assert_eq!(resp["type"], "response", "{}", resp);
            assert_eq!(resp["state"], "connected", "{}", resp);
            assert!(!os.applied().is_empty());
        }
    }

    // ---- Troca de rede, wake e recuperação de crash ----

    const GW: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const ECHO_10S: Duration = Duration::from_secs(10);

    /// Chamadas ao SO depois do apply.
    fn calls_after_connect(os: &FakeOs) -> Vec<OsCall> {
        let calls = os.calls();
        let start = calls.iter().position(|c| matches!(c, OsCall::SetDns { .. })).unwrap() + 1;
        calls[start..].to_vec()
    }

    async fn wait_for_echoes(gw: &FakeGateway, n: usize) {
        let started = Instant::now();
        while gw.echo_requests() < n {
            assert!(started.elapsed() < Duration::from_secs(3), "only {} echo requests", gw.echo_requests());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn network_change_moves_the_gateway_route_and_probes_the_tunnel_at_once() {
        // Echo no intervalo de produção (10 s): o echo que chega é o da troca de rede.
        let (gw, _c, os, _, session) = connected_session(ECHO_10S, GatewayOptions::default()).await;
        session.network_changed();
        wait_for_echoes(&gw, 1).await;
        // O /32 é levado ao default novo sem sair da tabela.
        assert_eq!(calls_after_connect(&os), [OsCall::MoveGatewayRoute(GW)]);
        assert_eq!(os.saved_state().unwrap()["gateway_via"], NEW_VIA.to_string());
    }

    #[tokio::test]
    async fn gateway_route_comes_back_on_the_next_change_after_a_failed_move() {
        // Troca de Wi-Fi: a default some antes da nova chegar, e o primeiro refazer falha.
        let (gw, _c, os, _, session) = connected_session(ECHO_10S, GatewayOptions::default()).await;
        os.fail_next_move();
        session.network_changed();
        wait_for_echoes(&gw, 1).await;
        assert!(calls_after_connect(&os).is_empty(), "{:?}", os.calls());
        // O registro continua com o /32 antigo, para o teardown e a recuperação.
        assert_eq!(os.saved_state().unwrap()["gateway_via"], FIRST_VIA.to_string());

        session.network_changed();
        wait_for_echoes(&gw, 2).await;
        assert_eq!(calls_after_connect(&os), [OsCall::MoveGatewayRoute(GW)]);
        assert_eq!(os.saved_state().unwrap()["gateway_via"], NEW_VIA.to_string());
    }

    #[tokio::test]
    async fn burst_of_network_changes_moves_the_route_once() {
        let (gw, mut c, os, _, session) = connected_session(ECHO_10S, GatewayOptions::default()).await;
        for _ in 0..5 {
            session.network_changed();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(super::NETWORK_SETTLE * 2).await;
        assert_eq!(calls_after_connect(&os), [OsCall::MoveGatewayRoute(GW)]);
        assert_eq!(gw.echo_requests(), 1);
        c.send(json!({"v": 2, "cmd": "status"})).await;
        assert_eq!(c.recv_skipping_logs().await["state"], "connected");
    }

    #[tokio::test]
    async fn network_change_with_a_mute_gateway_drops_the_tunnel() {
        // Echo a cada 600 ms: o refazer (~1 s depois do aviso) vem antes da queda (~1,8 s).
        let options = GatewayOptions { mute_echo: true, ..Default::default() };
        let (_gw, mut c, os, _, session) = connected_session(Duration::from_millis(600), options).await;
        session.network_changed();
        let state = c.recv_skipping_logs().await;
        assert_dropped(&state, "tunnel-dropped", "Tunnel dropped: no response from the gateway");
        assert_eq!(calls_after_connect(&os)[0], OsCall::MoveGatewayRoute(GW), "{:?}", os.calls());
        // O teardown remove o /32 pelo next-hop atual.
        assert!(os.calls().contains(&OsCall::RemoveGatewayRoute(GW, NEW_VIA)), "{:?}", os.calls());
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
        assert_eq!(os.saved_state(), None);
    }

    #[tokio::test]
    async fn network_change_while_disconnected_does_nothing() {
        let (_path, session, os) = start_with_os(FakeOs::default()).await;
        session.network_changed();
        tokio::time::sleep(super::NETWORK_SETTLE + Duration::from_millis(200)).await;
        assert!(os.calls().is_empty());
    }

    /// Sobe o Helper sobre um arquivo de estado com este conteúdo e devolve o fake e se o arquivo sobrou.
    async fn start_over_state_file(name: &str, contents: &str) -> (std::sync::Arc<FakeOs>, bool) {
        let dir = std::env::temp_dir().join(format!("ovg-crash-{}-{}", name, std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("state.json");
        std::fs::write(&file, contents).unwrap();
        let (_path, _session, os) = start_with_os(FakeOs::with_state_file(file.clone())).await;
        (os, file.exists())
    }

    #[tokio::test]
    async fn helper_start_undoes_the_leftovers_of_a_crash() {
        let gw: IpAddr = "203.0.113.5".parse().unwrap();
        let via: IpAddr = "192.168.1.1".parse().unwrap();
        let (os, left) = start_over_state_file("full", r#"{"gateway_route":"203.0.113.5","gateway_via":"192.168.1.1","dns":true}"#).await;
        assert_eq!(os.calls(), [OsCall::RemoveDns, OsCall::RemoveGatewayRoute(gw, via)]);
        assert!(!left);

        let (os, left) = start_over_state_file("route", r#"{"gateway_route":"203.0.113.5","gateway_via":"192.168.1.1","dns":false}"#).await;
        assert_eq!(os.calls(), [OsCall::RemoveGatewayRoute(gw, via)]);
        assert!(!left);

        let (os, left) = start_over_state_file("dns", r#"{"gateway_route":null,"gateway_via":null,"dns":true}"#).await;
        assert_eq!(os.calls(), [OsCall::RemoveDns]);
        assert!(!left);

        // Sem arquivo, nada a desfazer.
        let (_path, _session, os) = start_with_os(FakeOs::default()).await;
        assert!(os.calls().is_empty());
    }

    #[tokio::test]
    async fn state_file_without_the_next_hop_keeps_the_route() {
        // Formato anterior ao next-hop: o /32 do mesmo IP pode ser de outro software.
        let (os, left) = start_over_state_file("old", r#"{"gateway_route":"203.0.113.5","dns":true}"#).await;
        assert_eq!(os.calls(), [OsCall::RemoveDns]);
        assert!(!left);
    }

    #[tokio::test]
    async fn unreadable_state_file_is_discarded_without_touching_the_network() {
        for (name, contents) in [("corrupt", "{\"gateway_ro"), ("bad-ip", r#"{"gateway_route":"not-an-ip","gateway_via":"192.168.1.1","dns":true}"#)] {
            let (os, left) = start_over_state_file(name, contents).await;
            assert!(os.calls().is_empty(), "{}: {:?}", name, os.calls());
            assert!(!left, "{}", name);
        }
    }

    // ---- Reconexão automática ----

    /// Conectada com `auto_reconnect` e os prazos curtos de `quick_reconnect`, que `session` pode
    /// trocar; `otp` vai no `connect`.
    async fn resumable(
        options: GatewayOptions,
        session: impl FnOnce(Session) -> Session,
        otp: Option<&str>,
    ) -> (FakeGateway, Client, std::sync::Arc<FakeOs>, Value, std::sync::Arc<Session>) {
        let gw = FakeGateway::start(options).await;
        let os = std::sync::Arc::new(FakeOs::default());
        let (path, session) = start_session(allow_all(), session(Session::new(os.clone()).with_reconnect(quick_reconnect()))).await;
        let mut c = client(&path).await;
        let mut cmd = connect_cmd(&gw, PASSWORD);
        cmd["otp"] = json!(otp);
        cmd["auto_reconnect"] = json!(true);
        let state = send_connect(&mut c, cmd).await;
        assert_eq!(state["state"], "connected", "{}", state);
        (gw, c, os, state, session)
    }

    /// O próximo estado é o `connecting` da reconexão.
    async fn assert_resuming(c: &mut Client) {
        let state = next_state(c).await;
        assert_eq!(state, json!({"v": 2, "type": "event", "event": "state", "state": "connecting", "profile_id": PROFILE_ID, "resuming": true}));
    }

    /// O próximo estado é `connected`; devolve-o.
    async fn assert_back(c: &mut Client) -> Value {
        let state = next_state(c).await;
        assert_eq!(state["state"], "connected", "{}", state);
        state
    }

    /// Quantos segundos o `expires_at` andou de `before` para `after`.
    fn expiry_moved(before: &Value, after: &Value) -> i64 {
        let at = |s: &Value| chrono::DateTime::parse_from_rfc3339(s["expires_at"].as_str().unwrap()).unwrap();
        (at(after) - at(before)).num_seconds()
    }

    async fn wait_until(what: &str, cond: impl Fn() -> bool) {
        let started = Instant::now();
        while !cond() {
            assert!(started.elapsed() < Duration::from_secs(3), "{}", what);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn dropped_tunnel_reopens_with_the_same_cookie_and_keeps_the_expiry() {
        let (gw, mut c, os, before, _) = resumable(GatewayOptions::default(), |s| s, None).await;
        gw.close_tunnel();
        assert_resuming(&mut c).await;
        let after = assert_back(&mut c).await;
        assert_connected_state(&after);
        assert_eq!(after["expires_at"], before["expires_at"]);
        assert_eq!(gw.logins(), 1);
        // A rede sai na queda e volta com o túnel.
        let routes = SPLIT_ROUTES.map(|(a, m)| route(a, m));
        let mut calls = applied_calls(&routes);
        calls.extend([OsCall::RemoveDns, OsCall::Down, OsCall::RemoveGatewayRoute(GW, FIRST_VIA)]);
        calls.extend(applied_calls(&routes));
        assert_eq!(os.calls(), calls);
        disconnect(&mut c).await;
        assert_eq!(gw.logouts(), 1);
    }

    #[tokio::test]
    async fn refused_cookie_logs_in_again_once_and_the_expiry_counts_from_the_new_login() {
        use std::sync::atomic::Ordering::SeqCst;
        let (clock, skew) = skewed_clock();
        let (gw, mut c, _os, before, _) = resumable(GatewayOptions::default(), |s| s.with_clock(clock), None).await;
        skew.store(100, SeqCst);
        gw.expire_cookie();
        gw.close_tunnel();
        assert_resuming(&mut c).await;
        let after = assert_back(&mut c).await;
        assert_eq!(gw.logins(), 2);
        let moved = expiry_moved(&before, &after);
        assert!((99..=101).contains(&moved), "{}", moved);
    }

    #[tokio::test]
    async fn refused_cookie_of_a_session_that_used_an_otp_ends_expired_without_a_login() {
        let (gw, mut c, os, _, _) = resumable(GatewayOptions { require_otp: true, ..Default::default() }, |s| s, Some(OTP)).await;
        gw.expire_cookie();
        gw.close_tunnel();
        assert_resuming(&mut c).await;
        let state = next_state(&mut c).await;
        assert_dropped(&state, "expired", "The session ended at the gateway");
        assert_eq!(gw.logins(), 1);
        assert_eq!(gw.realms().len(), 1);
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
    }

    #[tokio::test]
    async fn second_factor_asked_in_the_silent_login_ends_expired_without_waiting() {
        for push in [false, true] {
            let (gw, mut c, _os, _, _) = resumable(GatewayOptions::default(), |s| s, None).await;
            if push {
                gw.offer_push(Push::Approve);
            } else {
                gw.require_otp();
            }
            gw.expire_cookie();
            gw.close_tunnel();
            assert_resuming(&mut c).await;
            // Direto ao `disconnected`, sem `waiting-push` nem `waiting-otp`.
            let state = next_state(&mut c).await;
            assert_dropped(&state, "expired", if push { "asked for a push approval" } else { "asked for an OTP code" });
            assert_eq!(gw.logins(), 1);
        }
    }

    #[tokio::test]
    async fn refused_silent_login_ends_expired_after_exactly_one_attempt() {
        let (gw, mut c, _os, _, _) = resumable(GatewayOptions::default(), |s| s, None).await;
        gw.refuse_password();
        gw.expire_cookie();
        gw.close_tunnel();
        assert_resuming(&mut c).await;
        let state = next_state(&mut c).await;
        assert_dropped(&state, "expired", "The gateway refused the saved password");
        // O login do connect e uma só tentativa silenciosa.
        assert_eq!(gw.realms().len(), 2);
    }

    #[tokio::test]
    async fn drop_after_three_silent_logins_in_the_same_window_ends_tunnel_dropped() {
        let (gw, mut c, os, _, _) = resumable(GatewayOptions::default(), |s| s, None).await;
        for _ in 0..3 {
            gw.expire_cookie();
            gw.close_tunnel();
            assert_resuming(&mut c).await;
            assert_back(&mut c).await;
        }
        gw.expire_cookie();
        gw.close_tunnel();
        let state = next_state(&mut c).await;
        assert_dropped(&state, "tunnel-dropped", "after 3 automatic logins");
        assert_eq!(gw.logins(), 4);
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
    }

    #[tokio::test]
    async fn tunnel_up_for_the_stable_time_starts_a_new_window() {
        let stable = Duration::from_millis(200);
        let (gw, mut c, _os, _, _) = resumable(GatewayOptions::default(), |s| s.with_reconnect(Reconnect { stable, ..quick_reconnect() }), None).await;
        for _ in 0..4 {
            tokio::time::sleep(stable * 2).await;
            gw.expire_cookie();
            gw.close_tunnel();
            assert_resuming(&mut c).await;
            assert_back(&mut c).await;
        }
        assert_eq!(gw.logins(), 5);
    }

    #[tokio::test]
    async fn unreachable_gateway_is_retried_with_growing_waits_until_the_window_ends() {
        let window = Duration::from_millis(1500);
        let reconnect = Reconnect { window, first_wait: Duration::from_millis(100), max_wait: Duration::from_millis(400), ..quick_reconnect() };
        let (gw, mut c, os, _, _) = resumable(GatewayOptions::default(), |s| s.with_reconnect(reconnect), None).await;
        gw.set_offline(true);
        let started = Instant::now();
        gw.close_tunnel();
        assert_resuming(&mut c).await;
        let state = next_state(&mut c).await;
        assert_dropped(&state, "tunnel-dropped", "Could not reconnect");
        assert!(started.elapsed() >= window && started.elapsed() < window * 2, "took {:?}", started.elapsed());
        // Tentativas em 0; 0,1; 0,3; 0,7 e 1,1 s (e talvez 1,5): com a espera fixa de 0,1 s seriam 15.
        assert!((4..=6).contains(&gw.offline_attempts()), "{} attempts", gw.offline_attempts());
        assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
        assert_eq!(gw.logouts(), 0);
    }

    /// A espera é de cada queda: a seguinte começa na hora, ainda que a volta anterior tenha demorado.
    #[tokio::test]
    async fn each_drop_is_answered_at_once_however_long_the_last_one_took() {
        let reconnect = Reconnect { first_wait: Duration::from_secs(2), max_wait: Duration::from_secs(60), ..quick_reconnect() };
        let (gw, mut c, _os, _, _) = resumable(GatewayOptions::default(), |s| s.with_reconnect(reconnect), None).await;
        for offline in [true, false, false] {
            gw.set_offline(offline);
            gw.close_tunnel();
            assert_resuming(&mut c).await;
            if offline {
                wait_until("no attempt with the gateway out", || gw.offline_attempts() > 0).await;
                gw.set_offline(false);
            }
            let dropped = Instant::now();
            assert_back(&mut c).await;
            assert!(offline || dropped.elapsed() < Duration::from_secs(1), "{:?}", dropped.elapsed());
        }
        assert_eq!(gw.logins(), 1);
    }

    #[tokio::test]
    async fn time_asleep_does_not_count_in_the_reconnection_window() {
        let window = Duration::from_millis(200);
        let awake = std::sync::Arc::new(Mutex::new(Duration::from_secs(60)));
        let clock = awake.clone();
        let (gw, mut c, _os, _, _) = resumable(
            GatewayOptions::default(),
            |s| s.with_reconnect(Reconnect { window, ..quick_reconnect() }).with_awake_clock(std::sync::Arc::new(move || *clock.lock().unwrap())),
            None,
        )
        .await;
        gw.set_offline(true);
        gw.close_tunnel();
        assert_resuming(&mut c).await;
        // Dormindo: o relógio do tokio passa do fim da janela, e o de máquina acordada não anda.
        tokio::time::sleep(window * 3).await;
        gw.set_offline(false);
        assert_back(&mut c).await;

        gw.set_offline(true);
        gw.close_tunnel();
        assert_resuming(&mut c).await;
        *awake.lock().unwrap() += window;
        assert_dropped(&next_state(&mut c).await, "tunnel-dropped", "Could not reconnect");
    }

    #[tokio::test]
    async fn network_change_during_the_reconnection_tries_again_at_once() {
        let reconnect = Reconnect { first_wait: Duration::from_secs(30), max_wait: Duration::from_secs(30), ..quick_reconnect() };
        let (gw, mut c, _os, _, session) = resumable(GatewayOptions::default(), |s| s.with_reconnect(reconnect), None).await;
        gw.set_offline(true);
        gw.close_tunnel();
        assert_resuming(&mut c).await;
        wait_until("no first attempt", || gw.offline_attempts() == 1).await;
        gw.set_offline(false);
        session.network_changed();
        // Sem o aviso, a próxima tentativa só sairia depois do fim da janela.
        assert_back(&mut c).await;
        assert_eq!(gw.offline_attempts(), 1);
        assert_eq!(gw.logins(), 1);
    }

    #[tokio::test]
    async fn expiry_of_a_password_session_logs_in_again_with_a_new_expiry() {
        use std::sync::atomic::Ordering::SeqCst;
        let (clock, skew) = skewed_clock();
        let (gw, mut c, _os, before, _) = resumable(GatewayOptions::default(), |s| s.with_clock(clock).with_clock_check(KEEPALIVE), None).await;
        skew.store(AUTH_TIMEOUT as i64 + 1, SeqCst);
        assert_resuming(&mut c).await;
        let after = assert_back(&mut c).await;
        assert_eq!(gw.logins(), 2);
        let moved = expiry_moved(&before, &after);
        // Com folga para o próprio login, numa máquina carregada.
        assert!((AUTH_TIMEOUT as i64..AUTH_TIMEOUT as i64 + 60).contains(&moved), "{}", moved);
    }

    #[tokio::test]
    async fn expiring_warns_once_per_expiry_across_the_reconnection() {
        use std::sync::atomic::Ordering::SeqCst;
        let (clock, skew) = skewed_clock();
        // Antecedência maior que o prazo da autenticação: o aviso sai logo depois de cada `connected`.
        let warning = Duration::from_secs(AUTH_TIMEOUT as u64 * 2);
        let (gw, mut c, _os, before, _) = resumable(GatewayOptions::default(), |s| s.with_expiry_warning(warning).with_clock(clock), None).await;
        assert_eq!(c.recv_skipping_logs().await["event"], "expiring");

        // Mesma autenticação na volta: o mesmo `expires_at` não avisa de novo.
        gw.close_tunnel();
        assert_resuming(&mut c).await;
        assert_eq!(assert_back(&mut c).await["expires_at"], before["expires_at"]);
        let quiet = Instant::now();
        while quiet.elapsed() < Duration::from_millis(300) {
            if let Ok(Some(frame)) = tokio::time::timeout(Duration::from_millis(50), c.recv()).await {
                assert_ne!(frame["event"], "expiring", "{}", frame);
            }
        }

        // Um login em silêncio traz outro `expires_at`, que pode avisar.
        skew.store(100, SeqCst);
        gw.expire_cookie();
        gw.close_tunnel();
        assert_resuming(&mut c).await;
        let after = assert_back(&mut c).await;
        assert_ne!(after["expires_at"], before["expires_at"]);
        let warned = c.recv_skipping_logs().await;
        assert_eq!((warned["event"].as_str(), &warned["expires_at"]), (Some("expiring"), &after["expires_at"]), "{}", warned);
    }

    /// Sessão reconectando contra o gateway inalcançável, depois da primeira tentativa e longe da próxima.
    async fn stuck_resuming() -> (FakeGateway, Client, std::sync::Arc<FakeOs>) {
        let reconnect = Reconnect { first_wait: Duration::from_secs(30), max_wait: Duration::from_secs(30), ..quick_reconnect() };
        let (gw, mut c, os, _, _) = resumable(GatewayOptions::default(), |s| s.with_reconnect(reconnect), None).await;
        gw.set_offline(true);
        gw.close_tunnel();
        assert_resuming(&mut c).await;
        wait_until("no first attempt", || gw.offline_attempts() == 1).await;
        gw.set_offline(false);
        (gw, c, os)
    }

    #[tokio::test]
    async fn disconnect_or_cancel_during_the_reconnection_logs_out_without_a_cause() {
        for cmd in ["disconnect", "cancel"] {
            let (gw, mut c, os) = stuck_resuming().await;
            c.send(json!({"v": 2, "cmd": cmd})).await;
            assert_eq!(c.recv_skipping_logs().await, json!({"v": 2, "type": "response", "ok": true}));
            assert_eq!(next_state(&mut c).await, json!({"v": 2, "type": "event", "event": "state", "state": "disconnected"}));
            assert_eq!(gw.logouts(), 1, "{}", cmd);
            assert_eq!(gw.logins(), 1, "{}", cmd);
            assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
        }
    }

    #[tokio::test]
    async fn connect_during_the_reconnection_is_refused() {
        let (gw, mut c, _os) = stuck_resuming().await;
        c.send(connect_cmd(&gw, PASSWORD)).await;
        let r = c.recv_skipping_logs().await;
        assert_eq!(r["ok"], false, "{}", r);
        assert_eq!(r["error"], "A session is already active", "{}", r);
        c.send(json!({"v": 2, "cmd": "status"})).await;
        let status = c.recv_skipping_logs().await;
        assert_eq!((&status["state"], &status["resuming"]), (&json!("connecting"), &json!(true)), "{}", status);
    }

    #[tokio::test]
    async fn without_auto_reconnect_a_drop_ends_the_session_as_before() {
        for flag in [Some(false), None] {
            let gw = FakeGateway::start(GatewayOptions::default()).await;
            let os = std::sync::Arc::new(FakeOs::default());
            let (path, _session) = start_session(allow_all(), Session::new(os.clone()).with_reconnect(quick_reconnect())).await;
            let mut c = client(&path).await;
            let mut cmd = connect_cmd(&gw, PASSWORD);
            if let Some(flag) = flag {
                cmd["auto_reconnect"] = json!(flag);
            }
            assert_eq!(send_connect(&mut c, cmd).await["state"], "connected");
            gw.expire_cookie();
            gw.close_tunnel();
            let state = next_state(&mut c).await;
            assert_dropped(&state, "tunnel-dropped", "Tunnel dropped: connection closed by the gateway");
            assert_eq!(gw.logins(), 1);
            assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
        }
    }
}
