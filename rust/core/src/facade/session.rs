//! A Sessão como a janela a mostra: o que o Helper conta pelos eventos, que são a única fonte da
//! verdade, mais o Connect desta janela que ainda não saiu e o pedido dela que o Helper não confirmou.

use chrono::{DateTime, FixedOffset, Utc};

use crate::helper_client::{Credentials, Question};
use crate::models::{ConnectionState, LoginOption, VpnProfile};

const HELPER_GONE: &str = "The Helper stopped responding, so the session ended.";
const HELPER_GONE_BEFORE_LOGIN: &str = "The Helper stopped responding.";

pub(super) enum Status<'a> {
    /// O Connect que ainda não saiu para o Helper: espera a senha, a pessoa ou, numa troca, o fim da Sessão.
    Waiting,
    Connecting,
    /// O endereço do login.
    WaitingSignIn(&'a str),
    WaitingApproval,
    WaitingCode,
    Connected(Up<'a>),
    /// `None` se a janela não viu a Sessão no ar.
    Reconnecting(Option<Before<'a>>),
    Disconnecting,
    /// O login ou a conexão falhou: o motivo.
    Failed(&'a str),
    /// O túnel da Sessão caiu: a hora, HH:MM, e o motivo do Helper, se ele diz algo além disso.
    Dropped(&'a str, Option<&'a str>),
    /// A autenticação da Sessão expirou: o mesmo de [`Status::Dropped`].
    Expired(&'a str, Option<&'a str>),
    /// A Sessão terminou sem ninguém pedir e sem o Helper dizer que caiu ou expirou: o motivo.
    Ended(&'a str),
}

/// O que o Helper conta da Sessão no ar.
pub(super) struct Up<'a> {
    pub since: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub ip: &'a str,
    pub dns_servers: &'a [String],
    pub dns_domains: &'a [String],
    pub full_tunnel: bool,
}

/// A Sessão como estava no ar antes da Reconexão automática.
pub(super) struct Before<'a> {
    pub up: Up<'a>,
    /// Quando ela saiu do ar.
    pub at: DateTime<FixedOffset>,
}

impl Before<'_> {
    /// Uma regra só para a palavra e a hora, na reconexão e no fim dela: quem saiu do ar já passada a
    /// expiração prevista expirou nela, seja qual for o `cause` com que o Helper desista.
    pub fn expired(&self) -> Option<DateTime<FixedOffset>> {
        let due = self.up.expires_at.filter(|due| *due <= self.at)?;
        Some(due.with_timezone(self.at.offset()))
    }
}

fn up(state: &ConnectionState) -> Option<Up<'_>> {
    let ConnectionState::Connected { profile_id: _, ip, since, expires_at, dns_servers, dns_domains, full_tunnel } = state else { return None };
    Some(Up { since: *since, expires_at: *expires_at, ip, dns_servers, dns_domains, full_tunnel: *full_tunnel })
}

/// O que a fachada tem de pedir para o estado andar.
pub(super) enum Step {
    /// Lê as credenciais, antes de mexer na Sessão.
    Prepare(u64, VpnProfile),
    Connect(u64, VpnProfile, Credentials, Option<String>),
    /// O id do pedido e o Profile cuja Sessão ele encerra.
    Disconnect(u64, String),
    /// O id do pedido e o código que a pessoa digitou para o gateway.
    SendCode(u64, String),
}

/// Um Connect à espera das credenciais, da escolha da opção de login e, com Sessão em outro Profile (a
/// troca), do fim dela.
struct Attempt {
    /// O do pedido das credenciais.
    id: u64,
    to: VpnProfile,
    creds: Option<Credentials>,
    /// Só até o `connect` sair.
    otp: Option<String>,
    /// As opções de login a oferecer, da tentativa anterior, que parou nelas; vazio sem nada a escolher.
    options: Vec<LoginOption>,
    /// A opção de login do `to` é a que a pessoa escolheu agora, e não a do Profile gravado.
    chosen: bool,
}

impl Attempt {
    /// Só com as credenciais lidas: o que falta nelas aparece antes de a pessoa digitar o OTP.
    fn asks_otp(&self) -> bool {
        self.creds.is_some() && self.to.needs_otp() && self.otp.is_none()
    }

    fn asks(&self) -> bool {
        self.asks_otp() || !self.options.is_empty()
    }
}

/// O código que o gateway espera: existe enquanto o Helper está em `waiting-otp`.
struct CodeAsk {
    id: u64,
    /// A resposta saiu: o pedido não aparece mais.
    sent: bool,
    /// Por que a resposta anterior não saiu.
    error: Option<String>,
}

/// O que um login pede à pessoa agora, com o id que a resposta devolve.
pub(super) enum Asking<'a> {
    Otp(u64, &'a VpnProfile),
    Code { id: u64, profile_id: &'a str, prompt: &'a str, hidden: bool, error: Option<&'a str> },
    Certificate { id: u64, profile_id: &'a str, digest: &'a str, host: &'a str },
    LoginOption(u64, &'a VpnProfile, &'a [LoginOption]),
}

impl Asking<'_> {
    pub fn id(&self) -> u64 {
        match self {
            Self::Otp(id, _) | Self::Code { id, .. } | Self::Certificate { id, .. } | Self::LoginOption(id, ..) => *id,
        }
    }
}

pub(super) struct DisconnectError {
    /// O Profile em cujo painel o usuário pediu: o dono da Sessão ou o destino da troca.
    pub asked_on: String,
    /// O dono da Sessão que continua.
    pub owner: String,
    pub reason: String,
}

pub(super) struct Session {
    /// O último estado que o Helper mandou.
    helper: ConnectionState,
    /// Na Reconexão automática, o `connected` de antes dela e quando ele saiu: o Helper não manda
    /// nenhum dos dois no `connecting`.
    before_drop: Option<(ConnectionState, DateTime<FixedOffset>)>,
    pending: Option<Pending>,
    /// Como terminou a última tentativa; vale até a próxima, em qualquer Profile.
    end: Option<EndReason>,
    unowned: Option<String>,
    disconnect_error: Option<DisconnectError>,
    attempt: Option<Attempt>,
    own: Option<OwnLogin>,
    /// O Profile com a opção de login escolhida que acabou de virar Sessão, a gravar.
    option_to_save: Option<VpnProfile>,
    code: Option<CodeAsk>,
    /// O pedido cujo código saiu, enquanto o login dele segue: o gateway ainda pode recusar e pedir outro.
    checking: Option<u64>,
    /// O Profile de uma Sessão que o `disconnect` já encerrou, mas o canal de eventos ainda não: o que
    /// chegar dele é de antes do fim.
    leftover: Option<String>,
    /// O canal de eventos está aberto. Sem Helper nenhum, o aviso de que ele sumiu se repete.
    up: bool,
    /// O id do último pedido: a resposta a um pedido que já não vale traz outro.
    last_request: u64,
}

struct Pending {
    id: u64,
    profile_id: String,
    kind: RequestKind,
}

/// O login que esta janela pediu, do `connect` até ele acabar. É o único em que ela abre o navegador
/// sozinha: o de um login da CLI é a CLI que abre.
struct OwnLogin {
    /// O Profile como foi no `connect`: um certificado recusado e as opções de login são deste gateway.
    to: VpnProfile,
    /// O do `connect`: recusado, o login que vier é de outro cliente.
    request: u64,
    /// O último endereço já entregue para abrir.
    opened: Option<String>,
    /// Como em [`Attempt::chosen`]: a opção é gravada se este login virar Sessão.
    chosen: bool,
}

impl OwnLogin {
    /// O estado ainda é deste login. Uma Reconexão automática não é (ADR 0007).
    fn continues_in(&self, state: &ConnectionState) -> bool {
        let logging_in = match state {
            ConnectionState::Connecting { resuming, .. } => !resuming,
            ConnectionState::WaitingSaml { .. } | ConnectionState::WaitingPush { .. } | ConnectionState::WaitingOtp { .. } => true,
            ConnectionState::Disconnected
            | ConnectionState::Connected { .. }
            | ConnectionState::Disconnecting
            | ConnectionState::Error { .. } => false,
        };
        logging_in && state.profile_id() == Some(&self.to.id)
    }
}

#[derive(PartialEq)]
enum RequestKind {
    /// `accepted`: o Helper já respondeu ao `connect`. O próximo estado que chega ainda pode ser o de
    /// antes: a resposta e os eventos vêm por conexões e threads diferentes.
    Connect { accepted: bool },
    Disconnect,
}

struct EndReason {
    profile_id: String,
    how: Ending,
    /// O certificado a confiar, no login desta janela que o gateway não passou na verificação. Some
    /// junto com o motivo, na tentativa seguinte.
    cert: Option<CertAsk>,
}

pub(super) struct CertAsk {
    id: u64,
    pub digest: String,
    /// O host e a porta que apresentaram o certificado.
    pub gateway: (String, u16),
}

/// Como a última tentativa terminou.
pub(super) enum Ending {
    /// O login ou a conexão falhou: o motivo.
    Failed(String),
    /// A queda que o Helper declarou no `cause`, com a hora, HH:MM, e o motivo dele, se diz algo além
    /// disso.
    Dropped(String, Option<String>),
    /// A expiração que o Helper declarou no `cause`: o mesmo de [`Ending::Dropped`].
    Expired(String, Option<String>),
    /// A Sessão no ar terminou sem `cause` (o Helper sumiu, por exemplo): o motivo.
    Ended(String),
}

impl EndReason {
    fn failed(profile_id: String, reason: String) -> Self {
        Self { profile_id, how: Ending::Failed(reason), cert: None }
    }
}

/// O Profile ainda é o que pediu a opção de login: o mesmo gateway, a mesma forma de login e nenhuma gravada.
pub(super) fn still_lacks_option(now: &VpnProfile, then: &VpnProfile) -> bool {
    (&now.id, &now.host, now.port, &now.auth_type) == (&then.id, &then.host, then.port, &then.auth_type)
        && now.realm.as_deref().unwrap_or_default().is_empty()
}

impl Session {
    pub fn new() -> Self {
        Self { helper: ConnectionState::Disconnected, before_drop: None, pending: None, end: None, unowned: None, disconnect_error: None, attempt: None, own: None, option_to_save: None, code: None, checking: None, leftover: None, up: false, last_request: 0 }
    }

    /// O estado de um Profile: o do Connect que espera, o dono da Sessão ou a última tentativa; `None`
    /// nos outros.
    pub fn status_of(&self, profile_id: &str) -> Option<Status<'_>> {
        if self.waiting().is_some_and(|to| to.id == profile_id) {
            return Some(Status::Waiting);
        }
        if let Some((_, status)) = self.live().filter(|(owner, _)| *owner == profile_id) {
            return Some(status);
        }
        let e = self.end.as_ref().filter(|e| e.profile_id == profile_id)?;
        Some(match &e.how {
            Ending::Failed(reason) => Status::Failed(reason),
            Ending::Dropped(at, why) => Status::Dropped(at, why.as_deref()),
            Ending::Expired(at, why) => Status::Expired(at, why.as_deref()),
            Ending::Ended(reason) => Status::Ended(reason),
        })
    }

    /// O Profile da Sessão ou do login em curso, ainda que terminando, e o estado dele.
    pub fn live(&self) -> Option<(&str, Status<'_>)> {
        if let Some(p) = &self.pending {
            let status = if p.kind == RequestKind::Disconnect { Status::Disconnecting } else { Status::Connecting };
            return Some((&p.profile_id, status));
        }
        let status = match &self.helper {
            ConnectionState::Connecting { resuming: true, .. } => {
                Status::Reconnecting(self.before_drop.as_ref().and_then(|(state, at)| Some(Before { up: up(state)?, at: *at })))
            }
            ConnectionState::Connecting { .. } => Status::Connecting,
            ConnectionState::WaitingSaml { url, .. } => Status::WaitingSignIn(url),
            ConnectionState::WaitingPush { .. } => Status::WaitingApproval,
            ConnectionState::WaitingOtp { .. } => Status::WaitingCode,
            state @ ConnectionState::Connected { .. } => Status::Connected(up(state)?),
            ConnectionState::Disconnected | ConnectionState::Disconnecting | ConnectionState::Error { .. } => return None,
        };
        Some((self.helper.profile_id()?, status))
    }

    /// O Profile tem a Sessão, ou o Connect que espera para começá-la.
    pub fn uses(&self, profile_id: &str) -> bool {
        self.live().is_some_and(|(owner, _)| owner == profile_id) || self.waiting().is_some_and(|to| to.id == profile_id)
    }

    /// O Profile da Sessão ou do login no ar, ou o do Connect que espera: enquanto há um, o Helper não
    /// pode ser trocado.
    pub fn holder(&self) -> Option<&str> {
        self.live().map(|(owner, _)| owner).or_else(|| self.waiting().map(|to| to.id.as_str()))
    }

    /// O Profile do que está em curso: o do Connect que espera ou, sem ele, o da Sessão. É nele que a
    /// janela abre.
    pub fn current(&self) -> Option<&str> {
        self.waiting().map(|to| to.id.as_str()).or_else(|| self.live().map(|(owner, _)| owner))
    }

    /// O Profile da última tentativa ou Sessão, que já acabou.
    pub fn last(&self) -> Option<&str> {
        self.end.as_ref().map(|e| e.profile_id.as_str())
    }

    /// Esquece o que ficou de um Profile excluído.
    pub fn forget(&mut self, profile_id: &str) {
        self.end.take_if(|e| e.profile_id == profile_id);
        self.disconnect_error.take_if(|e| e.asked_on == profile_id || e.owner == profile_id);
    }

    /// O endereço a abrir sozinho agora: o do login desta janela, uma vez cada.
    pub fn take_url_to_open(&mut self) -> Option<String> {
        let ConnectionState::WaitingSaml { profile_id, url } = &self.helper else { return None };
        let own = self.own.as_mut().filter(|own| own.to.id == *profile_id)?;
        if own.opened.as_ref() == Some(url) {
            return None;
        }
        own.opened = Some(url.clone());
        own.opened.clone()
    }

    /// Por que o último Disconnect não encerrou a Sessão. Só existe enquanto ela continua.
    pub fn disconnect_error(&self) -> Option<&DisconnectError> {
        self.disconnect_error.as_ref()
    }

    /// O motivo de uma falha sem Profile dono, a de antes de o app abrir: vale até a próxima tentativa.
    pub fn unowned_failure(&self) -> Option<&str> {
        self.unowned.as_deref()
    }

    /// O Profile do Connect que ainda não saiu.
    pub fn waiting(&self) -> Option<&VpnProfile> {
        self.attempt.as_ref().map(|a| &a.to)
    }

    /// Começa uma tentativa, ou a troca se a Sessão é de outro Profile; `None` se não há o que fazer:
    /// o Profile já é o dono dela ou já espera a vez.
    pub fn connect(&mut self, to: VpnProfile) -> Option<Step> {
        if self.waiting().is_some_and(|t| t.id == to.id) || self.live().is_some_and(|(owner, _)| owner == to.id) {
            return None;
        }
        (self.end, self.unowned) = (None, None);
        self.disconnect_error = None;
        self.last_request += 1;
        let id = self.last_request;
        self.attempt = Some(Attempt { id, to: to.clone(), creds: None, otp: None, options: Vec::new(), chosen: false });
        Some(Step::Prepare(id, to))
    }

    /// As credenciais da tentativa `id`, ou o que falta nelas, que a encerra sem tocar na Sessão.
    #[must_use]
    pub fn on_prepared(&mut self, id: u64, result: Result<Credentials, String>) -> Option<Step> {
        match result {
            Ok(creds) => self.attempt.as_mut().filter(|a| a.id == id)?.creds = Some(creds),
            Err(reason) => {
                let profile_id = self.attempt.take_if(|a| a.id == id)?.to.id;
                self.end = Some(EndReason::failed(profile_id, reason));
            }
        }
        self.advance()
    }

    /// O pedido pendente; um por vez. O do Connect que espera vem primeiro, porque é a última ação da pessoa.
    pub fn asking(&self) -> Option<Asking<'_>> {
        if let Some(attempt) = self.attempt.as_ref().filter(|a| a.asks()) {
            return Some(match attempt.options.as_slice() {
                [] => Asking::Otp(attempt.id, &attempt.to),
                options => Asking::LoginOption(attempt.id, &attempt.to, options),
            });
        }
        let disconnecting = self.pending.as_ref().is_some_and(|p| p.kind == RequestKind::Disconnect);
        match (&self.code, &self.helper) {
            // De qualquer cliente: a CLI não pergunta o código no terminal (ADR 0005).
            (Some(code), ConnectionState::WaitingOtp { profile_id, prompt, hidden }) if !code.sent && !disconnecting => {
                Some(Asking::Code { id: code.id, profile_id, prompt, hidden: *hidden, error: code.error.as_deref() })
            }
            _ => {
                let end = self.end.as_ref()?;
                let cert = end.cert.as_ref()?;
                Some(Asking::Certificate { id: cert.id, profile_id: &end.profile_id, digest: &cert.digest, host: &cert.gateway.0 })
            }
        }
    }

    /// O pedido cujo código o gateway confere agora, sem outro a responder.
    pub fn checking_code(&self) -> Option<u64> {
        self.checking.filter(|_| self.asking().is_none())
    }

    /// A resposta ao pedido `id`, já conferida; a de um pedido que passou não faz nada. `profiles` são
    /// os gravados agora: a CLI pode ter removido ou mudado o do OTP com a sheet aberta.
    #[must_use]
    pub fn submit_code(&mut self, id: u64, code: String, profiles: &[VpnProfile]) -> Option<Step> {
        match self.asking().filter(|a| a.id() == id)? {
            Asking::Otp(..) => {
                let attempt = self.attempt.as_mut()?;
                let Some(to) = profiles.iter().find(|p| p.id == attempt.to.id) else {
                    self.attempt = None;
                    return None;
                };
                attempt.otp = Some(code);
                if *to != attempt.to {
                    attempt.to = to.clone();
                    // As credenciais lidas são do Profile de antes.
                    attempt.creds = None;
                    return Some(Step::Prepare(attempt.id, to.clone()));
                }
                self.advance()
            }
            Asking::Code { .. } => {
                self.code.as_mut()?.sent = true;
                self.checking = Some(id);
                Some(Step::SendCode(id, code))
            }
            Asking::Certificate { .. } | Asking::LoginOption(..) => None,
        }
    }

    /// A opção de login escolhida no pedido `id`, com que a tentativa segue. `profiles` são os gravados agora,
    /// como em [`Session::submit_code`].
    #[must_use]
    pub fn choose_login_option(&mut self, id: u64, option: String, profiles: &[VpnProfile]) -> Option<Step> {
        let attempt = self.attempt.as_mut().filter(|a| a.id == id && a.options.iter().any(|o| o.id == option))?;
        // Um Profile que a CLI apontou para outro gateway não conecta com a opção deste.
        let Some(to) = profiles.iter().find(|p| still_lacks_option(p, &attempt.to)) else {
            let profile_id = self.attempt.take()?.to.id;
            if profiles.iter().any(|p| p.id == profile_id) {
                self.fail(profile_id, "The Profile changed while the app waited for a login option. Connect again.".into());
            }
            return None;
        };
        attempt.to = VpnProfile { realm: Some(option), ..to.clone() };
        attempt.options.clear();
        attempt.chosen = true;
        Some(Step::Prepare(id, attempt.to.clone()))
    }

    /// O Profile com a opção de login a gravar, uma vez: a escolhida no login desta janela que virou Sessão.
    pub fn take_option_to_save(&mut self) -> Option<VpnProfile> {
        self.option_to_save.take()
    }

    /// Consome o pedido `id` de certificado: o Profile e o que confiar.
    pub fn take_certificate(&mut self, id: u64) -> Option<(String, CertAsk)> {
        self.asking().filter(|a| a.id() == id)?;
        let end = self.end.as_mut()?;
        let cert = end.cert.take_if(|c| c.id == id)?;
        Some((end.profile_id.clone(), cert))
    }

    /// Uma tentativa que falhou aqui mesmo, antes do Helper.
    pub fn fail(&mut self, profile_id: String, reason: String) {
        self.end = Some(EndReason::failed(profile_id, reason));
    }

    /// Desiste do pedido `id` e do login dele, também com o código dele já no gateway. No OTP, a Sessão atual
    /// não é tocada.
    #[must_use]
    pub fn cancel_request(&mut self, id: u64) -> Option<Step> {
        if self.checking_code() == Some(id) {
            return self.disconnect();
        }
        match self.asking().filter(|a| a.id() == id)? {
            Asking::Otp(..) | Asking::LoginOption(..) => {
                self.attempt = None;
                None
            }
            Asking::Code { .. } => self.disconnect(),
            // O login já acabou: o motivo fica no painel.
            Asking::Certificate { .. } => {
                self.end.as_mut()?.cert = None;
                None
            }
        }
    }

    /// O fim do envio do código do pedido `id`.
    pub fn on_code_sent(&mut self, id: u64, result: Result<(), String>) {
        let Some(code) = self.code.as_mut().filter(|c| c.id == id) else { return };
        match result {
            // O Helper saiu de `waiting-otp` antes de responder. Valendo já aqui, o próximo `waiting-otp`
            // é outro código, mesmo que o canal perca o que veio no meio.
            Ok(()) => {
                if let ConnectionState::WaitingOtp { profile_id, .. } = &self.helper {
                    self.helper = ConnectionState::Connecting { profile_id: profile_id.clone(), resuming: false };
                }
                self.code = None;
            }
            Err(e) => {
                self.checking = None;
                self.last_request += 1;
                *code = CodeAsk { id: self.last_request, sent: false, error: Some(format!("Couldn’t send the code: {e}")) };
            }
        }
    }

    /// O passo seguinte da tentativa, com o que o login pede já em mãos: encerrar a Sessão atual e, sem
    /// ela, conectar.
    fn advance(&mut self) -> Option<Step> {
        let attempt = self.attempt.as_ref()?;
        if attempt.creds.is_none() || attempt.asks_otp() {
            return None;
        }
        match self.live() {
            // O fim já foi pedido: é a resposta dele que traz de volta aqui.
            Some((_, Status::Disconnecting)) => None,
            Some((owner, _)) => {
                let owner = owner.to_string();
                let id = self.request(owner.clone(), RequestKind::Disconnect);
                Some(Step::Disconnect(id, owner))
            }
            None => {
                let Attempt { to, creds, otp, chosen, .. } = self.attempt.take()?;
                self.end = None;
                // Os eventos da tentativa nova são do mesmo Profile: o fim que o canal perdeu não os esconde.
                // shortcut: os estados não dizem de que login são; com o canal atrasado além deste Connect, os do
                // anterior passam por deste e um Disconnect no meio não sai. Resolver pede um id de Sessão no
                // protocolo do Helper.
                self.leftover.take_if(|id| *id == to.id);
                let id = self.request(to.id.clone(), RequestKind::Connect { accepted: false });
                self.own = Some(OwnLogin { to: to.clone(), request: id, opened: None, chosen });
                Some(Step::Connect(id, to, creds?, otp))
            }
        }
    }

    /// Desiste do Connect que espera para este Profile; `false` se não há um.
    pub fn cancel_waiting(&mut self, profile_id: &str) -> bool {
        self.attempt.take_if(|a| a.to.id == profile_id).is_some()
    }

    /// Encerra a Sessão ou o login em curso, e o Connect que espera junto; `None` sem nada a pedir.
    pub fn disconnect(&mut self) -> Option<Step> {
        self.attempt = None;
        let owner = self.live()?.0.to_string();
        let id = self.request(owner.clone(), RequestKind::Disconnect);
        Some(Step::Disconnect(id, owner))
    }

    /// O id do `connect` que ainda não virou estado do Helper.
    pub fn connect_request(&self) -> Option<u64> {
        self.pending.as_ref().filter(|p| p.kind != RequestKind::Disconnect).map(|p| p.id)
    }

    /// Esquece o pedido em curso, que não chegou ao Helper.
    pub fn drop_request(&mut self) {
        self.pending = None;
        self.own = None;
    }

    fn request(&mut self, profile_id: String, kind: RequestKind) -> u64 {
        self.disconnect_error = None;
        // O endereço que um login cancelado ainda mandar não abre.
        self.own = None;
        self.checking = None;
        self.last_request += 1;
        self.pending = Some(Pending { id: self.last_request, profile_id, kind });
        self.last_request
    }

    /// A resposta ao pedido `id`. Uma tentativa que espera o fim anda aqui, mesmo que um evento já
    /// tenha esquecido o pedido.
    #[must_use]
    pub fn on_answer(&mut self, id: u64, result: Result<bool, String>) -> Option<Step> {
        if result.is_err() {
            self.own.take_if(|own| own.request == id);
        }
        if let Some(p) = self.pending.take_if(|p| p.id == id) {
            self.answered(p, result);
        }
        self.advance()
    }

    fn answered(&mut self, p: Pending, result: Result<bool, String>) {
        match (p.kind, result) {
            // O estado da tentativa vem por evento: até lá, segue conectando.
            (RequestKind::Connect { .. }, Ok(_)) => self.pending = Some(Pending { kind: RequestKind::Connect { accepted: true }, ..p }),
            (RequestKind::Connect { .. }, Err(reason)) => self.end = Some(EndReason::failed(p.profile_id, reason)),
            // O Helper já disse, no pedido, que acabou; os eventos podem chegar um pouco depois, até todos os da
            // Sessão que o pedido encerrou.
            (RequestKind::Disconnect, Ok(ended)) => {
                if ended || self.helper.profile_id() == Some(&p.profile_id) {
                    self.helper = ConnectionState::Disconnected;
                    self.leftover = Some(p.profile_id);
                }
            }
            // A Sessão continua: a troca para aqui.
            (RequestKind::Disconnect, Err(reason)) => {
                let asked_on = self.attempt.take().map_or_else(|| p.profile_id.clone(), |a| a.to.id);
                // O login continua esperando o código: a sheet volta, com o motivo.
                if let Some(code) = &mut self.code {
                    self.last_request += 1;
                    *code = CodeAsk { id: self.last_request, sent: false, error: Some(format!("Couldn’t disconnect: {reason}")) };
                }
                // Se ela já não é a deste Profile, o motivo não diz mais nada.
                if self.helper.profile_id() == Some(&p.profile_id) {
                    self.disconnect_error = Some(DisconnectError { asked_on, owner: p.profile_id, reason });
                }
            }
        }
    }

    /// Um estado de antes de um fim que o `disconnect` já informou, que o canal ainda entregava.
    pub fn is_leftover(&mut self, state: &ConnectionState) -> bool {
        if self.leftover.is_some() && state.profile_id() == self.leftover.as_deref() {
            return true;
        }
        self.leftover = None;
        false
    }

    /// Um estado que chegou pelo canal de eventos. Ele se repete quando o canal reconecta.
    ///
    /// Um fim logo depois do `connect` aceito tanto pode ser o de antes, atrasado, quanto o da
    /// tentativa, se o canal caiu enquanto ela corria. Só o Helper sabe: devolve o id do pedido, para
    /// perguntar o estado e entregá-lo em [`Session::on_status`].
    ///
    /// `lost` é a queda ou a expiração que este estado declara, se declara; `now`, quando ele chegou.
    pub fn on_state(&mut self, state: ConnectionState, question: Option<Question>, lost: Option<Ending>, now: DateTime<FixedOffset>) -> Option<u64> {
        if let Some(Pending { id, kind: RequestKind::Connect { accepted: true }, .. }) = self.pending {
            if state.profile_id().is_none() {
                return Some(id);
            }
        }
        self.follow_reconnection(&state, now);
        self.settle(state, question, lost);
        None
    }

    fn follow_reconnection(&mut self, state: &ConnectionState, now: DateTime<FixedOffset>) {
        let same = state.profile_id() == self.helper.profile_id();
        match state {
            ConnectionState::Connecting { resuming: true, .. } => {
                if !same {
                    self.before_drop = None;
                } else if matches!(self.helper, ConnectionState::Connected { .. }) {
                    self.before_drop = Some((self.helper.clone(), now));
                }
            }
            _ => self.before_drop = None,
        }
    }

    /// O estado que o Helper informou depois de aceitar o `connect` do pedido `id`. Com a tentativa
    /// viva não há o que fazer: os estados dela vêm por evento.
    pub fn on_status(&mut self, id: u64, state: ConnectionState, question: Option<Question>, lost: Option<Ending>) {
        if self.connect_request() == Some(id) && state.profile_id().is_none() {
            self.settle(state, question, lost);
        }
    }

    /// O canal de eventos abriu: o que ele mandar já não é de antes de fim nenhum.
    pub fn on_helper_opened(&mut self) {
        self.up = true;
        self.leftover = None;
    }

    /// O estado é de uma Sessão que não é a do dono atual: outro cliente a abriu.
    pub fn is_another(&self, state: &ConnectionState) -> bool {
        state.profile_id().is_some_and(|id| !self.live().is_some_and(|(owner, _)| owner == id))
    }

    /// O Helper sumiu, e com ele a Sessão ou o login.
    pub fn on_helper_gone(&mut self) {
        let fell = std::mem::take(&mut self.up);
        self.settle(ConnectionState::Error { message: HELPER_GONE.into() }, None, None);
        // Este texto é nosso, e não um `reason` do Helper: sem Sessão, não há falha a contar no menu.
        self.unowned = None;
        if !fell {
            return;
        }
        // O pedido cai com o Helper.
        if let Some(end) = &mut self.end {
            end.cert = None;
        }
        if let Some(a) = self.attempt.take_if(|a| a.asks()) {
            self.end.get_or_insert(EndReason::failed(a.to.id, HELPER_GONE_BEFORE_LOGIN.into()));
        }
    }

    fn settle(&mut self, state: ConnectionState, question: Option<Question>, lost: Option<Ending>) {
        let another = self.is_another(&state);
        let before = std::mem::replace(&mut self.helper, state);
        let same_login = matches!(self.helper, ConnectionState::Connecting { resuming: false, .. }) && self.helper.profile_id() == before.profile_id();
        if self.helper != before && !same_login {
            self.checking = None;
        }
        // O mesmo `waiting-otp` de novo é o canal reaberto: o pedido segue como está.
        match &self.helper {
            ConnectionState::WaitingOtp { .. } if self.helper == before => {}
            ConnectionState::WaitingOtp { .. } => {
                self.last_request += 1;
                self.code = Some(CodeAsk { id: self.last_request, sent: false, error: None });
            }
            _ => self.code = None,
        }
        if self.helper != before {
            // O motivo de uma troca que parou é do destino dela: fica enquanto a Sessão for a mesma.
            self.disconnect_error.take_if(|e| e.asked_on == e.owner || self.helper.profile_id() != Some(&e.owner));
            self.unowned = None;
        }
        if another {
            self.end = None;
            self.attempt = None;
        }
        if self.helper.profile_id().is_some() {
            let over = self.own.take_if(|own| !own.continues_in(&self.helper));
            if let ConnectionState::Connected { profile_id, .. } = &self.helper {
                self.option_to_save = over.filter(|own| own.chosen && own.to.id == *profile_id).map(|own| own.to);
            }
            // Durante um Disconnect, é o estado de antes do fim.
            self.pending.take_if(|p| p.kind != RequestKind::Disconnect);
            return;
        }
        let was_up = matches!(before, ConnectionState::Connected { .. } | ConnectionState::Connecting { resuming: true, .. });
        let owner = match self.pending.take() {
            // O estado de antes do pedido, que ainda nem chegou ao Helper.
            Some(p) if p.kind == (RequestKind::Connect { accepted: false }) => {
                self.pending = Some(p);
                return;
            }
            // O fim que o usuário pediu não deixa motivo.
            Some(p) if p.kind == RequestKind::Disconnect => return,
            Some(p) => Some(p.profile_id),
            None => before.profile_id().map(str::to_string),
        };
        // Só aqui o fim é deste login: antes do pedido chegar ao Helper, ele ainda não começou.
        let own = self.own.take();
        // Sem dono, o motivo é de antes de a janela abrir, ou repetido: não há a quem atribuir.
        if owner.is_none() && self.helper != before {
            if let ConnectionState::Error { message } = &self.helper {
                self.unowned = Some(message.clone());
            }
        }
        if let (ConnectionState::Error { message }, Some(profile_id)) = (&self.helper, owner) {
            // A pergunta de um login de outro cliente fica com ele: a CLI diz como responder.
            let own = own.filter(|own| own.to.id == profile_id);
            let cert = match (question, own) {
                (Some(Question::Certificate(digest)), Some(own)) => {
                    self.last_request += 1;
                    Some(CertAsk { id: self.last_request, digest, gateway: (own.to.host, own.to.port) })
                }
                // Nenhuma credencial saiu: é o mesmo Connect, que agora espera a escolha. Um mais novo vem antes.
                (Some(Question::LoginOption(options)), Some(own)) if self.attempt.is_none() => {
                    self.last_request += 1;
                    self.attempt = Some(Attempt { id: self.last_request, to: own.to, creds: None, otp: None, options, chosen: false });
                    return;
                }
                _ => None,
            };
            let how = lost.unwrap_or_else(|| {
                let reason = message.clone();
                if was_up { Ending::Ended(reason) } else { Ending::Failed(reason) }
            });
            self.end = Some(EndReason { profile_id, how, cert });
        }
    }
}
