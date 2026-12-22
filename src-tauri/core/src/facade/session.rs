//! A Sessão como a janela a mostra: o que o Helper conta pelos eventos, que são a única fonte da
//! verdade, mais o pedido desta janela que ele ainda não confirmou e a troca de um Profile para outro.

use chrono::{DateTime, Utc};

use crate::helper_client::Credentials;
use crate::models::{ConnectionState, VpnProfile};

const HELPER_GONE: &str = "The Helper stopped responding, so the session ended.";

pub(super) enum Status<'a> {
    /// O destino de uma troca, à espera do fim da Sessão em outro Profile.
    Switching,
    Connecting,
    WaitingSignIn,
    WaitingApproval,
    WaitingCode,
    Connected(DateTime<Utc>),
    Reconnecting,
    Disconnecting,
    /// O login ou a conexão falhou: o motivo.
    Failed(&'a str),
    /// A Sessão terminou sem ninguém pedir: o motivo.
    Ended(&'a str),
}

/// O que a fachada tem de pedir ao Helper, ou ao Keychain, para o estado andar.
pub(super) enum Step {
    /// Lê as credenciais do destino de uma troca, antes de mexer na Sessão.
    Prepare(u64, VpnProfile),
    /// Sem credenciais, o `connect` as lê na hora.
    Connect(u64, VpnProfile, Option<Credentials>),
    Disconnect(u64),
}

/// O Connect em outro Profile com Sessão: espera as credenciais dele e o fim da Sessão atual.
struct Switch {
    /// O do pedido das credenciais.
    id: u64,
    to: VpnProfile,
    creds: Option<Credentials>,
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
    pending: Option<Pending>,
    /// Como terminou a última tentativa; vale até a próxima, em qualquer Profile.
    end: Option<EndReason>,
    disconnect_error: Option<DisconnectError>,
    switch: Option<Switch>,
    /// O Profile de uma Sessão que o `disconnect` já encerrou, mas o canal de eventos ainda não: o que
    /// chegar dele é de antes do fim.
    leftover: Option<String>,
    /// O id do último pedido: a resposta a um pedido que já não vale traz outro.
    last_request: u64,
}

struct Pending {
    id: u64,
    profile_id: String,
    kind: RequestKind,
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
    reason: String,
    /// A Sessão chegou a `connected`.
    was_up: bool,
}

impl Session {
    pub fn new() -> Self {
        Self { helper: ConnectionState::Disconnected, pending: None, end: None, disconnect_error: None, switch: None, leftover: None, last_request: 0 }
    }

    /// O estado de um Profile: destino da troca, dono da Sessão ou última tentativa; `None` nos outros.
    pub fn status_of(&self, profile_id: &str) -> Option<Status<'_>> {
        if self.switch_target().is_some_and(|to| to.id == profile_id) {
            return Some(Status::Switching);
        }
        if let Some((_, status)) = self.live().filter(|(owner, _)| *owner == profile_id) {
            return Some(status);
        }
        let e = self.end.as_ref().filter(|e| e.profile_id == profile_id)?;
        Some(if e.was_up { Status::Ended(&e.reason) } else { Status::Failed(&e.reason) })
    }

    /// O Profile da Sessão ou do login em curso, ainda que terminando, e o estado dele.
    pub fn live(&self) -> Option<(&str, Status<'_>)> {
        if let Some(p) = &self.pending {
            let status = if p.kind == RequestKind::Disconnect { Status::Disconnecting } else { Status::Connecting };
            return Some((&p.profile_id, status));
        }
        let status = match &self.helper {
            ConnectionState::Connecting { resuming: true, .. } => Status::Reconnecting,
            ConnectionState::Connecting { .. } => Status::Connecting,
            ConnectionState::WaitingSaml { .. } => Status::WaitingSignIn,
            ConnectionState::WaitingPush { .. } => Status::WaitingApproval,
            ConnectionState::WaitingOtp { .. } => Status::WaitingCode,
            ConnectionState::Connected { since, .. } => Status::Connected(*since),
            ConnectionState::Disconnected | ConnectionState::Disconnecting | ConnectionState::Error { .. } => return None,
        };
        Some((self.helper.profile_id()?, status))
    }

    /// Por que o último Disconnect não encerrou a Sessão, que continua.
    pub fn disconnect_error(&self) -> Option<&DisconnectError> {
        self.disconnect_error.as_ref()
    }

    /// O destino da troca em curso.
    pub fn switch_target(&self) -> Option<&VpnProfile> {
        self.switch.as_ref().map(|s| &s.to)
    }

    /// Começa uma tentativa, ou a troca se a Sessão é de outro Profile; `None` se não há o que fazer:
    /// o Profile já é o dono dela ou o destino da troca.
    pub fn connect(&mut self, to: VpnProfile) -> Option<Step> {
        if self.switch_target().is_some_and(|t| t.id == to.id) || self.live().is_some_and(|(owner, _)| owner == to.id) {
            return None;
        }
        self.end = None;
        if self.live().is_none() {
            self.switch = None;
            return Some(self.send_connect(to, None));
        }
        self.disconnect_error = None;
        self.last_request += 1;
        let id = self.last_request;
        self.switch = Some(Switch { id, to: to.clone(), creds: None });
        Some(Step::Prepare(id, to))
    }

    fn send_connect(&mut self, to: VpnProfile, creds: Option<Credentials>) -> Step {
        // Os eventos da tentativa nova são do mesmo Profile: o fim que o canal perdeu não os esconde.
        self.leftover.take_if(|id| *id == to.id);
        let id = self.request(to.id.clone(), RequestKind::Connect { accepted: false });
        Step::Connect(id, to, creds)
    }

    /// As credenciais do destino da troca, ou o que falta nelas, que a encerra sem tocar na Sessão.
    pub fn on_prepared(&mut self, id: u64, result: Result<Credentials, String>) {
        let Some(mut switch) = self.switch.take_if(|s| s.id == id) else { return };
        match result {
            Ok(creds) => {
                switch.creds = Some(creds);
                self.switch = Some(switch);
            }
            Err(reason) => self.end = Some(EndReason { profile_id: switch.to.id, reason, was_up: false }),
        }
    }

    /// O passo seguinte da troca, com as credenciais já lidas: encerrar a Sessão atual e, sem ela,
    /// conectar.
    pub fn advance(&mut self) -> Option<Step> {
        self.switch.as_ref()?.creds.as_ref()?;
        match self.live() {
            // O fim já foi pedido: é a resposta dele que traz de volta aqui.
            Some((_, Status::Disconnecting)) => None,
            Some((owner, _)) => {
                let owner = owner.to_string();
                Some(Step::Disconnect(self.request(owner, RequestKind::Disconnect)))
            }
            None => {
                let Switch { to, creds, .. } = self.switch.take()?;
                self.end = None;
                Some(self.send_connect(to, creds))
            }
        }
    }

    /// Desiste da troca para este Profile; `false` se não há uma.
    pub fn cancel_switch(&mut self, profile_id: &str) -> bool {
        self.switch.take_if(|s| s.to.id == profile_id).is_some()
    }

    /// Encerra a Sessão ou o login em curso, e a troca junto; `None` sem nada a encerrar.
    pub fn disconnect(&mut self) -> Option<u64> {
        self.switch = None;
        let owner = self.live()?.0.to_string();
        Some(self.request(owner, RequestKind::Disconnect))
    }

    /// O id do `connect` que ainda não virou estado do Helper.
    pub fn connect_request(&self) -> Option<u64> {
        self.pending.as_ref().filter(|p| p.kind != RequestKind::Disconnect).map(|p| p.id)
    }

    /// Esquece o pedido em curso, que não chegou ao Helper.
    pub fn drop_request(&mut self) {
        self.pending = None;
    }

    fn request(&mut self, profile_id: String, kind: RequestKind) -> u64 {
        self.disconnect_error = None;
        self.last_request += 1;
        self.pending = Some(Pending { id: self.last_request, profile_id, kind });
        self.last_request
    }

    /// A resposta ao pedido `id`.
    pub fn on_answer(&mut self, id: u64, result: Result<(), String>) {
        let Some(p) = self.pending.take_if(|p| p.id == id) else { return };
        match (p.kind, result) {
            // O estado da tentativa vem por evento: até lá, segue conectando.
            (RequestKind::Connect { .. }, Ok(())) => self.pending = Some(Pending { kind: RequestKind::Connect { accepted: true }, ..p }),
            (RequestKind::Connect { .. }, Err(reason)) => self.end = Some(EndReason { profile_id: p.profile_id, reason, was_up: false }),
            // O Helper já disse, no pedido, que acabou; o evento pode chegar um pouco depois.
            (RequestKind::Disconnect, Ok(())) => {
                if self.helper.profile_id() == Some(&p.profile_id) {
                    self.helper = ConnectionState::Disconnected;
                    self.leftover = Some(p.profile_id);
                }
            }
            // A Sessão continua: a troca para aqui.
            (RequestKind::Disconnect, Err(reason)) => {
                let asked_on = self.switch.take().map_or_else(|| p.profile_id.clone(), |s| s.to.id);
                self.disconnect_error = Some(DisconnectError { asked_on, owner: p.profile_id, reason });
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
    pub fn on_state(&mut self, state: ConnectionState) -> Option<u64> {
        if let Some(Pending { id, kind: RequestKind::Connect { accepted: true }, .. }) = self.pending {
            if state.profile_id().is_none() {
                return Some(id);
            }
        }
        self.settle(state);
        None
    }

    /// O estado que o Helper informou depois de aceitar o `connect` do pedido `id`. Com a tentativa
    /// viva não há o que fazer: os estados dela vêm por evento.
    pub fn on_status(&mut self, id: u64, state: ConnectionState) {
        if self.connect_request() == Some(id) && state.profile_id().is_none() {
            self.settle(state);
        }
    }

    /// O Helper sumiu, e com ele a Sessão ou o login.
    pub fn on_helper_gone(&mut self) {
        self.leftover = None;
        self.settle(ConnectionState::Error { message: HELPER_GONE.into() });
    }

    fn settle(&mut self, state: ConnectionState) {
        // A Sessão de um Profile que não é o dono atual foi aberta por outro cliente.
        let another = state.profile_id().is_some_and(|id| !self.live().is_some_and(|(owner, _)| owner == id));
        let before = std::mem::replace(&mut self.helper, state);
        if self.helper != before {
            self.disconnect_error = None;
        }
        if another {
            self.end = None;
            self.switch = None;
        }
        if self.helper.profile_id().is_some() {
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
        // Sem dono, o motivo é de antes de a janela abrir, ou repetido: não há a quem atribuir.
        if let (ConnectionState::Error { message }, Some(profile_id)) = (&self.helper, owner) {
            self.end = Some(EndReason { profile_id, reason: message.clone(), was_up });
        }
    }
}
