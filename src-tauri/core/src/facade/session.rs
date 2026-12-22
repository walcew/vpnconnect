//! A Sessão como a janela a mostra: o que o Helper conta pelos eventos, que são a única fonte da
//! verdade, mais o pedido desta janela que ele ainda não confirmou.

use chrono::{DateTime, Utc};

use crate::models::ConnectionState;

const HELPER_GONE: &str = "The Helper stopped responding, so the session ended.";

pub(super) enum Status<'a> {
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

impl Status<'_> {
    /// Há Sessão ou login em curso, ainda que terminando.
    pub fn is_live(&self) -> bool {
        !matches!(self, Self::Failed(_) | Self::Ended(_))
    }
}

pub(super) struct Session {
    /// O último estado que o Helper mandou.
    helper: ConnectionState,
    pending: Option<Pending>,
    /// Como terminou a última tentativa; vale até a próxima, em qualquer Profile.
    end: Option<EndReason>,
    disconnect_error: Option<String>,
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
        Self { helper: ConnectionState::Disconnected, pending: None, end: None, disconnect_error: None, last_request: 0 }
    }

    /// O Profile da Sessão, ou da tentativa que falhou, e o estado dele.
    pub fn status(&self) -> Option<(&str, Status<'_>)> {
        if let Some(p) = &self.pending {
            let status = if p.kind == RequestKind::Disconnect { Status::Disconnecting } else { Status::Connecting };
            return Some((&p.profile_id, status));
        }
        if let Some(e) = &self.end {
            let status = if e.was_up { Status::Ended(&e.reason) } else { Status::Failed(&e.reason) };
            return Some((&e.profile_id, status));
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
    pub fn disconnect_error(&self) -> Option<&str> {
        self.disconnect_error.as_deref()
    }

    /// Começa uma tentativa e devolve o id do pedido; `None` com Sessão ou login em curso.
    pub fn connect(&mut self, profile_id: &str) -> Option<u64> {
        if self.status().is_some_and(|(_, status)| status.is_live()) {
            return None;
        }
        self.end = None;
        Some(self.request(profile_id.into(), RequestKind::Connect { accepted: false }))
    }

    /// Encerra a Sessão ou o login em curso e devolve o id do pedido; `None` sem nada a encerrar.
    pub fn disconnect(&mut self) -> Option<u64> {
        let (owner, _) = self.status().filter(|(_, status)| status.is_live())?;
        Some(self.request(owner.into(), RequestKind::Disconnect))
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
            (RequestKind::Disconnect, Ok(())) => self.helper = ConnectionState::Disconnected,
            (RequestKind::Disconnect, Err(reason)) => self.disconnect_error = Some(reason),
        }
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
        self.settle(ConnectionState::Error { message: HELPER_GONE.into() });
    }

    fn settle(&mut self, state: ConnectionState) {
        let before = std::mem::replace(&mut self.helper, state);
        if self.helper != before {
            self.disconnect_error = None;
        }
        if self.helper.profile_id().is_some() {
            self.end = None;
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
