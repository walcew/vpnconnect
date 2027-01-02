//! O canal de controle de uma chave: pacotes com o id da sessão, número e confirmação, que levam o TLS aos pedaços,
//! com a proteção de `wrap`. Não toca a rede: recebe pacotes prontos e devolve os que saem.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use tokio::time::Instant;

use super::wrap::Wrap;
use crate::profile::Proto;

/// Começa uma chave nova na mesma sessão.
pub const SOFT_RESET_V1: u8 = 3;
const CONTROL_V1: u8 = 4;
const ACK_V1: u8 = 5;
pub const DATA_V1: u8 = 6;
const HARD_RESET_CLIENT_V2: u8 = 7;
const HARD_RESET_SERVER_V2: u8 = 8;
pub const DATA_V2: u8 = 9;
/// O reset do `tls-crypt-v2`, que leva a chave embrulhada.
pub const HARD_RESET_CLIENT_V3: u8 = 10;
/// Um `CONTROL_V1` com a chave embrulhada de novo.
pub const CONTROL_WKC_V1: u8 = 11;

/// O conteúdo do reset do gateway que pede a chave embrulhada de novo: a opção 1, de 2 bytes, com o bit 0.
fn asks_for_the_key(mut options: &[u8]) -> bool {
    while let [t0, t1, l0, l1, rest @ ..] = options {
        let Some((value, next)) = rest.split_at_checked(usize::from(u16::from_be_bytes([*l0, *l1]))) else { break };
        if let ([0, 1], [_, flags]) = ([*t0, *t1], value) {
            return flags & 1 != 0;
        }
        options = next;
    }
    false
}

/// TLS por pacote: com os cabeçalhos e a maior autenticação do `tls-auth`, cabe nos 1250 bytes que o protocolo usa.
const MAX_PAYLOAD: usize = 1100;
/// Quantos números saem a partir do mais velho sem confirmação; a janela do protocolo é pequena.
const WINDOW: u32 = 4;
/// Confirmações num pacote só delas, o teto do protocolo, e num que leva o TLS.
const MAX_ACKS: usize = 8;
const ACKS_WITH_TLS: usize = 4;
/// Por UDP, quantos números à frente do esperado são guardados até o que falta chegar.
const EARLY_WINDOW: u32 = 16;
/// Por UDP, a espera pela confirmação antes do primeiro reenvio; dobra a cada um, até o teto.
const FIRST_RESEND: Duration = Duration::from_millis(500);
const MAX_RESEND: Duration = Duration::from_secs(8);

pub type SessionId = [u8; 8];

/// Os 5 bits altos do primeiro byte; os 3 baixos são o id da chave.
pub fn opcode(packet: &[u8]) -> u8 {
    packet.first().map_or(0, |b| b >> 3)
}

/// Os 3 bits baixos do primeiro byte.
pub fn key_id(packet: &[u8]) -> u8 {
    packet.first().map_or(0, |b| b & 7)
}

pub fn is_data(packet: &[u8]) -> bool {
    matches!(opcode(packet), DATA_V1 | DATA_V2)
}

/// Um pacote que o gateway ainda não confirmou, sem a proteção: cada envio leva a sua.
struct Unacked {
    id: u32,
    op: u8,
    payload: Vec<u8>,
    /// None por TCP, que não perde nada.
    resend_at: Option<Instant>,
    wait: Duration,
}

pub struct Control {
    /// 0 só na primeira chave; depois, de 1 a 7 e de volta ao 1.
    pub key_id: u8,
    pub session: SessionId,
    /// A sessão do gateway, que o primeiro pacote dele traz.
    pub peer: Option<SessionId>,
    /// Por UDP a ligação perde, repete e troca a ordem dos pacotes.
    proto: Proto,
    next_id: u32,
    /// O próximo número que o gateway deve mandar.
    expected: u32,
    /// Os que chegaram antes da vez, com o tipo e o conteúdo.
    early: BTreeMap<u32, (u8, Vec<u8>)>,
    /// Os últimos números recebidos, do mais novo para o mais velho. Todo pacote os repete, para uma confirmação
    /// perdida não custar um reenvio.
    acks: VecDeque<u32>,
    /// Quantos do começo de `acks` ainda não saíram em nenhum pacote.
    new_acks: usize,
    unacked: Vec<Unacked>,
    queue: VecDeque<(u8, Vec<u8>)>,
    /// O gateway pode pedir a chave embrulhada de novo na resposta ao primeiro pacote.
    sends_wrapped_key: bool,
}

impl Control {
    /// Já com o pedido de sessão nova na fila.
    pub fn new(session: SessionId, sends_wrapped_key: bool, proto: Proto) -> Self {
        let reset = if sends_wrapped_key { HARD_RESET_CLIENT_V3 } else { HARD_RESET_CLIENT_V2 };
        let queue = VecDeque::from([(reset, Vec::new())]);
        let (early, acks, unacked) = (BTreeMap::new(), VecDeque::new(), Vec::new());
        Self { key_id: 0, session, peer: None, proto, next_id: 0, expected: 0, early, acks, new_acks: 0, unacked, queue, sends_wrapped_key }
    }

    /// O da chave seguinte, na mesma sessão, já com o pedido dela na fila. Os números recomeçam.
    pub fn renew(&self) -> Self {
        let queue = VecDeque::from([(SOFT_RESET_V1, Vec::new())]);
        Self { key_id: self.next_key_id(), peer: self.peer, queue, ..Self::new(self.session, false, self.proto) }
    }

    pub fn next_key_id(&self) -> u8 {
        self.key_id % 7 + 1
    }

    /// O gateway já mandou o reset desta chave, e o TLS pode começar.
    pub fn is_open(&self) -> bool {
        self.expected > 0
    }

    /// Este pacote é da mesma conversa: a sessão do gateway e a nossa.
    pub fn is_from_peer(&self, packet: &[u8]) -> bool {
        header(packet).is_some_and(|(session, _, peer, _)| self.peer == Some(session) && peer.is_none_or(|p| p == self.session))
    }

    /// Põe na fila estes bytes do TLS.
    pub fn push(&mut self, tls: &[u8]) {
        self.queue.extend(tls.chunks(MAX_PAYLOAD).map(|c| (CONTROL_V1, c.to_vec())));
    }

    /// Põe na fila um pacote sem TLS nenhum, que não diz nada e mesmo assim o gateway confirma.
    pub fn ask_for_ack(&mut self) {
        self.queue.push_back((CONTROL_V1, Vec::new()));
    }

    /// Lê um pacote do gateway, já sem a proteção, e devolve os bytes do TLS que ele trouxe ou destravou, vazio se
    /// nenhum é novo. None se ele não conta como vindo do gateway: por UDP, ele não é do protocolo.
    pub fn receive(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let op = opcode(packet);
        if !matches!(op, SOFT_RESET_V1 | CONTROL_V1 | ACK_V1 | HARD_RESET_SERVER_V2) {
            // Por UDP qualquer um pode mandar um datagrama com o endereço do gateway.
            return if self.proto == Proto::Udp { Ok(None) } else { Err(format!("Unexpected packet type {} from the gateway", op)) };
        }
        match self.read(op, packet) {
            None if self.proto == Proto::Udp => Ok(None),
            None => Err("Invalid control packet from the gateway".into()),
            Some(read) => read.map(Some),
        }
    }

    /// None se o pacote está malformado.
    fn read(&mut self, op: u8, packet: &[u8]) -> Option<Result<Vec<u8>, String>> {
        let (session, acks, peer, rest) = header(packet)?;
        let mut tls = Vec::new();
        // Outra sessão, ou resposta a uma que não é esta: o pacote não é desta conversa, que o reset abre.
        if peer.is_some_and(|p| p != self.session) || self.peer.map_or(op != HARD_RESET_SERVER_V2, |p| p != session) {
            return Some(Ok(tls));
        }
        self.unacked.retain(|sent| !acks.contains(&sent.id));
        if op == ACK_V1 {
            return Some(Ok(tls));
        }
        let (id, payload) = rest.split_first_chunk()?;
        let id = u32::from_be_bytes(*id);
        // Além da janela, o gateway manda de novo mais tarde.
        if id >= self.expected.saturating_add(EARLY_WINDOW) {
            return Some(Ok(tls));
        }
        self.peer = Some(session);
        // Um já recebido só é confirmado de novo.
        self.acks.retain(|seen| *seen != id);
        self.acks.push_front(id);
        self.acks.truncate(MAX_ACKS);
        self.new_acks = (self.new_acks + 1).min(self.acks.len());
        if id >= self.expected {
            self.early.insert(id, (op, payload.to_vec()));
        }
        while let Some((op, payload)) = self.early.remove(&self.expected) {
            self.expected += 1;
            if op == CONTROL_V1 {
                tls.extend(payload);
            } else if op == SOFT_RESET_V1 {
                // O 2.7 joga fora o pedido que chega antes de ele aceitar outra chave, também por TCP. Agora ele a aceita.
                self.unacked.iter_mut().for_each(|sent| sent.resend_at = Some(Instant::now()));
            } else if self.sends_wrapped_key && asks_for_the_key(&payload) {
                // Sai antes do TLS, vazio, com a confirmação deste pacote. O resto do conteúdo não serve para nada aqui.
                self.queue.push_back((CONTROL_WKC_V1, Vec::new()));
            }
        }
        Some(Ok(tls))
    }

    /// Quando reenviar o que o gateway não confirmou; None se não há o que reenviar.
    pub fn resend_at(&self) -> Option<Instant> {
        self.unacked.iter().filter_map(|sent| sent.resend_at).min()
    }

    /// O gateway ainda não confirmou tudo.
    pub fn is_pending(&self) -> bool {
        !(self.unacked.is_empty() && self.queue.is_empty())
    }

    /// Os pacotes que podem sair agora: os que já esperaram demais pela confirmação e os da fila que cabem na
    /// janela, com as confirmações e a proteção.
    pub fn outgoing(&mut self, wrap: &mut Wrap) -> Vec<Vec<u8>> {
        let now = Instant::now();
        let mut out = Vec::new();
        let mut unacked = std::mem::take(&mut self.unacked);
        let udp = self.proto == Proto::Udp;
        for sent in unacked.iter_mut().filter(|sent| sent.resend_at.is_some_and(|at| at <= now)) {
            sent.wait = (sent.wait * 2).min(MAX_RESEND);
            sent.resend_at = udp.then(|| now + sent.wait);
            out.push(wrap.seal(self.packet(sent.op, sent.id, &sent.payload)));
        }
        while unacked.first().is_none_or(|oldest: &Unacked| self.next_id < oldest.id + WINDOW) {
            let Some((op, payload)) = self.queue.pop_front() else { break };
            let id = self.next_id;
            self.next_id += 1;
            out.push(wrap.seal(self.packet(op, id, &payload)));
            unacked.push(Unacked { id, op, payload, resend_at: udp.then(|| now + FIRST_RESEND), wait: FIRST_RESEND });
        }
        self.unacked = unacked;
        if self.new_acks > 0 {
            out.push(wrap.seal(self.header(ACK_V1, MAX_ACKS)));
        }
        out
    }

    /// Um pacote numerado.
    fn packet(&mut self, op: u8, id: u32, payload: &[u8]) -> Vec<u8> {
        [&self.header(op, ACKS_WITH_TLS)[..], &id.to_be_bytes(), payload].concat()
    }

    /// Tipo, sessão e até `max` confirmações. Só há confirmação depois do primeiro pacote do gateway.
    fn header(&mut self, op: u8, max: usize) -> Vec<u8> {
        let acks: Vec<u32> = self.acks.iter().take(max).copied().collect();
        self.new_acks = self.new_acks.saturating_sub(max);
        let mut packet = [&[op << 3 | self.key_id][..], &self.session, &[acks.len() as u8]].concat();
        packet.extend(acks.iter().flat_map(|id| id.to_be_bytes()));
        if let (false, Some(peer)) = (acks.is_empty(), self.peer) {
            packet.extend(peer);
        }
        packet
    }
}

/// Sessão de quem mandou, confirmações, a sessão a que elas respondem e o resto do pacote.
#[allow(clippy::type_complexity)]
fn header(packet: &[u8]) -> Option<(SessionId, Vec<u32>, Option<SessionId>, &[u8])> {
    let (session, rest) = packet.get(1..)?.split_first_chunk()?;
    let (count, rest) = rest.split_first()?;
    let (acks, rest) = rest.split_at_checked(usize::from(*count) * 4)?;
    let acks: Vec<u32> = acks.chunks_exact(4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]])).collect();
    if acks.is_empty() {
        return Some((*session, acks, None, rest));
    }
    let (peer, rest) = rest.split_first_chunk()?;
    Some((*session, acks, Some(*peer), rest))
}
