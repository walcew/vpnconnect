//! O canal de controle: pacotes com o id da sessão, número e confirmação, que levam o TLS aos pedaços,
//! com a proteção de `wrap`. Não toca a rede: recebe pacotes prontos e devolve os que saem.

use std::collections::VecDeque;

use super::wrap::Wrap;

const SOFT_RESET_V1: u8 = 3;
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
/// Pacotes sem confirmação de uma vez; a janela do protocolo é pequena.
const WINDOW: usize = 4;
/// Confirmações por pacote, o teto do protocolo.
const MAX_ACKS: usize = 8;

pub type SessionId = [u8; 8];

/// Os 5 bits altos do primeiro byte; os 3 baixos são o id da chave.
pub fn opcode(packet: &[u8]) -> u8 {
    packet.first().map_or(0, |b| b >> 3)
}

pub fn is_data(packet: &[u8]) -> bool {
    matches!(opcode(packet), DATA_V1 | DATA_V2)
}

pub struct Control {
    pub session: SessionId,
    /// A sessão do gateway, que o primeiro pacote dele traz.
    pub peer: Option<SessionId>,
    next_id: u32,
    /// O próximo número que o gateway deve mandar.
    expected: u32,
    acks: VecDeque<u32>,
    // shortcut: só os números, porque o TCP não perde pacote; o UDP precisa guardar o pacote para reenviar.
    unacked: Vec<u32>,
    queue: VecDeque<(u8, Vec<u8>)>,
    wrap: Wrap,
}

impl Control {
    /// Já com o pedido de sessão nova na fila.
    pub fn new(session: SessionId, wrap: Wrap) -> Self {
        let reset = if wrap.sends_wrapped_key() { HARD_RESET_CLIENT_V3 } else { HARD_RESET_CLIENT_V2 };
        let queue = VecDeque::from([(reset, Vec::new())]);
        Self { session, peer: None, next_id: 0, expected: 0, acks: VecDeque::new(), unacked: Vec::new(), queue, wrap }
    }

    /// Põe na fila estes bytes do TLS.
    pub fn push(&mut self, tls: &[u8]) {
        self.queue.extend(tls.chunks(MAX_PAYLOAD).map(|c| (CONTROL_V1, c.to_vec())));
    }

    /// Lê um pacote do gateway e devolve os bytes do TLS que ele trouxe, vazio se nenhum é novo. None se a
    /// proteção o recusa: ele não conta como vindo do gateway.
    pub fn receive(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let Some(packet) = self.wrap.open(packet) else { return Ok(None) };
        self.read(&packet).map(|payload| Some(payload.to_vec()))
    }

    fn read<'a>(&mut self, packet: &'a [u8]) -> Result<&'a [u8], String> {
        let op = opcode(packet);
        match op {
            CONTROL_V1 | ACK_V1 | HARD_RESET_SERVER_V2 => {}
            SOFT_RESET_V1 => return Err("The gateway asked to renew the keys, which is not supported yet".into()),
            _ => return Err(format!("Unexpected packet type {} from the gateway", op)),
        }
        let (session, acks, peer, rest) = header(packet).ok_or("Invalid control packet from the gateway")?;
        // Outra sessão, ou resposta a uma que não é esta: o pacote não é desta conversa.
        if peer.is_some_and(|p| p != self.session) || self.peer.is_some_and(|p| p != session) {
            return Ok(&[]);
        }
        if op == HARD_RESET_SERVER_V2 {
            self.peer = Some(session);
        }
        self.unacked.retain(|id| !acks.contains(id));
        if op == ACK_V1 {
            return Ok(&[]);
        }
        let (id, payload) = rest.split_first_chunk().ok_or("Invalid control packet from the gateway")?;
        let id = u32::from_be_bytes(*id);
        // Um número já recebido só é confirmado de novo; um adiantado, que o TCP não produz, é ignorado.
        if id <= self.expected {
            self.acks.push_back(id);
        }
        if id != self.expected {
            return Ok(&[]);
        }
        self.expected += 1;
        if op == HARD_RESET_SERVER_V2 {
            // Sai antes do TLS, vazio, com a confirmação deste pacote. O resto do conteúdo não serve para nada aqui.
            if self.wrap.sends_wrapped_key() && asks_for_the_key(payload) {
                self.queue.push_back((CONTROL_WKC_V1, Vec::new()));
            }
            return Ok(&[]);
        }
        Ok(payload)
    }

    /// Os pacotes que podem sair agora: os da fila que cabem na janela, com as confirmações pendentes.
    pub fn outgoing(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while self.unacked.len() < WINDOW {
            let Some((op, payload)) = self.queue.pop_front() else { break };
            let mut packet = self.header(op);
            packet.extend(self.next_id.to_be_bytes());
            packet.extend(payload);
            self.unacked.push(self.next_id);
            self.next_id += 1;
            out.push(self.wrap.seal(packet));
        }
        while !self.acks.is_empty() {
            let packet = self.header(ACK_V1);
            out.push(self.wrap.seal(packet));
        }
        out
    }

    /// Tipo, sessão e confirmações. Só há confirmação depois do primeiro pacote do gateway.
    fn header(&mut self, op: u8) -> Vec<u8> {
        let acks: Vec<u32> = self.acks.drain(..self.acks.len().min(MAX_ACKS)).collect();
        let mut packet = [&[op << 3][..], &self.session, &[acks.len() as u8]].concat();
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
