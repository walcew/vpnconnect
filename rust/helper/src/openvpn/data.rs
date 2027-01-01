//! O canal de dados: pacotes IP cifrados com AES-GCM, numerados e com proteção contra repetição.

use ring::aead::{Aad, Algorithm, LessSafeKey, Nonce, Tag, UnboundKey, AES_128_GCM, AES_256_GCM};

use super::keys::KeyMaterial;

/// As cifras que o Engine fala, na ordem em que as oferece.
pub const CIPHERS: [&str; 2] = ["AES-256-GCM", "AES-128-GCM"];

const DATA_V1: u8 = 6 << 3;
const DATA_V2: u8 = 9 << 3;
const TAG_LEN: usize = 16;
/// O que o pacote cifrado acrescenta ao IP: tipo e par, número e autenticação.
pub const OVERHEAD: u16 = 4 + 4 + TAG_LEN as u16;
/// Tamanho da parte fixa do nonce, que vem do material de autenticação.
const IV_LEN: usize = 8;

fn algorithm(cipher: &str) -> Option<&'static Algorithm> {
    match cipher {
        "AES-256-GCM" => Some(&AES_256_GCM),
        "AES-128-GCM" => Some(&AES_128_GCM),
        _ => None,
    }
}

/// A chave de um sentido e a parte fixa do nonce dela.
struct Direction {
    key: LessSafeKey,
    iv: [u8; IV_LEN],
}

impl Direction {
    /// `material`: 64 bytes de cifra e 64 de autenticação.
    fn new(algorithm: &'static Algorithm, material: &[u8]) -> Self {
        let key = UnboundKey::new(algorithm, &material[..algorithm.key_len()]).expect("the slice has the key length");
        Self { key: LessSafeKey::new(key), iv: std::array::from_fn(|i| material[64 + i]) }
    }

    fn nonce(&self, id: [u8; 4]) -> Nonce {
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&id);
        nonce[4..].copy_from_slice(&self.iv);
        Nonce::assume_unique_for_key(nonce)
    }
}

pub struct DataChannel {
    to_gateway: Direction,
    from_gateway: Direction,
    /// O cabeçalho dos pacotes que saem: com o id que o gateway deu a este cliente, ou o formato antigo.
    header: Vec<u8>,
    sent: u32,
    replay: Replay,
}

impl DataChannel {
    /// `cipher` é uma das `CIPHERS`.
    pub fn new(cipher: &str, keys: &KeyMaterial, peer_id: Option<u32>) -> Result<Self, String> {
        let algorithm = algorithm(cipher).ok_or_else(|| format!("The cipher {} is not supported yet", cipher))?;
        let header = match peer_id {
            Some(id) => vec![DATA_V2, (id >> 16) as u8, (id >> 8) as u8, id as u8],
            None => vec![DATA_V1],
        };
        let (out, back) = keys.split_at(keys.len() / 2);
        Ok(Self { to_gateway: Direction::new(algorithm, out), from_gateway: Direction::new(algorithm, back), header, sent: 0, replay: Replay::default() })
    }

    /// Cifra um pacote; None quando os números acabaram, porque repetir um quebraria a cifra.
    pub fn seal(&mut self, ip: &[u8]) -> Option<Vec<u8>> {
        self.sent = self.sent.checked_add(1)?;
        let id = self.sent.to_be_bytes();
        let start = self.header.len() + id.len() + TAG_LEN;
        let mut packet = Vec::with_capacity(start + ip.len());
        packet.extend(&self.header);
        packet.extend(id);
        packet.extend([0; TAG_LEN]);
        packet.extend(ip);
        let aad = authenticated(&packet)?;
        let tag = self.to_gateway.key.seal_in_place_separate_tag(self.to_gateway.nonce(id), Aad::from(aad), &mut packet[start..]).ok()?;
        packet[start - TAG_LEN..start].copy_from_slice(tag.as_ref());
        Some(packet)
    }

    /// Decifra um pacote; None se ele não é autêntico, é repetido ou velho demais.
    pub fn open(&mut self, mut packet: Vec<u8>) -> Option<Vec<u8>> {
        let aad = authenticated(&packet)?;
        let header = if packet[0] & 0xf8 == DATA_V2 { 4 } else { 1 };
        let start = header + 4 + TAG_LEN;
        let id: [u8; 4] = packet.get(header..header + 4)?.try_into().ok()?;
        let tag: [u8; TAG_LEN] = packet.get(header + 4..start)?.try_into().ok()?;
        let len = self
            .from_gateway
            .key
            .open_in_place_separate_tag(self.from_gateway.nonce(id), Aad::from(aad), Tag::from(tag), &mut packet[start..], 0..)
            .ok()?
            .len();
        if !self.replay.accept(u32::from_be_bytes(id)) {
            return None;
        }
        packet.drain(..start);
        packet.truncate(len);
        Some(packet)
    }
}

/// O que a cifra autentica além do conteúdo: o número e, no formato com id do par, o cabeçalho inteiro.
fn authenticated(packet: &[u8]) -> Option<Vec<u8>> {
    let range = if packet.first()? & 0xf8 == DATA_V2 { 0..8 } else { 1..5 };
    packet.get(range).map(<[u8]>::to_vec)
}

/// Os números já recebidos: o mais novo e um bit para cada um dos 64 até ele.
#[derive(Default)]
struct Replay {
    newest: u32,
    seen: u64,
}

impl Replay {
    fn accept(&mut self, id: u32) -> bool {
        if id > self.newest {
            self.seen = self.seen.checked_shl(id - self.newest).unwrap_or(0) | 1;
            self.newest = id;
            return true;
        }
        let bit = 1u64.checked_shl(self.newest - id).unwrap_or(0);
        // Fora da janela não há bit: o pacote é velho demais.
        let fresh = id != 0 && bit != 0 && self.seen & bit == 0;
        self.seen |= bit;
        fresh
    }
}
