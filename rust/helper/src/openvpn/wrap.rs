//! A proteção do canal de controle com a chave do arquivo: `tls-auth` autentica cada pacote; `tls-crypt` e
//! `tls-crypt-v2` também o cifram. O número contra repetição é daqui, separado do número do canal de controle.

use aes::cipher::{KeyIvInit, StreamCipher};
use chrono::Utc;
use data_encoding::BASE64;
use ring::hmac::{self, HMAC_SHA1_FOR_LEGACY_USE_ONLY, HMAC_SHA256, HMAC_SHA384, HMAC_SHA512};

use super::control::{opcode, CONTROL_WKC_V1, HARD_RESET_CLIENT_V3};
use super::data::Replay;
use crate::engine::clean;
use crate::profile;

/// Tipo e sessão, que vão sempre às claras.
const HEADER_LEN: usize = 9;
/// Número e horário, contra repetição.
const STAMP_LEN: usize = 8;
const STATIC_KEY_LEN: usize = 256;
/// O número do primeiro pacote no `tls-crypt-v2`: diz ao gateway que este cliente sabe mandar a chave
/// embrulhada de novo. Os seguintes continuam a partir dele.
const RESEND_SUPPORTED: u32 = 0x0f00_0000;

/// O HMAC do `auth` do arquivo; sem ele, vale o SHA-1.
pub fn digest(name: Option<&str>) -> Result<hmac::Algorithm, String> {
    Ok(match name {
        None | Some("SHA1") => HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        Some("SHA256") => HMAC_SHA256,
        Some("SHA384") => HMAC_SHA384,
        Some("SHA512") => HMAC_SHA512,
        Some(other) => return Err(format!("The digest {} is not supported", clean(other))),
    })
}

/// A chave de um sentido.
#[derive(Clone)]
struct Direction {
    mac: hmac::Key,
    /// Ausente no `tls-auth`.
    cipher: Option<[u8; 32]>,
}

/// O AES-256-CTR do `tls-crypt`, que cifra e decifra. O vetor inicial é o começo da autenticação.
fn apply_cipher(key: &[u8; 32], tag: &[u8], body: &[u8]) -> Vec<u8> {
    let mut body = body.to_vec();
    let mut cipher = ctr::Ctr128BE::<aes::Aes256>::new_from_slices(key, &tag[..16]).expect("the key and the tag have fixed sizes");
    cipher.apply_keystream(&mut body);
    body
}

/// A chave do arquivo, pronta para uso. Sem `Debug` de propósito.
#[derive(Clone)]
pub struct ControlKey {
    to_gateway: Direction,
    from_gateway: Direction,
    /// Só do `tls-crypt-v2`: a mesma chave, embrulhada de um jeito que só o gateway abre.
    wrapped: Vec<u8>,
}

impl ControlKey {
    /// `key`, em base64, é a do cofre. `digest` é o do arquivo, que aqui só o `tls-auth` usa.
    pub fn new(file: &profile::ControlKey, digest: hmac::Algorithm, key: Option<&str>) -> Result<Self, String> {
        let crypt = match file.kind.as_str() {
            "tls-auth" => false,
            "tls-crypt" | "tls-crypt-v2" => true,
            other => return Err(format!("Unknown control channel key: {}", clean(other))),
        };
        // Qual metade da chave serve a cada sentido. No `tls-crypt`, o cliente é sempre o lado 1.
        let (out, back) = match (crypt, file.direction) {
            (false, None) => (0, 0),
            (false, Some(0)) => (0, 1),
            (false, Some(1)) | (true, _) => (1, 0),
            (false, Some(other)) => return Err(format!("Invalid key direction: {}", other)),
        };
        let algorithm = if crypt { HMAC_SHA256 } else { digest };
        let mac_len = algorithm.digest_algorithm().output_len();
        let key = key.filter(|k| !k.is_empty()).ok_or_else(|| format!("The Profile needs its {} key", file.kind))?;
        let invalid = || format!("Invalid {} key", file.kind);
        let mut key = BASE64.decode(key.as_bytes()).map_err(|_| invalid())?;
        let wrapped = key.split_off(key.len().min(STATIC_KEY_LEN));
        if key.len() < STATIC_KEY_LEN || wrapped.is_empty() == (file.kind == "tls-crypt-v2") {
            return Err(invalid());
        }
        // Cada metade tem 64 bytes de cifra e 64 de autenticação, de que se usa só o começo.
        let direction = |half: usize| {
            let half = &key[half * 128..][..128];
            Direction { mac: hmac::Key::new(algorithm, &half[64..64 + mac_len]), cipher: crypt.then(|| std::array::from_fn(|i| half[i])) }
        };
        Ok(Self { to_gateway: direction(out), from_gateway: direction(back), wrapped })
    }
}

/// A proteção numa conexão. Sem chave, o pacote passa como está.
pub struct Wrap {
    key: Option<ControlKey>,
    /// O horário da conexão, igual em todos os pacotes dela.
    time: u32,
    sent: u32,
    peer_time: u32,
    replay: Replay,
}

impl Wrap {
    pub fn new(key: Option<ControlKey>) -> Self {
        let sent = if key.as_ref().is_some_and(|k| !k.wrapped.is_empty()) { RESEND_SUPPORTED - 1 } else { 0 };
        Self { key, time: Utc::now().timestamp() as u32, sent, peer_time: 0, replay: Replay::default() }
    }

    /// O gateway precisa receber a chave: é o `tls-crypt-v2`.
    pub fn sends_wrapped_key(&self) -> bool {
        self.key.as_ref().is_some_and(|k| !k.wrapped.is_empty())
    }

    /// Protege um pacote que sai.
    pub fn seal(&mut self, packet: Vec<u8>) -> Vec<u8> {
        let Some(key) = &self.key else { return packet };
        self.sent += 1;
        let stamp = [self.sent.to_be_bytes(), self.time.to_be_bytes()].concat();
        let (header, body) = packet.split_at(HEADER_LEN);
        let Direction { mac, cipher } = &key.to_gateway;
        let Some(cipher) = cipher else {
            let tag = hmac::sign(mac, &[&stamp, header, body].concat());
            return [header, tag.as_ref(), &stamp, body].concat();
        };
        let tag = hmac::sign(mac, &[header, &stamp, body].concat());
        let wrapped: &[u8] = if matches!(opcode(header), HARD_RESET_CLIENT_V3 | CONTROL_WKC_V1) { &key.wrapped } else { &[] };
        [header, &stamp, tag.as_ref(), &apply_cipher(cipher, tag.as_ref(), body), wrapped].concat()
    }

    /// Tira a proteção de um pacote do gateway; None se ele não é autêntico ou é repetido.
    pub fn open(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let Some(key) = &self.key else { return Some(packet.to_vec()) };
        let Direction { mac, cipher } = &key.from_gateway;
        let tag_len = mac.algorithm().digest_algorithm().output_len();
        let (header, rest) = packet.split_at_checked(HEADER_LEN)?;
        // A comparação do ring é em tempo constante.
        let (stamp, body) = if let Some(cipher) = cipher {
            let (stamp, rest) = rest.split_at_checked(STAMP_LEN)?;
            let (tag, body) = rest.split_at_checked(tag_len)?;
            // A autenticação é a do texto claro, que só vale depois dela.
            let body = apply_cipher(cipher, tag, body);
            hmac::verify(mac, &[header, stamp, &body].concat(), tag).ok()?;
            (stamp, body)
        } else {
            let (tag, rest) = rest.split_at_checked(tag_len)?;
            let (stamp, body) = rest.split_at_checked(STAMP_LEN)?;
            hmac::verify(mac, &[stamp, header, body].concat(), tag).ok()?;
            (stamp, body.to_vec())
        };
        self.fresh(stamp).then(|| [header, &body].concat())
    }

    /// O horário pesa mais que o número, que recomeça quando ele avança.
    fn fresh(&mut self, stamp: &[u8]) -> bool {
        let [id, time] = [0, 4].map(|at| u32::from_be_bytes(std::array::from_fn(|i| stamp[at + i])));
        if time > self.peer_time {
            (self.peer_time, self.replay) = (time, Replay::default());
        }
        time == self.peer_time && self.replay.accept(id)
    }
}
