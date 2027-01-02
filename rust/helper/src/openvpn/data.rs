//! O canal de dados: pacotes IP cifrados, numerados e com proteção contra repetição.

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::consts::U12;
use aes_gcm::{AeadInPlace, AesGcm, KeyInit};
use cbc::{Decryptor, Encryptor};
use ring::aead::{self, Aad, LessSafeKey, Nonce, Tag, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};

use super::control::{opcode, DATA_V1, DATA_V2};
use super::keys::KeyMaterial;
use crate::profile::Framing;

pub struct Cipher {
    /// O nome no protocolo.
    pub name: &'static str,
    pub key_bits: usize,
    algorithm: Algorithm,
}

impl Cipher {
    pub fn is_called(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// Não autentica sozinha: pede o HMAC do `auth`.
    pub fn is_cbc(&self) -> bool {
        matches!(self.algorithm, Algorithm::Cbc(_))
    }
}

/// Quem faz a conta de cada cifra.
enum Algorithm {
    Ring(&'static aead::Algorithm),
    /// O ring não tem o GCM com esta chave.
    Aes192Gcm,
    /// Nem o CBC.
    Cbc(Cbc),
}

/// O AES-CBC com um tamanho de chave. As duas levam a chave, o vetor inicial e o texto, e cuidam do preenchimento.
#[derive(Clone, Copy)]
struct Cbc {
    encrypt: fn(&[u8], &[u8], &[u8]) -> Vec<u8>,
    decrypt: fn(&[u8], &[u8], &[u8]) -> Option<Vec<u8>>,
}

fn encrypt<C: KeyIvInit + BlockEncryptMut>(key: &[u8], iv: &[u8], text: &[u8]) -> Vec<u8> {
    C::new_from_slices(key, iv).expect("the key and the IV have fixed sizes").encrypt_padded_vec_mut::<Pkcs7>(text)
}

fn decrypt<C: KeyIvInit + BlockDecryptMut>(key: &[u8], iv: &[u8], text: &[u8]) -> Option<Vec<u8>> {
    C::new_from_slices(key, iv).expect("the key and the IV have fixed sizes").decrypt_padded_vec_mut::<Pkcs7>(text).ok()
}

/// As cifras que o Engine fala, na ordem em que as oferece.
pub static CIPHERS: [Cipher; 7] = [
    Cipher { name: "AES-256-GCM", key_bits: 256, algorithm: Algorithm::Ring(&AES_256_GCM) },
    Cipher { name: "AES-128-GCM", key_bits: 128, algorithm: Algorithm::Ring(&AES_128_GCM) },
    Cipher { name: "CHACHA20-POLY1305", key_bits: 256, algorithm: Algorithm::Ring(&CHACHA20_POLY1305) },
    Cipher { name: "AES-192-GCM", key_bits: 192, algorithm: Algorithm::Aes192Gcm },
    Cipher {
        name: "AES-256-CBC",
        key_bits: 256,
        algorithm: Algorithm::Cbc(Cbc { encrypt: encrypt::<Encryptor<Aes256>>, decrypt: decrypt::<Decryptor<Aes256>> }),
    },
    Cipher {
        name: "AES-192-CBC",
        key_bits: 192,
        algorithm: Algorithm::Cbc(Cbc { encrypt: encrypt::<Encryptor<Aes192>>, decrypt: decrypt::<Decryptor<Aes192>> }),
    },
    Cipher {
        name: "AES-128-CBC",
        key_bits: 128,
        algorithm: Algorithm::Cbc(Cbc { encrypt: encrypt::<Encryptor<Aes128>>, decrypt: decrypt::<Decryptor<Aes128>> }),
    },
];
/// Quantas delas, do começo, valem para o arquivo que não lista nenhuma. É o padrão do protocolo.
pub const DEFAULT_CIPHER_COUNT: usize = 3;

/// A cifra com este nome, se o Engine a fala.
pub fn cipher(name: &str) -> Option<&'static Cipher> {
    CIPHERS.iter().find(|c| c.is_called(name))
}

/// O maior cabeçalho: tipo, id da chave e id do par.
const HEADER_LEN: usize = 4;
const ID_LEN: usize = 4;
const TAG_LEN: usize = 16;
/// O bloco do AES, que é também o tamanho do vetor inicial do CBC.
const BLOCK_LEN: usize = 16;

/// O byte que diz "sem compressão": na frente do pacote com o `comp-lzo`, e no lugar do primeiro com o `compress`.
const PLAIN: u8 = 0xfa;
const PLAIN_SWAPPED: u8 = 0xfb;
/// O começo de um pacote com o `compress stub-v2`, seguido do algoritmo. Nos outros pacotes ele não põe nada.
const V2_MARK: u8 = 0x50;
/// No lugar do byte de "sem compressão", o pacote comprimido em LZO e em LZ4.
const LZO: u8 = 0x66;
const LZ4: u8 = 0x69;

/// Por que o conteúdo de um pacote não se aproveita: comprimido, ou com um enquadramento que não é o desta Sessão.
const COMPRESSED: &str = "The gateway compresses packets, which is not supported";
const OTHER_FRAMING: &str = "The gateway's compression setting does not match the .ovpn file";

/// Sem enquadramento, um IPv6 pode começar com o byte do LZO ou do LZ4; o tamanho que ele declara o distingue.
fn is_ipv6(content: &[u8]) -> bool {
    content.get(4..6).is_some_and(|len| content.len() == 40 + usize::from(u16::from_be_bytes([len[0], len[1]])))
}

/// Põe o enquadramento, sem comprimir.
fn frame(framing: Option<Framing>, ip: &[u8]) -> Vec<u8> {
    match (framing, ip) {
        (Some(Framing::Lzo), _) => [&[PLAIN], ip].concat(),
        (Some(Framing::Stub), [first, rest @ ..]) => [&[PLAIN_SWAPPED], rest, &[*first]].concat(),
        // No formato 2, só o que começa com a marca dele precisaria de algo na frente, e nem IPv4 nem aviso começa assim.
        _ => ip.to_vec(),
    }
}

/// A chave de um sentido.
enum Direction {
    /// A autenticação é da própria cifra; `iv` é a parte fixa do nonce.
    Aead { key: AeadKey, iv: [u8; 8] },
    /// O HMAC cobre o vetor inicial e o texto cifrado, e o número vai dentro do texto claro.
    Cbc { cipher: Cbc, key: Vec<u8>, mac: hmac::Key },
}

enum AeadKey {
    Ring(LessSafeKey),
    Aes192Gcm(Box<AesGcm<Aes192, U12>>),
}

impl Direction {
    /// `material`: 64 bytes de cifra e 64 de autenticação. `digest` só conta em CBC.
    fn new(cipher: &Cipher, digest: hmac::Algorithm, material: &[u8]) -> Self {
        let (key, auth) = (&material[..cipher.key_bits / 8], &material[64..]);
        let key = match cipher.algorithm {
            Algorithm::Ring(algorithm) => AeadKey::Ring(LessSafeKey::new(UnboundKey::new(algorithm, key).expect("the slice has the key length"))),
            Algorithm::Aes192Gcm => AeadKey::Aes192Gcm(Box::new(AesGcm::new_from_slice(key).expect("the slice has the key length"))),
            Algorithm::Cbc(cipher) => {
                let mac = hmac::Key::new(digest, &auth[..digest.digest_algorithm().output_len()]);
                return Self::Cbc { cipher, key: key.to_vec(), mac };
            }
        };
        Self::Aead { key, iv: std::array::from_fn(|i| auth[i]) }
    }
}

fn nonce(id: [u8; ID_LEN], iv: &[u8; 8]) -> [u8; 12] {
    std::array::from_fn(|i| if i < ID_LEN { id[i] } else { iv[i - ID_LEN] })
}

impl AeadKey {
    /// Cifra `text` no lugar e devolve a autenticação.
    fn seal(&self, nonce: [u8; 12], aad: &[u8], text: &mut [u8]) -> Option<[u8; TAG_LEN]> {
        match self {
            Self::Ring(key) => {
                let tag = key.seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), text).ok()?;
                tag.as_ref().try_into().ok()
            }
            Self::Aes192Gcm(key) => Some(key.encrypt_in_place_detached(&nonce.into(), aad, text).ok()?.into()),
        }
    }

    /// Confere a autenticação e decifra `text` no lugar.
    fn open(&self, nonce: [u8; 12], aad: &[u8], text: &mut [u8], tag: [u8; TAG_LEN]) -> Option<()> {
        match self {
            Self::Ring(key) => {
                key.open_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), Tag::from(tag), text, 0..).ok().map(drop)
            }
            Self::Aes192Gcm(key) => key.decrypt_in_place_detached(&nonce.into(), aad, text, &tag.into()).ok(),
        }
    }
}

pub struct DataChannel {
    to_gateway: Direction,
    from_gateway: Direction,
    /// O cabeçalho dos pacotes que saem: com o id que o gateway deu a este cliente, ou o formato antigo.
    header: Vec<u8>,
    framing: Option<Framing>,
    sent: u32,
    replay: Replay,
}

impl DataChannel {
    pub fn new(cipher: &Cipher, digest: hmac::Algorithm, framing: Option<Framing>, keys: &KeyMaterial, peer_id: Option<u32>, key_id: u8) -> Self {
        let header = match peer_id {
            Some(id) => vec![DATA_V2 << 3 | key_id, (id >> 16) as u8, (id >> 8) as u8, id as u8],
            None => vec![DATA_V1 << 3 | key_id],
        };
        let (out, back) = keys.split_at(keys.len() / 2);
        let direction = |material| Direction::new(cipher, digest, material);
        Self { to_gateway: direction(out), from_gateway: direction(back), header, framing, sent: 0, replay: Replay::default() }
    }

    /// O maior pacote IP que, cifrado, cabe em `packet` bytes.
    pub fn max_ip(&self, packet: u16) -> u16 {
        let room = usize::from(packet) - HEADER_LEN;
        let room = match &self.to_gateway {
            Direction::Aead { .. } => room - ID_LEN - TAG_LEN,
            // Só blocos inteiros, e o preenchimento tem ao menos 1 byte.
            Direction::Cbc { mac, .. } => {
                let text = room - mac.algorithm().digest_algorithm().output_len() - BLOCK_LEN;
                text / BLOCK_LEN * BLOCK_LEN - 1 - ID_LEN
            }
        };
        let framing = if matches!(self.framing, Some(Framing::Lzo | Framing::Stub)) { 1 } else { 0 };
        (room - framing) as u16
    }

    /// Cifra um pacote; None quando os números acabaram, porque repetir um quebraria a cifra.
    pub fn seal(&mut self, ip: &[u8]) -> Option<Vec<u8>> {
        self.sent = self.sent.checked_add(1)?;
        let id = self.sent.to_be_bytes();
        let content = &frame(self.framing, ip)[..];
        match &self.to_gateway {
            Direction::Aead { key, iv } => {
                let start = self.header.len() + ID_LEN + TAG_LEN;
                let mut packet = [&self.header, &id[..], &[0; TAG_LEN], content].concat();
                let aad = authenticated(&packet)?;
                let tag = key.seal(nonce(id, iv), &aad, &mut packet[start..])?;
                packet[start - TAG_LEN..start].copy_from_slice(&tag);
                Some(packet)
            }
            Direction::Cbc { cipher, key, mac } => {
                let mut iv = [0; BLOCK_LEN];
                SystemRandom::new().fill(&mut iv).ok()?;
                let body = [&iv, &(cipher.encrypt)(key, &iv, &[&id, content].concat())[..]].concat();
                Some([&self.header, hmac::sign(mac, &body).as_ref(), &body].concat())
            }
        }
    }

    /// Decifra um pacote, que ainda tem o enquadramento; None se ele não é autêntico, é repetido ou velho demais.
    pub fn open(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let body = packet.get(if opcode(packet) == DATA_V2 { HEADER_LEN } else { 1 }..)?;
        let (id, content) = match &self.from_gateway {
            Direction::Aead { key, iv } => {
                let (id, rest) = body.split_first_chunk()?;
                let (tag, text) = rest.split_first_chunk()?;
                let mut text = text.to_vec();
                key.open(nonce(*id, iv), &authenticated(packet)?, &mut text, *tag)?;
                (*id, text)
            }
            Direction::Cbc { cipher, key, mac } => {
                let (tag, body) = body.split_at_checked(mac.algorithm().digest_algorithm().output_len())?;
                // Antes de decifrar, e em tempo constante: sem isso, o preenchimento revelaria o texto aos poucos.
                hmac::verify(mac, body, tag).ok()?;
                let (iv, text) = body.split_at_checked(BLOCK_LEN)?;
                let text = (cipher.decrypt)(key, iv, text)?;
                let (id, content) = text.split_first_chunk()?;
                (*id, content.to_vec())
            }
        };
        self.replay.accept(u32::from_be_bytes(id)).then_some(content)
    }

    /// Quantos pacotes já saíram com esta chave.
    pub fn sent(&self) -> u32 {
        self.sent
    }

    /// Já mandou pacotes e nunca recebeu um autêntico: a cifra do gateway pode ser outra.
    pub fn is_unanswered(&self) -> bool {
        self.sent > 0 && self.replay.newest == 0
    }

    /// Tira o enquadramento de compressão do que `open` devolve. O erro é o motivo.
    pub fn unframe(&self, mut content: Vec<u8>) -> Result<Vec<u8>, &'static str> {
        match (self.framing, content.as_slice()) {
            (Some(Framing::Lzo), [PLAIN, ..]) => drop(content.remove(0)),
            // O último byte volta para o começo.
            (Some(Framing::Stub), [PLAIN_SWAPPED, _, ..]) => drop(content.swap_remove(0)),
            (Some(Framing::StubV2), [V2_MARK, 0, ..]) => drop(content.drain(..2)),
            (_, [V2_MARK, (1..), ..]) => return Err(COMPRESSED),
            (Some(Framing::Lzo | Framing::Stub), [LZO | LZ4, ..]) => return Err(COMPRESSED),
            (_, [LZO | LZ4, ..]) if !is_ipv6(&content) => return Err(COMPRESSED),
            (Some(Framing::Lzo | Framing::Stub), _) | (_, [PLAIN | PLAIN_SWAPPED | V2_MARK, ..]) => return Err(OTHER_FRAMING),
            _ => {}
        }
        Ok(content)
    }
}

/// O que a cifra AEAD autentica além do conteúdo: o número e, no formato com id do par, o cabeçalho inteiro.
fn authenticated(packet: &[u8]) -> Option<Vec<u8>> {
    let range = if opcode(packet) == DATA_V2 { 0..8 } else { 1..5 };
    packet.get(range).map(<[u8]>::to_vec)
}

/// Os números já recebidos: o mais novo e um bit para cada um dos 64 até ele.
#[derive(Default)]
pub struct Replay {
    newest: u32,
    seen: u64,
}

impl Replay {
    pub fn accept(&mut self, id: u32) -> bool {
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
