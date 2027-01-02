//! As chaves do canal de dados, nas duas formas do protocolo: a PRF do TLS 1.0 sobre as fontes
//! trocadas no canal de controle, e o exportador do TLS (RFC 5705), que quem chama aciona.

use hmac::{Hmac, Mac};
use md5::Md5;
use ring::hmac::{sign, Key, HMAC_SHA1_FOR_LEGACY_USE_ONLY};

/// Rótulo do exportador do TLS.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-OpenVPN-datakeys";
pub const KEYS_LEN: usize = 256;

/// O material de cada sentido: 64 bytes de cifra e 64 de autenticação, do cliente para o gateway e depois a volta.
pub type KeyMaterial = [u8; KEYS_LEN];

/// O que um lado põe na mensagem de chaves. Sem `Debug` de propósito.
pub struct KeySource {
    /// Só o cliente manda.
    pub pre_master: [u8; 48],
    pub random1: [u8; 32],
    pub random2: [u8; 32],
}

/// A PRF do TLS 1.0 (RFC 2246): MD5 com a primeira metade do segredo, SHA-1 com a segunda, em XOR.
fn prf(secret: &[u8], label: &[u8], seed: &[&[u8]], out: &mut [u8]) {
    let half = secret.len().div_ceil(2);
    let seed = [&[label], seed].concat().concat();
    let md5 = Hmac::<Md5>::new_from_slice(&secret[..half]).expect("HMAC takes a key of any size");
    let sha1 = Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, &secret[secret.len() - half..]);
    out.fill(0);
    xor_hash(|text| md5.clone().chain_update(text).finalize().into_bytes().to_vec(), &seed, out);
    xor_hash(|text| sign(&sha1, text).as_ref().to_vec(), &seed, out);
}

/// O `P_hash` da RFC 2246 com este HMAC, somado por XOR a `out`.
fn xor_hash(mac: impl Fn(&[u8]) -> Vec<u8>, seed: &[u8], out: &mut [u8]) {
    let mut a = mac(seed);
    let mut done = 0;
    while done < out.len() {
        let block = mac(&[&a, seed].concat());
        for (o, b) in out[done..].iter_mut().zip(&block) {
            *o ^= b;
        }
        done += block.len();
        a = mac(&a);
    }
}

/// As chaves pela PRF. A expansão leva os dois `random2` e os dois ids de sessão: o rascunho do
/// protocolo troca essa parte.
pub fn from_sources(client: &KeySource, server: &KeySource, client_session: &[u8; 8], server_session: &[u8; 8]) -> KeyMaterial {
    let mut master = [0; 48];
    prf(&client.pre_master, b"OpenVPN master secret", &[&client.random1, &server.random1], &mut master);
    let mut keys = [0; KEYS_LEN];
    prf(&master, b"OpenVPN key expansion", &[&client.random2, &server.random2, client_session, server_session], &mut keys);
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        data_encoding::HEXLOWER.encode(bytes)
    }

    /// O vetor de teste da PRF do TLS 1.0 que o grupo de trabalho do TLS publicou.
    #[test]
    fn prf_matches_the_tls_1_0_test_vector() {
        let mut out = [0; 104];
        prf(&[0xab; 48], b"PRF Testvector", &[&[0xcd; 64]], &mut out);
        assert_eq!(
            hex(&out),
            "d3d4d1e349b5d515044666d51de32bab258cb521b6b053463e354832fd976754443bcf9a296519bc289abcbc1187e4ebd31e602353776c40\
             8aafb74cbc85eff69255f9788faa184cbb957a9819d84a5d7eb006eb459d3ae8de9810454b8b2d8f1afbc655a8c9a013"
        );
    }

    /// Valor esperado calculado fora do Rust, com o `hmac` do Python, que passa no vetor acima.
    #[test]
    fn keys_come_from_both_key_sources_and_both_session_ids() {
        let client = KeySource { pre_master: std::array::from_fn(|i| i as u8), random1: [0x11; 32], random2: [0x22; 32] };
        let server = KeySource { pre_master: [0; 48], random1: [0x33; 32], random2: [0x44; 32] };
        let keys = from_sources(&client, &server, &[1, 2, 3, 4, 5, 6, 7, 8], &[0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8]);
        assert_eq!(
            hex(&keys),
            "e209e0f20dccfec99c6245c57f6c82e14fa12bfa1fb82ce6257e3969e4f7716c21a490fee24e29f3e829e326be4a06407db14afaf89d70b5\
             698a6215815d9c8e1b2fef4997aee38e5d7513dbd22b869e210d39bba5b3d6f921e7c449b1ef81aacbcf552304c83295343757ac40083831\
             db52fd5f1c3fe7da65c5d2dcda7fd5c743f27392aa6924bbacc41a978b03d65b43fb646d13f943fd41a0be9dc67b7622207d82f21197be15\
             077f2ffca097384bbf2d19dd186895db1e87dc541ed7e049993a878c52de10ad427af585c0b98cc354b9172f690a41b2dcd56067600390ff\
             c278f78f5cb24de3106c09c532a4ca8d1c2cfc615ee49c888d665f1966d9c652"
        );
    }
}
