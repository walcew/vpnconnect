//! O Arquivo de Profile (ADR 0010): o que uma pessoa manda para outra montar o mesmo Profile. Leva só o que é do
//! gateway. O que entra é a lista do [`Shared`], e não o Profile inteiro: um campo novo do Profile fica de fora até
//! alguém decidir que ele pode ir.

use std::io::Read;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::models::{AuthType, Engine, VpnProfile};
use crate::plain_text::{hidden, plain};
use crate::profile_store::{is_valid_hostname, normalize_cert_digest, normalize_dns_domains, normalize_tunnel_routes};

/// Sobe quando um app de antes não entenderia o arquivo.
const VERSION: u64 = 1;

/// O maior nome ou realm. Ninguém confere mais que isto.
const MAX_TEXT: usize = 500;

const EXTENSION: &str = "vpnconnect";

/// Bem mais que um Profile com todas as redes que ele aceita.
const MAX_BYTES: u64 = 256 * 1024;

#[derive(Serialize, Deserialize)]
struct File {
    version: u64,
    profile: Shared,
}

/// Os nomes dos campos são os do `--json` da CLI.
#[derive(Serialize, Deserialize)]
struct Shared {
    name: String,
    engine: Engine,
    host: String,
    port: u16,
    auth: Auth,
    otp_required: bool,
    realm: Option<String>,
    dns_domains: Vec<String>,
    routes: Vec<String>,
    trusted_certs: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Auth {
    Password,
    Saml,
}

/// O que os seletores de arquivo da casca mostram e filtram. O de gravar usa o [`profile_file_type`]; o de importar, os
/// [`import_file_types`].
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct ProfileFileType {
    pub label: String,
    /// Sem o ponto.
    pub extension: String,
}

#[uniffi::export]
pub fn profile_file_type() -> ProfileFileType {
    ProfileFileType { label: "VPN Connect Profile".into(), extension: EXTENSION.into() }
}

#[uniffi::export]
pub fn import_file_types() -> Vec<ProfileFileType> {
    vec![profile_file_type(), ProfileFileType { label: "OpenVPN Profile".into(), extension: "ovpn".into() }]
}

/// O nome sugerido para o arquivo do Profile `name`, que qualquer sistema aceita: quem o recebe pode estar em outro.
pub fn name(name: &str) -> String {
    let name: String = name.chars().map(|c| if hidden(c) || r#"/\:*?"<>|"#.contains(c) { '-' } else { c }).collect();
    // Com folga para a extensão e para o temporário da gravação: os sistemas param em 255 bytes.
    let name = &name[..name.floor_char_boundary(200)];
    // No começo, o ponto esconderia o arquivo; no fim, o Windows o tira.
    let name = match name.trim_matches(|c: char| c == '.' || c.is_whitespace()) {
        "" => "Profile",
        name => name,
    };
    format!("{name}.{EXTENSION}")
}

/// Um Profile OpenVPN nasce só do Arquivo .ovpn (ADR 0011), e as chaves dele nunca saem do cofre.
pub const OPENVPN: &str = "An OpenVPN Profile has no Profile file: to share it, send its original .ovpn file, for the other person to import.";

/// Se os Profiles deste Engine têm Arquivo de Profile; por que não, em [`OPENVPN`].
pub fn shareable(engine: Engine) -> bool {
    engine != Engine::Openvpn
}

/// Por que um arquivo não é de nenhum dos dois formatos que se importam, lido o texto dele ou não.
pub const UNKNOWN: &str = "It is not a VPN Connect Profile file or an .ovpn file.";
pub const UNREADABLE: &str = "It is not a VPN Connect Profile file or an .ovpn file: it is larger than 256 KB, or its text is not in UTF-8 or UTF-16.";

/// O que vai no arquivo, ou por que quem o recebesse não o importaria. O host é digitado livre: num
/// `https://pessoa@gateway`, o usuário iria junto.
pub fn content(p: &VpnProfile) -> Result<Value, String> {
    if !shareable(p.engine) {
        return Err(OPENVPN.into());
    }
    let profile = Shared {
        name: p.name.clone(),
        engine: p.engine,
        host: p.host.clone(),
        port: p.port,
        auth: match p.auth_type {
            AuthType::Password => Auth::Password,
            AuthType::Saml => Auth::Saml,
            AuthType::Certificate => return Err(OPENVPN.into()),
        },
        otp_required: p.otp_required,
        realm: p.realm.clone(),
        dns_domains: p.dns_match_domains.clone(),
        routes: p.tunnel_routes.clone(),
        trusted_certs: p.trusted_certs.clone(),
    };
    let content = json!(File { version: VERSION, profile });
    parse(content.to_string().as_bytes()).map(|_| content)
}

/// O conteúdo de um arquivo escolhido pela pessoa, que pode ser qualquer um: para logo depois do [`MAX_BYTES`].
pub fn read(source: impl Read) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    source.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// O texto é o JSON de um Arquivo de Profile, e não um Arquivo .ovpn.
pub fn is_json(text: &str) -> bool {
    text.trim_start().starts_with(['{', '['])
}

/// O Profile que o arquivo descreve, sem id, ou por que ele não serve. O arquivo vem de fora e pode ter sido mexido:
/// tudo nele é conferido aqui, antes de chegar a uma tela, ao terminal ou ao `profiles.json`.
pub fn parse(bytes: &[u8]) -> Result<VpnProfile, String> {
    // O motivo pode citar um valor do arquivo.
    checked(bytes).map_err(|reason| plain(&reason))
}

fn checked(bytes: &[u8]) -> Result<VpnProfile, String> {
    let not_one = || "It is not a VPN Connect Profile file.".to_string();
    let content: Value = decoded(bytes).and_then(|text| serde_json::from_str(&text).ok()).ok_or_else(not_one)?;
    // Antes do resto, que numa versão mais nova pode ser outro.
    match content["version"].as_u64() {
        Some(VERSION) => {}
        Some(newer) if newer > VERSION => return Err("It was made by a newer version of VPN Connect. Update the app to import it.".into()),
        _ => return Err(not_one()),
    }
    let File { profile: shared, .. } = serde_json::from_value(content).map_err(|_| not_one())?;
    if !shareable(shared.engine) {
        return Err(OPENVPN.into());
    }
    if shared.port == 0 {
        return Err("Its port must be from 1 to 65535.".into());
    }
    // Só letras sem acento: com as de outro alfabeto, um endereço passaria por um conhecido na conferência.
    if !is_valid_hostname(shared.host.trim()) {
        return Err("Its gateway address is not valid.".into());
    }
    // O nome do campo na sheet.
    let realm = if shared.engine == Engine::Checkpoint { "login option" } else { "realm" };
    let mut trusted_certs = Vec::new();
    for digest in &shared.trusted_certs {
        let digest = normalize_cert_digest(digest)?;
        if !trusted_certs.contains(&digest) {
            trusted_certs.push(digest);
        }
    }
    Ok(VpnProfile {
        name: visible("name", &shared.name)?,
        engine: shared.engine,
        host: shared.host.trim().into(),
        port: shared.port,
        auth_type: match shared.auth {
            Auth::Password => AuthType::Password,
            Auth::Saml => AuthType::Saml,
        },
        otp_required: shared.otp_required,
        realm: shared.realm.filter(|r| !r.trim().is_empty()).map(|r| visible(realm, &r)).transpose()?,
        dns_match_domains: normalize_dns_domains(&shared.dns_domains)?,
        tunnel_routes: normalize_tunnel_routes(&shared.routes)?,
        trusted_certs,
        ..VpnProfile::default()
    })
}

/// Um texto que a pessoa vai conferir: nem vazio, nem enorme, nem com o que o faria parecer outro.
pub(crate) fn visible(what: &str, text: &str) -> Result<String, String> {
    let text = text.trim();
    // Os que unem emojis, colados numa letra comum, não aparecem.
    let joins = |c: char| matches!(c, '\u{200c}' | '\u{200d}' | '\u{fe0f}');
    let stray = text.chars().zip(text.chars().skip(1)).any(|(before, c)| joins(c) && before.is_ascii());
    if text.is_empty() {
        Err(format!("Its {what} is empty."))
    } else if text.chars().count() > MAX_TEXT {
        Err(format!("Its {what} is too long."))
    } else if stray || text.starts_with(joins) || text.chars().any(hidden) {
        Err(format!("Its {what} has invisible characters."))
    } else {
        Ok(text.into())
    }
}

/// O `>` do Windows PowerShell grava em UTF-16, com a marca; outros programas podem pôr a de UTF-8.
pub(crate) fn decoded(bytes: &[u8]) -> Option<String> {
    let utf16 = |from: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|unit| from([unit[0], unit[1]])).collect();
        String::from_utf16(&units).ok()
    };
    match bytes {
        _ if bytes.len() as u64 > MAX_BYTES => None,
        [0xff, 0xfe, ..] => utf16(u16::from_le_bytes),
        [0xfe, 0xff, ..] => utf16(u16::from_be_bytes),
        _ => std::str::from_utf8(bytes).ok().map(|text| text.trim_start_matches('\u{feff}').into()),
    }
}
