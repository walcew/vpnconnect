//! O Arquivo de Profile (ADR 0010): o que uma pessoa manda para outra montar o mesmo Profile. Leva só o que é do
//! gateway. O que entra é a lista do [`Shared`], e não o Profile inteiro: um campo novo do Profile fica de fora até
//! alguém decidir que ele pode ir.

use std::io::Read;

use serde::{Deserialize, Serialize};

use crate::facade::hidden;
use crate::models::{AuthType, Engine, VpnProfile};
use crate::profile_store::{normalize_cert_digest, normalize_dns_domains, normalize_tunnel_routes};

/// Sobe quando um app de antes não entenderia o arquivo.
const VERSION: u32 = 1;

const EXTENSION: &str = "vpnconnect";

/// Bem mais que um Profile com todas as redes que ele aceita.
const MAX_BYTES: u64 = 256 * 1024;

#[derive(Serialize, Deserialize)]
struct File {
    version: u32,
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

/// O que os seletores de arquivo da casca mostram e filtram.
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

/// O conteúdo do arquivo.
pub fn of(p: &VpnProfile) -> serde_json::Value {
    let profile = Shared {
        name: p.name.clone(),
        engine: p.engine,
        host: p.host.clone(),
        port: p.port,
        auth: match p.auth_type {
            AuthType::Password => Auth::Password,
            AuthType::Saml => Auth::Saml,
        },
        otp_required: p.otp_required,
        realm: p.realm.clone(),
        dns_domains: p.dns_match_domains.clone(),
        routes: p.tunnel_routes.clone(),
        trusted_certs: p.trusted_certs.clone(),
    };
    serde_json::json!(File { version: VERSION, profile })
}

/// O conteúdo de um arquivo escolhido pela pessoa, que pode ser qualquer um: para logo depois do [`MAX_BYTES`].
pub fn read(source: impl Read) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    source.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// O Profile que o arquivo descreve, sem id, ou por que ele não serve. O arquivo vem de fora e pode ter sido mexido:
/// tudo nele é conferido aqui, antes de chegar a uma tela, ao terminal ou ao `profiles.json`.
pub fn parse(bytes: &[u8]) -> Result<VpnProfile, String> {
    let not_one = || "It is not a VPN Connect Profile file.".to_string();
    let content: serde_json::Value = text(bytes).and_then(|text| serde_json::from_str(&text).ok()).ok_or_else(not_one)?;
    // Antes do resto, que numa versão mais nova pode ser outro.
    if content["version"].as_u64().is_some_and(|version| version > VERSION.into()) {
        return Err("It was made by a newer version of VPN Connect. Update the app to import it.".into());
    }
    let File { profile: shared, .. } = serde_json::from_value(content).map_err(|_| not_one())?;
    if shared.port == 0 {
        return Err("Its port must be from 1 to 65535.".into());
    }
    let host = shown("gateway", &shared.host)?;
    // Só o que o Helper aceita num host. Com letras de outro alfabeto, ele passaria por um conhecido na conferência.
    if !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return Err("Its gateway address is not valid.".into());
    }
    Ok(VpnProfile {
        name: shown("name", &shared.name)?,
        engine: shared.engine,
        host,
        port: shared.port,
        auth_type: match shared.auth {
            Auth::Password => AuthType::Password,
            Auth::Saml => AuthType::Saml,
        },
        otp_required: shared.otp_required,
        realm: shared.realm.filter(|r| !r.trim().is_empty()).map(|r| shown("realm", &r)).transpose()?,
        dns_match_domains: normalize_dns_domains(&shared.dns_domains)?,
        tunnel_routes: normalize_tunnel_routes(&shared.routes)?,
        trusted_certs: shared.trusted_certs.iter().map(|d| normalize_cert_digest(d)).collect::<Result<_, _>>()?,
        ..VpnProfile::default()
    })
}

/// Um texto que a pessoa vai conferir: nem vazio nem com o que o faria parecer outro.
fn shown(what: &str, text: &str) -> Result<String, String> {
    match text.trim() {
        "" => Err(format!("Its {what} is empty.")),
        text if text.chars().any(hidden) => Err(format!("Its {what} has invisible characters.")),
        text => Ok(text.into()),
    }
}

/// O `>` do Windows PowerShell grava em UTF-16, com a marca; outros programas podem pôr a de UTF-8.
fn text(bytes: &[u8]) -> Option<String> {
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
