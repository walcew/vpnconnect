//! O Arquivo .ovpn (ADR 0011): a configuração de cliente que o administrador de uma VPN OpenVPN entrega. É lido uma vez,
//! na importação, e vira campos do Profile e chaves para o cofre. Cada diretiva é usada, não tem efeito aqui, pede um
//! script (que nunca roda) ou recusa o arquivo.
//!
//! O arquivo vem de fora. Uma mensagem cita o nome de uma diretiva ou de um arquivo, e nunca uma linha que não se
//! entendeu: ela pode ser o pedaço de uma chave.

use std::path::Path;

use chrono::{DateTime, Utc};
use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use serde::Serialize;
use x509_parser::asn1_rs::{FromDer, Sequence, Tag};
use x509_parser::objects::oid_registry;
use x509_parser::pem::Pem;
use x509_parser::prelude::parse_x509_certificate;

use crate::keychain::{Item, MAX_BYTES};
use crate::models::{AuthType, ControlKey, ControlKeyKind, Engine, Framing, NameMatch, OpenVpn, Proto, Remote, StaticChallenge, VerifyName, VpnProfile};
use crate::plain_text::plain;
use crate::profile_file::{self, visible};
use crate::profile_store::{is_valid_hostname, normalize_dns_domains};
use crate::wording::the_vault;

/// O que `client` liga, e o Engine sempre faz.
const IMPLIED: [&str; 3] = ["client", "tls-client", "pull"];

/// As que não mudam a conexão aqui, e as que ajustam o que o app já decide, como a espera entre as tentativas.
const NO_EFFECT: [&str; 22] = [
    "persist-tun", "persist-key", "nobind", "resolv-retry", "verb", "mute", "float", "mssfix", "sndbuf", "rcvbuf", "auth-nocache",
    "push-peer-info", "block-outside-dns", "register-dns", "user", "group", "connect-retry", "connect-retry-max", "connect-timeout",
    "server-poll-timeout", "auth-retry", "topology",
];

/// As que executam algo, e as que só mudam quando um script roda.
const SCRIPTS: [&str; 18] = [
    "up", "down", "route-up", "route-pre-down", "ipchange", "tls-verify", "plugin", "dns-updown", "iproute", "learn-address",
    "client-connect", "client-disconnect", "client-crresponse", "auth-user-pass-verify", "tls-crypt-v2-verify", "down-pre", "up-delay",
    "up-restart",
];

const CIPHERS: [&str; 7] =
    ["AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305", "AES-128-CBC", "AES-192-CBC", "AES-256-CBC"];

const DIGESTS: [&str; 4] = ["SHA1", "SHA256", "SHA384", "SHA512"];

const DEFAULT_PORT: u16 = 1194;

/// No lugar do que pode ser um segredo.
pub const HIDDEN: &str = "…";

/// O que sai de um arquivo aceito. Sem `Debug`, porque leva as chaves.
pub struct Import {
    /// Sem id; o nome fica vazio se o arquivo não sugere um.
    pub profile: VpnProfile,
    /// O que vai para o cofre.
    pub secrets: Vec<(Item, Vec<u8>)>,
    pub ignored_options: Vec<String>,
    pub skipped_scripts: Vec<String>,
}

impl Import {
    /// Os segredos de um Profile com este usuário: a senha do arquivo é do usuário dele, e não serve a outro.
    pub fn secrets_for(&self, username: Option<&str>) -> Vec<(Item, Vec<u8>)> {
        let same = username == self.profile.username.as_deref();
        self.secrets.iter().filter(|(item, _)| same || *item != Item::Password).cloned().collect()
    }
}

/// Um Arquivo de Profile, que não traz segredo nem diretivas.
impl From<VpnProfile> for Import {
    fn from(profile: VpnProfile) -> Self {
        Self { profile, secrets: Vec::new(), ignored_options: Vec::new(), skipped_scripts: Vec::new() }
    }
}

/// Por que o arquivo não entra.
#[derive(Debug, Clone, PartialEq)]
pub enum Refusal {
    /// Uma diretiva que não é atendida, ou que ninguém conhece. Sem a `option`, a palavra pode ser a senha.
    Unsupported { option: Option<String>, line: usize },
    Invalid(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Unsupported { option: None, line } => write!(
                f,
                "Line {line} has a word that VPN Connect does not support. It is not shown because it comes right after “auth-user-pass” and may be the password.",
            ),
            Refusal::Unsupported { option: Some(option), line } => write!(f, "Line {line} has “{option}”, which VPN Connect does not support."),
            Refusal::Invalid(reason) => f.write_str(reason),
        }
    }
}

fn invalid<T>(reason: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal::Invalid(reason.into()))
}

/// O texto é de um Arquivo .ovpn, que não tem cabeçalho nem versão: basta uma diretiva que todo cliente tem, na forma
/// dela, porque um texto qualquer pode ter uma linha que começa por `client` ou `remote`. O JSON do Arquivo de Profile
/// pode ter a palavra sozinha numa linha, entre aspas.
pub fn recognize(text: &str) -> bool {
    !profile_file::is_json(text) && text.lines().filter_map(words).any(|words| {
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        match words[..] {
            ["<ca>" | "<connection>"] => true,
            [name, ref args @ ..] => match (name.trim_start_matches("--"), args) {
                ("client" | "tls-client", []) => true,
                ("dev", [device]) => device.starts_with("tun") || device.starts_with("tap"),
                ("remote", [_, port, ..]) => port.parse::<u16>().is_ok(),
                _ => false,
            },
            [] => false,
        }
    })
}

/// Uma autoridade certificadora do arquivo, para a pessoa conferir.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Authority {
    pub name: String,
    pub expires_at: Option<DateTime<Utc>>,
}

/// As autoridades do Profile.
pub fn authorities(openvpn: &OpenVpn) -> Vec<Authority> {
    openvpn.ca.iter().filter_map(|ca| authority(&BASE64.decode(ca.as_bytes()).ok()?)).collect()
}

/// O nome comum do certificado ou, sem ele, o sujeito inteiro; vazio se não dá para lê-lo. `None` se não é um
/// certificado.
fn authority(der: &[u8]) -> Option<Authority> {
    let (rest, cert) = parse_x509_certificate(der).ok()?;
    let common = cert.subject().iter_common_name().next().and_then(|name| match name.as_str() {
        Ok(text) => Some(text.to_string()),
        // O tipo dos certificados antigos, que trazem nele os acentos em Latin-1.
        Err(_) if name.attr_value().tag() == Tag::T61String => {
            let bytes = name.as_slice();
            Some(std::str::from_utf8(bytes).map_or_else(|_| bytes.iter().map(|b| char::from(*b)).collect(), str::to_string))
        }
        Err(_) => None,
    });
    let name = common.unwrap_or_else(|| cert.subject().to_string_with_registry(oid_registry()).unwrap_or_default());
    rest.is_empty().then(|| Authority { name, expires_at: DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0) })
}

/// O que há num arquivo de um dos dois formatos que se importam, distinguidos pelo conteúdo. `path` como no [`parse`].
pub fn import(bytes: &[u8], path: Option<&Path>) -> Result<Import, Refusal> {
    let Some(text) = profile_file::decoded(bytes) else { return invalid(profile_file::UNREADABLE) };
    if recognize(&text) {
        parse(&text, path)
    } else if profile_file::is_json(&text) {
        profile_file::parse(bytes).map(Into::into).map_err(Refusal::Invalid)
    } else {
        invalid(profile_file::UNKNOWN)
    }
}

/// Lê o arquivo. `path` é onde ele está, para o nome sugerido e os arquivos que ele cita; `None` se veio pela stdin.
pub fn parse(text: &str, path: Option<&Path>) -> Result<Import, Refusal> {
    let directives = directives(text, 0)?;
    let optional = directives.iter().filter(|d| d.name == "ignore-unknown-option").flat_map(|d| d.args.clone()).collect();
    let mut reading = Reading { folder: path.map(|p| p.parent().unwrap_or(Path::new(""))), optional, ..Reading::default() };
    for directive in &directives {
        reading.take(directive)?;
    }
    if reading.name.is_empty() {
        reading.name = path.and_then(Path::file_stem).unwrap_or_default().to_string_lossy().into();
    }
    reading.finish()
}

/// Uma linha do arquivo, ou um bloco embutido (`<ca>`), com o que há dentro dele.
struct Directive {
    /// A linha no arquivo, a partir de 1.
    line: usize,
    name: String,
    args: Vec<String>,
    block: Option<String>,
    /// Uma palavra só, logo depois de um `auth-user-pass` sem o bloco: pode ser a senha.
    // shortcut: de uma senha com espaço, a primeira palavra ainda aparece; não se distingue de uma diretiva com valor.
    loose: bool,
}

impl Directive {
    fn arg(&self, at: usize) -> Option<&str> {
        self.args.get(at).map(String::as_str)
    }

    fn value(&self) -> Result<&str, Refusal> {
        self.arg(0).map_or_else(|| invalid(format!("Line {} has “{}” without a value.", self.line, self.name)), Ok)
    }

    fn bad_value<T>(&self) -> Result<T, Refusal> {
        invalid(format!("Line {} has “{}” with a value that is not valid.", self.line, self.name))
    }

    fn number<N: std::str::FromStr>(&self) -> Result<N, Refusal> {
        self.value()?.parse().or_else(|_| self.bad_value())
    }

    /// A diretiva não é atendida, com qualquer valor.
    fn unsupported<T>(&self) -> Result<T, Refusal> {
        Err(Refusal::Unsupported { option: Some(self.name.clone()), line: self.line })
    }

    /// Este valor da diretiva não é atendido.
    fn unsupported_value<T>(&self, value: &str) -> Result<T, Refusal> {
        let short = value.len() <= 30 && value.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
        let option = if short { format!("{} {value}", self.name).trim_end().into() } else { self.name.clone() };
        Err(Refusal::Unsupported { option: Some(option), line: self.line })
    }
}

/// O texto em diretivas. `before` são as linhas do arquivo antes dele.
fn directives(text: &str, before: usize) -> Result<Vec<Directive>, Refusal> {
    let mut found: Vec<Directive> = Vec::new();
    let mut lines = text.lines().zip(before + 1..);
    while let Some((text, line)) = lines.next() {
        let stray = || Refusal::Invalid(format!("Line {line} is not an OpenVPN option."));
        let tag = text.trim().strip_prefix('<').and_then(|t| t.strip_suffix('>'));
        if let Some(name) = tag {
            if !is_name(name) {
                return Err(stray());
            }
            let end = format!("</{name}>");
            let mut block = String::new();
            loop {
                match lines.next() {
                    Some((text, _)) if text.trim() == end => break,
                    Some((text, _)) => block += &format!("{text}\n"),
                    None => return invalid(format!("The <{name}> block of line {line} is not closed.")),
                }
            }
            found.push(Directive { line, name: name.into(), args: Vec::new(), block: Some(block), loose: false });
            continue;
        }
        let mut words = words(text).ok_or_else(stray)?.into_iter();
        let Some(name) = words.next() else { continue };
        let name = name.trim_start_matches("--");
        if !is_name(name) {
            return Err(stray());
        }
        let args: Vec<String> = words.collect();
        // O usuário e a senha são as duas linhas seguintes.
        let asks = |d: &Directive| d.name == "auth-user-pass" && d.block.is_none() && matches!(d.arg(0), None | Some("[inline]"));
        let loose = args.is_empty() && found.iter().rev().take(2).any(asks);
        found.push(Directive { line, name: name.into(), args, block: None, loose });
    }
    Ok(found)
}

/// O que pode ser o nome de uma diretiva, e assim aparecer numa mensagem. Uma linha de uma chave, em base64 ou em
/// hexadecimal, é mais comprida que qualquer uma.
fn is_name(word: &str) -> bool {
    word.len() <= 30 && word.starts_with(|c: char| c.is_ascii_lowercase()) && word.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// As palavras da linha, sem o comentário: entre aspas, um espaço não separa, e `\` vale o caractere seguinte, menos
/// entre aspas simples. `None` com aspas abertas.
fn words(line: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        let quote = match chars.peek() {
            None | Some('#' | ';') => return Some(words),
            Some('"' | '\'') => chars.next(),
            Some(_) => None,
        };
        let mut word = String::new();
        loop {
            match chars.next() {
                None if quote.is_some() => return None,
                None => break,
                Some(c) if quote.map_or(c.is_whitespace(), |q| c == q) => break,
                Some('\\') if quote != Some('\'') => word.push(chars.next()?),
                Some(c) => word.push(c),
            }
        }
        words.push(word);
    }
}

#[derive(Clone, Copy)]
struct Transport {
    proto: Proto,
    only_ipv6: bool,
}

/// Como se fala com um gateway: o que vale para todos ou, num `<connection>`, só para os dele.
#[derive(Default)]
struct Link {
    port: Option<u16>,
    transport: Option<Transport>,
    control_key: Option<(ControlKeyKind, Vec<u8>)>,
    key_direction: Option<u8>,
}

impl Link {
    /// Com o que falta tirado de `general`.
    fn or(self, general: &Link) -> Link {
        Link {
            port: self.port.or(general.port),
            transport: self.transport.or(general.transport),
            control_key: self.control_key.or_else(|| general.control_key.clone()),
            key_direction: self.key_direction.or(general.key_direction),
        }
    }
}

/// Um gateway ainda sem o que as diretivas gerais completam.
struct Gateway {
    host: String,
    link: Link,
}

#[derive(Default)]
struct Reading<'a> {
    folder: Option<&'a Path>,
    /// As que o arquivo diz que podem faltar.
    optional: Vec<String>,
    name: String,
    gateways: Vec<Gateway>,
    /// O das diretivas gerais ou, dentro de um `<connection>`, o dele.
    link: Link,
    openvpn: OpenVpn,
    private_key: Option<Vec<u8>>,
    /// As que o arquivo anuncia com `[inline]`, com a linha, e as que vieram num bloco.
    announced: Vec<(String, usize)>,
    embedded: Vec<String>,
    by_password: bool,
    username: Option<String>,
    password: Option<String>,
    ignored: Vec<String>,
    scripts: Vec<String>,
}

fn add(list: &mut Vec<String>, name: &str) {
    if !list.iter().any(|n| n == name) {
        list.push(name.into());
    }
}

impl Reading<'_> {
    fn take(&mut self, d: &Directive) -> Result<(), Refusal> {
        // `setenv opt` marca como opcional a diretiva que vem depois dele.
        if d.name == "setenv" && d.arg(0) == Some("opt") {
            let Some((name, args)) = d.args[1..].split_first() else { return d.bad_value() };
            let name = name.trim_start_matches("--");
            if !is_name(name) {
                return d.bad_value();
            }
            let inner = Directive { line: d.line, name: name.into(), args: args.into(), block: None, loose: false };
            return self.take_optional(&inner);
        }
        if self.optional.contains(&d.name) {
            return self.take_optional(d);
        }
        self.apply(d)
    }

    fn take_optional(&mut self, d: &Directive) -> Result<(), Refusal> {
        match self.apply(d) {
            Err(Refusal::Unsupported { .. }) => {
                add(&mut self.ignored, &d.name);
                Ok(())
            }
            done => done,
        }
    }

    fn apply(&mut self, d: &Directive) -> Result<(), Refusal> {
        match d.name.as_str() {
            "ca" => {
                if let Some(text) = self.content(d)? {
                    self.openvpn.ca = certificates(&text, "certificate authority")?;
                }
            }
            "cert" => {
                if let Some(text) = self.content(d)? {
                    self.openvpn.cert = certificates(&text, "client certificate")?;
                }
            }
            "key" => {
                if let Some(text) = self.content(d)? {
                    self.private_key = Some(private_key(&text)?);
                }
            }
            "tls-auth" | "tls-crypt" | "tls-crypt-v2" => {
                let kind = match d.name.as_str() {
                    "tls-auth" => ControlKeyKind::TlsAuth,
                    "tls-crypt" => ControlKeyKind::TlsCrypt,
                    _ => ControlKeyKind::TlsCryptV2,
                };
                if let Some(text) = self.content(d)? {
                    let key = (kind, control_key(&text, kind)?);
                    if self.link.control_key.as_ref().is_some_and(|other| *other != key) {
                        return invalid(format!("Line {} has a second control channel key, and only one can be used.", d.line));
                    }
                    self.link.control_key = Some(key);
                }
                if kind == ControlKeyKind::TlsAuth && d.args.len() > 1 {
                    self.link.key_direction = Some(direction(d, 1)?);
                }
            }
            "key-direction" => self.link.key_direction = Some(direction(d, 0)?),
            "connection" => self.connection(d)?,
            "remote" => {
                let port = d.arg(1).map(|port| parsed_port(d, port)).transpose()?;
                let transport = d.arg(2).map(|proto| parsed_proto(d, proto)).transpose()?;
                self.gateways.push(Gateway { host: d.value()?.into(), link: Link { port, transport, ..Link::default() } });
            }
            "remote-random" => self.openvpn.remote_random = true,
            "port" => self.link.port = Some(parsed_port(d, d.value()?)?),
            "proto" => self.link.transport = Some(parsed_proto(d, d.value()?)?),
            "dev" => {
                if !d.value()?.starts_with("tun") {
                    return d.unsupported_value(d.value()?);
                }
            }
            "cipher" => self.openvpn.cipher = Some(known(d, d.value()?, &CIPHERS)?),
            "data-ciphers-fallback" => self.openvpn.data_ciphers_fallback = Some(known(d, d.value()?, &CIPHERS)?),
            "data-ciphers" | "ncp-ciphers" => {
                // O gateway escolhe uma da lista: a que não é atendida só não é oferecida.
                let names = d.value()?.split(':').map(|name| name.trim_start_matches('?'));
                let ciphers: Vec<String> = names.filter_map(|name| known(d, name, &CIPHERS).ok()).collect();
                if ciphers.is_empty() {
                    return d.unsupported();
                }
                self.openvpn.data_ciphers = ciphers;
            }
            "auth" => self.openvpn.auth = Some(known(d, d.value()?, &DIGESTS)?),
            "auth-user-pass" => {
                self.by_password = true;
                // O arquivo citado nunca é lido: o conteúdo dele iria ao gateway como senha.
                if let Some(block) = &d.block {
                    let mut lines = block.lines();
                    self.username = lines.next().map(str::trim).filter(|u| !u.is_empty()).map(|u| visible("user name", u)).transpose().map_err(Refusal::Invalid)?;
                    self.password = lines.next().filter(|p| !p.is_empty()).map(Into::into);
                }
            }
            "static-challenge" => {
                let echo = match d.arg(1) {
                    Some("0") => false,
                    Some("1") => true,
                    _ => return d.bad_value(),
                };
                if let Some(format) = d.arg(2).filter(|format| *format != "scrv1") {
                    return d.unsupported_value(format);
                }
                self.openvpn.static_challenge = Some(StaticChallenge { text: visible("code request", d.value()?).map_err(Refusal::Invalid)?, echo });
            }
            "remote-cert-tls" => match d.value()? {
                "server" => self.openvpn.remote_cert_tls = true,
                other => return d.unsupported_value(other),
            },
            "verify-x509-name" => {
                let matches = match d.arg(1) {
                    None | Some("subject") => NameMatch::Subject,
                    Some("name") => NameMatch::Name,
                    Some("name-prefix") => NameMatch::NamePrefix,
                    Some(other) => return d.unsupported_value(other),
                };
                self.openvpn.verify_x509_name = Some(VerifyName { name: d.value()?.into(), matches });
            }
            "tls-version-min" => self.openvpn.tls_version_min = Some(known(d, d.value()?, &["1.0", "1.1", "1.2", "1.3"])?),
            "reneg-sec" => self.openvpn.reneg_sec = Some(d.number()?),
            "ping" => self.openvpn.ping = Some(d.number()?),
            "ping-restart" => self.openvpn.ping_restart = Some(d.number()?),
            "keepalive" => {
                self.openvpn.ping = Some(d.number()?);
                self.openvpn.ping_restart = Some(d.arg(1).and_then(|n| n.parse().ok()).map_or_else(|| d.bad_value(), Ok)?);
            }
            "explicit-exit-notify" => self.openvpn.explicit_exit_notify = Some(if d.args.is_empty() { 1 } else { d.number()? }),
            "tun-mtu" => self.openvpn.tun_mtu = Some(d.number()?),
            "route" => self.route(d)?,
            "route-nopull" => self.openvpn.route_nopull = true,
            // As opções dele dizem como trocar a rota default, o que aqui é do Helper.
            "redirect-gateway" => self.openvpn.redirect_gateway = !d.args.iter().any(|a| a == "!ipv4"),
            "dhcp-option" => match (d.value()?.to_ascii_uppercase().as_str(), d.arg(1)) {
                ("DNS" | "DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX", None) => return d.bad_value(),
                ("DNS", Some(server)) if !server.contains(':') => {
                    self.openvpn.dns_servers.push(server.parse().or_else(|_| d.bad_value())?);
                }
                ("DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX", _) => {
                    let domains = normalize_dns_domains(&d.args[1..]).map_err(|reason| Refusal::Invalid(format!("{}.", plain(&reason))))?;
                    domains.iter().for_each(|domain| add(&mut self.openvpn.dns_domains, domain));
                }
                _ => add(&mut self.ignored, &d.name),
            },
            "compress" => {
                self.openvpn.compress = Some(match d.arg(0) {
                    None | Some("stub") => Framing::Stub,
                    Some("stub-v2") => Framing::StubV2,
                    Some(real) => return d.unsupported_value(real),
                });
            }
            "comp-lzo" => match d.arg(0) {
                Some("no") => self.openvpn.compress = Some(Framing::Lzo),
                mode => return d.unsupported_value(mode.unwrap_or_default()),
            },
            "setenv" if d.arg(0) == Some("FRIENDLY_NAME") => self.name = d.arg(1).unwrap_or_default().into(),
            // O ambiente é dos scripts, que não rodam.
            "setenv" | "script-security" => add(&mut self.ignored, &d.name),
            "ignore-unknown-option" => {}
            name if IMPLIED.contains(&name) => {}
            name if NO_EFFECT.contains(&name) => add(&mut self.ignored, name),
            name if SCRIPTS.contains(&name) => add(&mut self.scripts, name),
            _ if d.loose => return Err(Refusal::Unsupported { option: None, line: d.line }),
            _ => return d.unsupported(),
        }
        Ok(())
    }

    /// Um bloco `<connection>`: a porta, o protocolo e a chave do canal de controle dele valem só para os gateways dele.
    // shortcut: as outras diretivas do bloco (`tun-mtu`, `explicit-exit-notify`) valem para todos os gateways; separá-las
    // quando um arquivo real as tiver diferentes.
    fn connection(&mut self, d: &Directive) -> Result<(), Refusal> {
        let Some(block) = &d.block else { return d.unsupported() };
        let general = std::mem::take(&mut self.link);
        let first = self.gateways.len();
        let taken = directives(block, d.line).and_then(|block| block.iter().try_for_each(|inner| self.take(inner)));
        let own = std::mem::replace(&mut self.link, general);
        for gateway in &mut self.gateways[first..] {
            gateway.link = std::mem::take(&mut gateway.link).or(&own);
        }
        taken
    }

    fn route(&mut self, d: &Directive) -> Result<(), Refusal> {
        // Uma rota por fora da VPN não é aplicada. Sem gateway, a rota já é pela VPN: quem dá outro quer outro caminho.
        if !matches!(d.arg(2), None | Some("default" | "vpn_gateway")) {
            add(&mut self.ignored, &d.name);
            return Ok(());
        }
        let address = |text: &str| text.parse::<std::net::Ipv4Addr>().map(u32::from).or_else(|_| d.bad_value());
        let mask = d.arg(1).filter(|m| *m != "default").map_or(Ok(u32::MAX), address)?;
        if mask.leading_ones() + mask.trailing_zeros() != 32 {
            return d.bad_value();
        }
        let network = std::net::Ipv4Addr::from(address(d.value()?)? & mask);
        add(&mut self.openvpn.routes, &format!("{network}/{}", mask.leading_ones()));
        Ok(())
    }

    /// O que a diretiva traz, embutido ou no arquivo ao lado. `None` com `[inline]`, que anuncia o bloco.
    fn content(&mut self, d: &Directive) -> Result<Option<String>, Refusal> {
        if let Some(block) = &d.block {
            add(&mut self.embedded, &d.name);
            return Ok(Some(block.clone()));
        }
        let (name, line, file) = (&d.name, d.line, d.value()?);
        if file == "[inline]" {
            self.announced.push((name.clone(), line));
            return Ok(None);
        }
        // Um texto comprido, ou sem a extensão que um arquivo tem, pode ser uma chave colada na linha. A mais curta, uma
        // linha da chave estática, tem 32 caracteres.
        let shown = if file.len() > 100 || (file.len() > 30 && !file.contains('.')) { HIDDEN.into() } else { plain(file) };
        if file.is_empty() || file == "." || file == ".." || file.contains(['/', '\\', ':']) {
            return invalid(format!("Line {line} points “{name}” to “{shown}”. Only a file in the same folder is read, by its name alone."));
        }
        let Some(folder) = self.folder else {
            return invalid(format!("Line {line} points “{name}” to the file “{shown}”, which cannot be found from stdin. Embed it in a <{name}> block."));
        };
        let path = folder.join(file);
        // Um link levaria a outra pasta, e um pipe nunca acabaria.
        if !path.symlink_metadata().is_ok_and(|m| m.is_file()) {
            return invalid(format!("Line {line} points “{name}” to the file “{shown}”, which is not in the same folder."));
        }
        let bytes = std::fs::File::open(path).and_then(profile_file::read);
        match bytes.ok().and_then(|bytes| profile_file::decoded(&bytes)) {
            Some(text) => Ok(Some(text)),
            None => invalid(format!("Line {line} points “{name}” to the file “{shown}”, which cannot be read as text.")),
        }
    }

    fn finish(mut self) -> Result<Import, Refusal> {
        if let Some((name, line)) = self.announced.iter().find(|(name, _)| !self.embedded.contains(name)) {
            return invalid(format!("Line {line} has “{name} [inline]”, but the file has no <{name}> block."));
        }
        if self.gateways.is_empty() {
            return invalid("It has no gateway (“remote”).");
        }
        let mut control_key = None;
        for Gateway { host, link } in std::mem::take(&mut self.gateways) {
            let Link { port, transport, control_key: key, key_direction } = link.or(&self.link);
            let Transport { proto, only_ipv6 } = transport.unwrap_or(Transport { proto: Proto::Udp, only_ipv6: false });
            if only_ipv6 || host.parse::<std::net::Ipv6Addr>().is_ok() {
                add(&mut self.ignored, "remote");
                continue;
            }
            if !is_valid_hostname(&host) {
                return invalid("Its gateway address is not valid.");
            }
            // A direção é só do `tls-auth`.
            let key = key.map(|(kind, key)| (ControlKey { kind, direction: key_direction.filter(|_| kind == ControlKeyKind::TlsAuth) }, key));
            if self.openvpn.remotes.is_empty() {
                control_key = key;
            } else if control_key != key {
                return invalid("Its gateways use different control channel keys (“tls-auth” or “tls-crypt”), and a Profile keeps only one.");
            }
            self.openvpn.remotes.push(Remote { host, port: port.unwrap_or(DEFAULT_PORT), proto });
        }
        let Some(first) = self.openvpn.remotes.first().cloned() else {
            return invalid("Its gateway is only reached over IPv6, which VPN Connect does not support.");
        };
        if self.openvpn.ca.is_empty() {
            return invalid("It has no certificate authority (“ca”), so the gateway could not be checked.");
        }
        match (self.openvpn.cert.is_empty(), &self.private_key) {
            (false, None) => return invalid("It has a client certificate without its private key (“key”)."),
            (true, Some(_)) => return invalid("It has a private key without its client certificate (“cert”)."),
            (true, None) if !self.by_password => {
                return invalid("It has no way to sign in: neither a client certificate (“cert”) nor a user name and password (“auth-user-pass”).");
            }
            _ => {}
        }
        for ca in authorities(&self.openvpn) {
            if ca.name.is_empty() {
                return invalid("Its certificate authority has no name that can be read.");
            }
            visible("certificate authority name", &ca.name).map_err(Refusal::Invalid)?;
        }
        let (control_kind, control_key) = control_key.unzip();
        self.openvpn.control_key = control_kind;
        let name = if self.name.trim().is_empty() { String::new() } else { visible("name", &self.name).map_err(Refusal::Invalid)? };
        let secrets = [(Item::Password, self.password.map(String::into_bytes)), (Item::PrivateKey, self.private_key), (Item::ControlKey, control_key)];
        let secrets: Vec<_> = secrets.into_iter().filter_map(|(item, secret)| Some((item, secret?))).collect();
        if let Some((item, secret)) = secrets.iter().find(|(_, secret)| secret.len() > MAX_BYTES) {
            let (name, size) = (item.name(), secret.len());
            return invalid(format!("Its {name} has {size} bytes, and {} keeps up to {MAX_BYTES} in an item.", the_vault!()));
        }
        let mut profile = VpnProfile {
            name,
            engine: Engine::Openvpn,
            host: first.host,
            port: first.port,
            auth_type: if self.by_password { AuthType::Password } else { AuthType::Certificate },
            username: self.username,
            otp_required: self.openvpn.static_challenge.is_some(),
            openvpn: Some(self.openvpn),
            ..VpnProfile::default()
        };
        profile.normalize_for_engine();
        Ok(Import {
            profile,
            secrets,
            ignored_options: self.ignored,
            skipped_scripts: self.scripts,
        })
    }
}

fn parsed_port(d: &Directive, port: &str) -> Result<u16, Refusal> {
    port.parse().ok().filter(|port| *port != 0).map_or_else(|| d.bad_value(), Ok)
}

fn parsed_proto(d: &Directive, proto: &str) -> Result<Transport, Refusal> {
    let (proto, only_ipv6) = match proto {
        "udp" | "udp4" => (Proto::Udp, false),
        "tcp" | "tcp4" | "tcp-client" | "tcp4-client" => (Proto::Tcp, false),
        "udp6" => (Proto::Udp, true),
        "tcp6" | "tcp6-client" => (Proto::Tcp, true),
        other => return d.unsupported_value(other),
    };
    Ok(Transport { proto, only_ipv6 })
}

fn direction(d: &Directive, at: usize) -> Result<u8, Refusal> {
    match d.arg(at) {
        Some("0") => Ok(0),
        Some("1") => Ok(1),
        _ => d.bad_value(),
    }
}

/// O valor como está em `names`, ou a recusa dele.
fn known(d: &Directive, value: &str, names: &[&str]) -> Result<String, Refusal> {
    names.iter().find(|name| name.eq_ignore_ascii_case(value)).map_or_else(|| d.unsupported_value(value), |name| Ok(name.to_string()))
}

/// Os blocos PEM do texto. As linhas podem vir recuadas dentro do `.ovpn`.
fn pem(text: &str) -> Option<Vec<Pem>> {
    let text: String = text.lines().map(|line| format!("{}\n", line.trim())).collect();
    Pem::iter_from_buffer(text.as_bytes()).collect::<Result<_, _>>().ok()
}

/// Só os certificados, em DER e base64: o que mais houver no texto, uma chave inclusive, não vai para o Profile.
fn certificates(text: &str, what: &str) -> Result<Vec<String>, Refusal> {
    let certificates: Vec<Pem> = pem(text).unwrap_or_default().into_iter().filter(|p| p.label == "CERTIFICATE").collect();
    if certificates.is_empty() || certificates.iter().any(|c| authority(&c.contents).is_none()) {
        return invalid(format!("Its {what} is not valid."));
    }
    Ok(certificates.iter().map(|c| BASE64.encode(&c.contents)).collect())
}

/// A chave privada em DER: PKCS #8, PKCS #1 (RSA) ou SEC1 (EC).
fn private_key(text: &str) -> Result<Vec<u8>, Refusal> {
    // No PKCS #8 é o rótulo que diz, e nos outros, um cabeçalho.
    if text.contains("ENCRYPTED") {
        return invalid("Its private key is protected by a password, which VPN Connect does not support.");
    }
    let keys = pem(text).unwrap_or_default();
    let key = keys.into_iter().find(|p| ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"].contains(&p.label.as_str())).map(|p| p.contents);
    let whole = |der: &Vec<u8>| Sequence::from_der(der).is_ok_and(|(rest, _)| rest.is_empty());
    key.filter(whole).map_or_else(|| invalid("Its private key is not valid."), Ok)
}

/// A chave do canal de controle: os 256 bytes da chave estática ou, no `tls-crypt-v2`, a chave do cliente seguida da que
/// só o gateway abre.
fn control_key(text: &str, kind: ControlKeyKind) -> Result<Vec<u8>, Refusal> {
    let key = if kind == ControlKeyKind::TlsCryptV2 {
        // O leitor de PEM corta o rótulo no primeiro hífen.
        let v2 = |p: &Pem| text.contains("-----BEGIN OpenVPN tls-crypt-v2 client key-----") && p.contents.len() > STATIC_KEY;
        pem(text).unwrap_or_default().into_iter().find(v2).map(|p| p.contents)
    } else {
        let lines = text.lines().map(str::trim).skip_while(|line| *line != "-----BEGIN OpenVPN Static key V1-----").skip(1);
        let hex: String = lines.take_while(|line| *line != "-----END OpenVPN Static key V1-----").collect();
        HEXLOWER_PERMISSIVE.decode(hex.as_bytes()).ok().filter(|key| key.len() == STATIC_KEY)
    };
    key.map_or_else(|| invalid("Its control channel key (“tls-auth” or “tls-crypt”) is not valid."), Ok)
}

const STATIC_KEY: usize = 256;

#[cfg(test)]
mod tests {
    use super::*;

    const CA: &str = include_str!("../tests/ovpn/ca.crt");

    /// O mínimo que entra, com `extra` a partir da linha 4.
    fn file(extra: &str) -> String {
        format!("client\nremote vpn.example.com\nauth-user-pass\n{extra}\n<ca>\n{CA}</ca>\n")
    }

    fn import(extra: &str) -> Import {
        parse(&file(extra), None).unwrap_or_else(|e| panic!("{extra}: {e}"))
    }

    fn openvpn(extra: &str) -> OpenVpn {
        import(extra).profile.openvpn.unwrap()
    }

    fn refusal(extra: &str) -> Refusal {
        parse(&file(extra), None).err().unwrap_or_else(|| panic!("{extra} was accepted"))
    }

    fn unsupported(option: &str, line: usize) -> Refusal {
        Refusal::Unsupported { option: Some(option.into()), line }
    }

    fn gateways(text: &str) -> Vec<(String, u16, Proto)> {
        let openvpn = parse(&format!("{text}\nauth-user-pass\n<ca>\n{CA}</ca>"), None).unwrap_or_else(|e| panic!("{text}: {e}")).profile.openvpn;
        openvpn.unwrap().remotes.into_iter().map(|r| (r.host, r.port, r.proto)).collect()
    }

    #[test]
    fn options_with_no_effect_and_scripts_are_listed_once_and_in_order() {
        let none = "persist-tun\npersist-key\nnobind\nresolv-retry infinite\nverb 3\nmute 20\nfloat\nmssfix 1450\nsndbuf 0\nrcvbuf 0\n\
                    auth-nocache\npush-peer-info\nblock-outside-dns\nregister-dns\nscript-security 2\nuser nobody\ngroup nogroup\n\
                    connect-retry 2 300\nconnect-retry-max 5\nconnect-timeout 30\nserver-poll-timeout 4\nauth-retry interact\ntopology subnet\n";
        let listed = import(&format!("{none}{none}"));
        assert_eq!(listed.ignored_options, [
            "persist-tun", "persist-key", "nobind", "resolv-retry", "verb", "mute", "float", "mssfix", "sndbuf", "rcvbuf", "auth-nocache",
            "push-peer-info", "block-outside-dns", "register-dns", "script-security", "user", "group",
            "connect-retry", "connect-retry-max", "connect-timeout", "server-poll-timeout", "auth-retry", "topology",
        ]);
        assert_eq!(listed.skipped_scripts, [""; 0]);

        let scripts = import("up \"/bin/sh -c 'id'\"\ndown x\nroute-up x\nipchange x\ntls-verify x\nplugin x.so\nup other");
        assert_eq!(scripts.skipped_scripts, ["up", "down", "route-up", "ipchange", "tls-verify", "plugin"]);
        assert_eq!(scripts.ignored_options, [""; 0]);
        // Nada do comando fica no Profile.
        assert!(!serde_json::to_string(&scripts.profile).unwrap().contains("/bin/sh"));
    }

    #[test]
    fn the_options_in_use_become_fields_of_the_profile() {
        let o = openvpn(
            "remote-random\ndev tun0\ncipher aes-256-cbc\ndata-ciphers AES-256-GCM:?BF-CBC:CHACHA20-POLY1305\ndata-ciphers-fallback AES-128-CBC\n\
             auth SHA512\nremote-cert-tls server\nverify-x509-name 'vpn server' name-prefix\ntls-version-min 1.2 or-highest\nreneg-sec 0\n\
             ping 10\nping-restart 60\nexplicit-exit-notify\ntun-mtu 1400\nroute-nopull\nredirect-gateway def1 bypass-dhcp\n\
             dhcp-option DNS 10.8.0.1\ndhcp-option DOMAIN Corp.example.com\ndhcp-option DOMAIN-SEARCH lab.example.com\ncompress stub-v2",
        );
        let text = |s: &Option<String>| s.clone().unwrap_or_default();
        assert_eq!((text(&o.cipher), text(&o.data_ciphers_fallback), text(&o.auth)), ("AES-256-CBC".into(), "AES-128-CBC".into(), "SHA512".into()));
        assert_eq!(o.data_ciphers, ["AES-256-GCM", "CHACHA20-POLY1305"]);
        assert_eq!(o.verify_x509_name, Some(VerifyName { name: "vpn server".into(), matches: NameMatch::NamePrefix }));
        assert_eq!((o.remote_random, o.remote_cert_tls, o.route_nopull, o.redirect_gateway), (true, true, true, true));
        assert_eq!((o.reneg_sec, o.ping, o.ping_restart, o.explicit_exit_notify, o.tun_mtu), (Some(0), Some(10), Some(60), Some(1), Some(1400)));
        assert_eq!((text(&o.tls_version_min), o.compress), ("1.2".into(), Some(Framing::StubV2)));
        assert_eq!((o.dns_servers, o.dns_domains), (vec!["10.8.0.1".parse().unwrap()], vec!["corp.example.com".to_string(), "lab.example.com".into()]));

        // As que aqui não têm efeito podem vir sem valor.
        assert_eq!(import("dhcp-option DISABLE-NBT\ndhcp-option WINS 10.8.0.1").ignored_options, ["dhcp-option"]);
        for bad in ["dhcp-option", "dhcp-option DNS", "dhcp-option DOMAIN"] {
            assert!(matches!(refusal(bad), Refusal::Invalid(reason) if reason.contains("Line 4 has “dhcp-option”")), "{bad}");
        }

        let both = openvpn("keepalive 10 120");
        assert_eq!((both.ping, both.ping_restart), (Some(10), Some(120)));
        for bad in ["keepalive", "keepalive 10", "keepalive 10 x"] {
            assert!(matches!(refusal(bad), Refusal::Invalid(reason) if reason.contains("Line 4 has “keepalive”")), "{bad}");
        }

        // O nome antigo da mesma diretiva, e os valores padrão.
        assert_eq!(openvpn("ncp-ciphers AES-128-GCM").data_ciphers, ["AES-128-GCM"]);
        assert_eq!(openvpn("verify-x509-name CN=x").verify_x509_name.unwrap().matches, NameMatch::Subject);
        for (framing, expected) in [("comp-lzo no", Framing::Lzo), ("compress", Framing::Stub), ("compress stub", Framing::Stub)] {
            assert_eq!(openvpn(framing).compress, Some(expected), "{framing}");
        }
    }

    #[test]
    fn the_gateways_keep_their_order_and_take_what_they_lack_from_the_general_options() {
        let gateway = |host: &str, port, proto| (host.to_string(), port, proto);
        // Sem `dev`, com os valores gerais depois do `remote`.
        assert_eq!(gateways("remote a.example.com\nremote b.example.com 443\nremote 192.0.2.1 80 tcp-client\nport 1195\nproto tcp"), [
            gateway("a.example.com", 1195, Proto::Tcp),
            gateway("b.example.com", 443, Proto::Tcp),
            gateway("192.0.2.1", 80, Proto::Tcp),
        ]);
        assert_eq!(gateways("remote a.example.com"), [gateway("a.example.com", 1194, Proto::Udp)]);
        // A porta e o protocolo de um bloco são só dele.
        let blocks = "proto udp\n<connection>\nremote a.example.com\nport 443\nproto tcp\n</connection>\n<connection>\nremote b.example.com 53\n</connection>";
        assert_eq!(gateways(blocks), [gateway("a.example.com", 443, Proto::Tcp), gateway("b.example.com", 53, Proto::Udp)]);

        // O gateway IPv6 ao lado de outro fica de fora, e a pessoa sabe.
        let mixed = import("remote 2001:db8::1\nremote six.example.com 1194 udp6");
        assert_eq!((mixed.profile.openvpn.unwrap().remotes.len(), mixed.ignored_options), (1, vec!["remote".to_string()]));
    }

    #[test]
    fn an_option_is_optional_only_when_the_file_says_so() {
        assert_eq!(refusal("made-up 1"), unsupported("made-up", 4));
        assert_eq!(refusal("<made-up>\nx\n</made-up>"), unsupported("made-up", 4));
        for optional in [
            "setenv opt made-up 1", "ignore-unknown-option other made-up\nmade-up 1", "made-up 1\nignore-unknown-option made-up",
            "ignore-unknown-option made-up\n<made-up>\nx\n</made-up>",
        ] {
            assert_eq!(import(optional).ignored_options, ["made-up"], "{optional}");
        }
        // Não atendida, mas opcional.
        assert_eq!(import("setenv opt compress lz4").ignored_options, ["compress"]);
        let weak = import("data-ciphers AES-256-GCM\nsetenv opt data-ciphers BF-CBC");
        assert_eq!((weak.profile.openvpn.unwrap().data_ciphers, weak.ignored_options), (vec!["AES-256-GCM".to_string()], vec!["data-ciphers".to_string()]));
        // A conhecida vale como sempre.
        let known = import("setenv opt tun-mtu 1300\nsetenv opt block-outside-dns\nsetenv opt up x");
        assert_eq!((known.ignored_options, known.skipped_scripts), (vec!["block-outside-dns".to_string()], vec!["up".to_string()]));
        assert_eq!(known.profile.openvpn.unwrap().tun_mtu, Some(1300));
    }

    #[test]
    fn the_sign_in_follows_the_file() {
        let client = include_str!("../tests/ovpn/client.crt");
        let key = format!("-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----\n", BASE64.encode(&[0x30, 0x03, 0x04, 0x01, 0x5a]));
        let pair = format!("<cert>\n{client}</cert>\n<key>\n{key}</key>\n");

        let password = import("static-challenge \"Enter the code\" 1").profile;
        assert_eq!((&password.auth_type, password.otp_required, password.needs_otp()), (&AuthType::Password, true, true));
        assert_eq!(password.openvpn.unwrap().static_challenge, Some(StaticChallenge { text: "Enter the code".into(), echo: true }));
        let both = import(&pair).profile;
        assert_eq!((both.auth_type, both.otp_required), (AuthType::Password, false));

        let text = file(&format!("{pair}static-challenge Code 0")).replace("auth-user-pass\n", "");
        let certificate = parse(&text, None).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((&certificate.profile.auth_type, certificate.profile.otp_required, certificate.profile.username), (&AuthType::Certificate, false, None));
        assert!(certificate.secrets == [(Item::PrivateKey, vec![0x30, 0x03, 0x04, 0x01, 0x5a])]);
    }

    #[test]
    fn the_control_channel_key_keeps_its_kind_and_direction() {
        let key = static_key(&"00FF".repeat(8));
        let v2 = format!("-----BEGIN OpenVPN tls-crypt-v2 client key-----\n{}\n-----END OpenVPN tls-crypt-v2 client key-----\n", BASE64.encode(&[7; 600]));
        let kind = |extra: &str| {
            let import = import(extra);
            let (item, secret) = import.secrets.into_iter().next().unwrap();
            assert!(item == Item::ControlKey);
            (import.profile.openvpn.unwrap().control_key.unwrap(), secret)
        };
        let expected = |kind, direction| ControlKey { kind, direction };
        let raw = [0x00, 0xff].repeat(128);
        assert!(kind(&format!("key-direction 1\n<tls-auth>\n# 2048 bit key\n{key}</tls-auth>")) == (expected(ControlKeyKind::TlsAuth, Some(1)), raw.clone()));
        assert!(kind(&format!("tls-auth [inline] 0\n<tls-auth>\n{key}</tls-auth>")) == (expected(ControlKeyKind::TlsAuth, Some(0)), raw.clone()));
        assert!(kind(&format!("<tls-auth>\n{key}</tls-auth>")) == (expected(ControlKeyKind::TlsAuth, None), raw.clone()));
        // A direção é só do `tls-auth`.
        assert!(kind(&format!("key-direction 1\n<tls-crypt>\n{key}</tls-crypt>")) == (expected(ControlKeyKind::TlsCrypt, None), raw));
        assert!(kind(&format!("<tls-crypt-v2>\n{v2}</tls-crypt-v2>")) == (expected(ControlKeyKind::TlsCryptV2, None), vec![7; 600]));
    }

    fn static_key(line: &str) -> String {
        format!("-----BEGIN OpenVPN Static key V1-----\n{}-----END OpenVPN Static key V1-----\n", format!("{line}\n").repeat(16))
    }

    /// O Profile guarda uma chave só, e o gateway que usasse outra nunca responderia.
    #[test]
    fn gateways_with_different_control_channel_keys_are_refused() {
        let (one, other) = (static_key(&"0f".repeat(16)), static_key(&"1e".repeat(16)));
        let connection = |host: &str, rest: &str| format!("<connection>\nremote {host}\n{rest}</connection>\n");
        let gateways = |text: String| parse(&format!("client\nauth-user-pass\n{text}<ca>\n{CA}</ca>"), None);
        let auth = format!("key-direction 1\n<tls-auth>\n{one}</tls-auth>\n");
        for different in [
            connection("a.example.com", &auth) + &connection("b.example.com", &format!("<tls-crypt>\n{other}</tls-crypt>\n")),
            connection("a.example.com", &auth) + &connection("b.example.com", &auth.replace(&one, &other)),
            connection("a.example.com", &auth) + &connection("b.example.com", &auth.replace("direction 1", "direction 0")),
            connection("a.example.com", &auth) + &connection("b.example.com", ""),
        ] {
            let refused = gateways(different.clone()).err();
            assert!(matches!(&refused, Some(Refusal::Invalid(why)) if why.contains("different control channel keys")), "{refused:?}: {different}");
        }
        let twice = refusal(&format!("<tls-auth>\n{one}</tls-auth>\n<tls-crypt>\n{one}</tls-crypt>"));
        assert!(matches!(&twice, Refusal::Invalid(why) if why.contains("second control channel key")), "{twice:?}");

        // A mesma chave em cada um, ou a geral para quem não tem a sua.
        for same in [
            connection("a.example.com", &auth) + &connection("b.example.com", &auth),
            auth.clone() + &connection("a.example.com", "") + &connection("b.example.com", &auth),
        ] {
            let import = gateways(same).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(import.profile.openvpn.unwrap().control_key, Some(ControlKey { kind: ControlKeyKind::TlsAuth, direction: Some(1) }));
            assert!(import.secrets == [(Item::ControlKey, vec![0x0f; 256])]);
        }
    }

    #[test]
    fn an_inline_option_without_its_block_is_refused() {
        for (option, name) in [("tls-auth [inline] 1", "tls-auth"), ("tls-crypt [inline]", "tls-crypt"), ("cert [inline]", "cert"), ("key [inline]", "key")] {
            let why = format!("Line 4 has “{name} [inline]”, but the file has no <{name}> block.");
            assert_eq!(refusal(option), Refusal::Invalid(why));
        }
    }

    #[test]
    fn the_name_of_an_authority_is_read_in_the_old_encoding_too_or_the_file_is_refused() {
        let der = pem(CA).unwrap().remove(0).contents;
        // O nome comum: o tipo do texto, o tamanho e o texto.
        let with_name = |tag: u8, name: &[u8]| {
            let old = [&[0x0c, 14][..], b"Example VPN CA"].concat();
            let new = [&[tag, 14][..], name].concat();
            let mut der = der.clone();
            let at: Vec<usize> = (0..der.len() - old.len()).filter(|i| der[*i..].starts_with(&old)).collect();
            assert!(!at.is_empty());
            at.iter().for_each(|i| der[*i..i + old.len()].copy_from_slice(&new));
            let ca = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", BASE64.encode(&der));
            parse(&file("").replace(CA, &ca), None).map(|import| authorities(&import.profile.openvpn.unwrap()).remove(0).name)
        };
        // T61String, com o acento em Latin-1.
        assert_eq!(with_name(0x14, b"Autoridade S\xe3o").as_deref(), Ok("Autoridade São"));
        let broken = with_name(0x0c, b"Example VPN \xff\xff").err();
        assert_eq!(broken, Some(Refusal::Invalid("Its certificate authority has no name that can be read.".into())));
    }

    #[test]
    fn a_text_is_an_ovpn_file_only_with_an_option_in_its_form() {
        for yes in ["client # office", "--tls-client", "dev tun0", "dev tap", "remote vpn.example.com 443 tcp", "  <ca>", "<connection>"] {
            assert!(recognize(&format!("# notes\n{yes}\n")), "{yes}");
        }
        for no in [
            "client notes\nhello world", "config vpn\nclient x", "remote work policy", "dev team", "<html>", "it's a client",
            "{\"dns_domains\": [\n\"client\"\n]}", "\n[\n\"tls-client\"\n]",
        ] {
            assert!(!recognize(no), "{no}");
        }
    }

    #[test]
    fn routes_become_networks_and_the_ones_outside_the_vpn_are_left_out() {
        let routes = import("route 10.1.2.3 255.0.0.0\nroute 192.0.2.7\nroute 172.16.0.0 255.240.0.0 vpn_gateway 50\nroute 0.0.0.0 0.0.0.0\nroute 198.51.100.0 255.255.255.0 net_gateway");
        assert_eq!(routes.profile.openvpn.unwrap().routes, ["10.0.0.0/8", "192.0.2.7/32", "172.16.0.0/12", "0.0.0.0/0"]);
        // As Redes pela VPN são da pessoa.
        assert_eq!((routes.profile.tunnel_routes, routes.ignored_options), (Vec::<String>::new(), vec!["route".to_string()]));
        // Um gateway que não é o da VPN leva a rede por outro caminho.
        let elsewhere = import("route 192.168.50.0 255.255.255.0 192.168.1.254\nroute 10.0.0.0 255.0.0.0 default");
        assert_eq!((elsewhere.profile.openvpn.unwrap().routes, elsewhere.ignored_options), (vec!["10.0.0.0/8".to_string()], vec!["route".to_string()]));
        for bad in ["route 10.0.0.0 255.0.255.0", "route somewhere", "route"] {
            assert!(matches!(refusal(bad), Refusal::Invalid(reason) if reason.contains("Line 4 has “route”")), "{bad}");
        }
    }

    #[test]
    fn the_name_is_the_friendly_one_or_the_one_of_the_file() {
        let name = |extra: &str, path: Option<&str>| parse(&file(extra), path.map(Path::new)).unwrap_or_else(|e| panic!("{e}")).profile.name;
        assert_eq!(name("setenv FRIENDLY_NAME \"Head Office\"", Some("/tmp/1700000000000.ovpn")), "Head Office");
        assert_eq!(name("", Some("/tmp/head-office.v2.ovpn")), "head-office.v2");
        assert_eq!(name("", None), "");
    }

    #[test]
    fn words_follow_quotes_escapes_and_comments() {
        let split = |line: &str| words(line).map(|w| w.join("|"));
        for (line, expected) in [
            ("  remote\tvpn 1194 # office", "remote|vpn|1194"),
            ("; all of it", ""),
            (r#"up "a b" 'c \ d' e\ f \\g"#, r"up|a b|c \ d|e f|\g"),
            (r#"x "say \"hi\"" it's a#b"#, r#"x|say "hi"|it's|a#b"#),
            (r#"x """#, "x|"),
        ] {
            assert_eq!(split(line).as_deref(), Some(expected), "{line}");
        }
        assert_eq!((split("x \"open"), split("x end\\")), (None, None));
        assert!(openvpn("--tun-mtu 1300").tun_mtu == Some(1300));
    }

    /// O que não parece uma diretiva pode ser o pedaço de uma chave.
    #[test]
    fn a_line_that_is_no_option_is_not_repeated() {
        for line in ["0f1e2d3c4b5a69788796a5b4c3d2e1f0", "abcdef0123456789abcdef0123456789", "MIIEvQIBADANBg", "x\u{1b}[2J"] {
            assert_eq!(refusal(line), Refusal::Invalid("Line 4 is not an OpenVPN option.".into()));
        }
    }

    /// O login solto depois de um `auth-user-pass`, sem o bloco: a senha tem a forma de uma diretiva.
    #[test]
    fn a_word_that_may_be_the_password_is_not_repeated() {
        for (login, line) in [("hunter2", 4), ("\nhunter2", 5), ("user\nhunter2", 5), ("# john\nuser\n\nhunter2", 7)] {
            assert_eq!(refusal(login), Refusal::Unsupported { option: None, line }, "{login}");
        }
        let inline = parse(&file("hunter2").replace("auth-user-pass", "auth-user-pass [inline]"), None).err().unwrap();
        assert_eq!(inline, Refusal::Unsupported { option: None, line: 4 });
        assert_eq!(
            inline.to_string(),
            "Line 4 has a word that VPN Connect does not support. It is not shown because it comes right after “auth-user-pass” and may be the password.",
        );
        // A conhecida, a que tem valor e a que está longe do login aparecem.
        for (option, name, line) in [("comp-lzo", "comp-lzo", 4), ("made-up 1", "made-up", 4), ("nobind\nfloat\nmade-up", "made-up", 6)] {
            assert_eq!(refusal(option), unsupported(name, line), "{option}");
        }
    }
}
