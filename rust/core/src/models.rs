use std::net::Ipv4Addr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, uniffi::Enum)]
pub enum AuthType {
    Password,
    Saml,
    /// Só com o certificado de cliente, no OpenVPN.
    Certificate,
}

impl Default for AuthType {
    fn default() -> Self {
        AuthType::Password
    }
}

/// O protocolo de VPN do Profile (o Engine do Helper). Fixo depois da criação.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, uniffi::Enum)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    /// Também o valor de um Profile gravado antes do campo existir.
    #[default]
    Fortinet,
    Checkpoint,
    /// O Profile vem só de um Arquivo .ovpn (ADR 0011).
    Openvpn,
}

impl Engine {
    pub fn default_port(self) -> u16 {
        match self {
            Engine::Fortinet => 8443,
            Engine::Checkpoint => 443,
            Engine::Openvpn => 1194,
        }
    }

    /// A forma de login de um Profile novo: o Check Point começa pelo IdP.
    pub fn default_auth_type(self) -> AuthType {
        match self {
            Engine::Fortinet | Engine::Openvpn => AuthType::Password,
            Engine::Checkpoint => AuthType::Saml,
        }
    }
}

/// Uma opção de login que o gateway Check Point oferece: o `id`, que o Profile guarda no `realm`, e o nome
/// que a pessoa reconhece.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, uniffi::Record)]
pub struct LoginOption {
    pub id: String,
    pub name: String,
}

/// O que um Profile OpenVPN guarda do Arquivo .ovpn, com os nomes das diretivas. As chaves ficam no cofre.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct OpenVpn {
    /// Na ordem do arquivo. O host e a porta do Profile são os do primeiro.
    pub remotes: Vec<Remote>,
    pub remote_random: bool,
    /// As autoridades certificadoras, em DER e base64.
    pub ca: Vec<String>,
    /// O certificado de cliente e os intermediários dele, em DER e base64; vazio sem ele.
    pub cert: Vec<String>,
    /// O tipo da chave do canal de controle, que está no cofre.
    pub control_key: Option<ControlKey>,
    pub cipher: Option<String>,
    /// As que se oferecem ao gateway; vazio se o arquivo não diz.
    pub data_ciphers: Vec<String>,
    pub data_ciphers_fallback: Option<String>,
    /// O digest dos pacotes.
    pub auth: Option<String>,
    pub static_challenge: Option<StaticChallenge>,
    pub remote_cert_tls: bool,
    pub verify_x509_name: Option<VerifyName>,
    pub tls_version_min: Option<String>,
    pub reneg_sec: Option<u32>,
    pub ping: Option<u32>,
    pub ping_restart: Option<u32>,
    pub explicit_exit_notify: Option<u32>,
    pub tun_mtu: Option<u16>,
    /// Em CIDR IPv4, pela VPN. Aqui a `0.0.0.0/0` vale.
    pub routes: Vec<String>,
    pub route_nopull: bool,
    pub redirect_gateway: bool,
    pub dns_servers: Vec<Ipv4Addr>,
    pub dns_domains: Vec<String>,
    pub compress: Option<Framing>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Remote {
    pub host: String,
    pub port: u16,
    pub proto: Proto,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Udp,
    Tcp,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ControlKey {
    pub kind: ControlKeyKind,
    /// Só do `tls-auth`; sem ela, a chave vale igual nos dois sentidos.
    pub direction: Option<u8>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ControlKeyKind {
    TlsAuth,
    TlsCrypt,
    TlsCryptV2,
}

/// O código que vai junto com a senha: o texto do pedido e se o que se digita aparece.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StaticChallenge {
    pub text: String,
    pub echo: bool,
}

/// O nome que o certificado do gateway tem de ter.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VerifyName {
    pub name: String,
    pub matches: NameMatch,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum NameMatch {
    /// O sujeito inteiro.
    Subject,
    Name,
    NamePrefix,
}

/// O enquadramento de compressão dos pacotes, que vão sempre sem comprimir.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Framing {
    /// O do `comp-lzo no`.
    Lzo,
    Stub,
    StubV2,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VpnProfile {
    pub id: String,
    pub name: String,
    /// Sem o campo no arquivo, vale `fortinet`; o arquivo não é migrado.
    #[serde(default)]
    pub engine: Engine,
    pub host: String,
    pub port: u16,
    pub auth_type: AuthType,
    pub username: Option<String>,
    #[serde(default)]
    pub otp_required: bool,
    pub realm: Option<String>,
    pub trusted_certs: Vec<String>,
    #[serde(default)]
    pub ignore_cert_errors: bool,
    /// Split-DNS domains that should use the VPN's DNS. When set, only these
    /// domains go to the VPN's DNS and everything else keeps the system DNS;
    /// empty keeps the previous behavior (suffixes sent by the gateway, or
    /// global DNS if the gateway sends none).
    #[serde(default)]
    pub dns_match_domains: Vec<String>,
    /// Redes pela VPN, em CIDR IPv4. Preenchido, só elas passam pelo túnel, no lugar das rotas
    /// do gateway (inclusive da default e do full tunnel); vazio mantém as rotas do gateway.
    /// Vazio fica fora do arquivo, para o Profile de antes não ser reescrito.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnel_routes: Vec<String>,
    pub extra_args: Vec<String>,
    /// Só no OpenVPN. Fora do arquivo nos outros Engines, para o Profile de antes não ser reescrito.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openvpn: Option<OpenVpn>,
}

impl Default for VpnProfile {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            engine: Engine::default(),
            host: String::new(),
            port: Engine::default().default_port(),
            auth_type: AuthType::default(),
            username: None,
            otp_required: false,
            realm: None,
            trusted_certs: Vec::new(),
            ignore_cert_errors: false,
            dns_match_domains: Vec::new(),
            tunnel_routes: Vec::new(),
            extra_args: Vec::new(),
            openvpn: None,
        }
    }
}

impl VpnProfile {
    /// O que o Profile guarda para o Engine e a forma de login, comum à GUI e à CLI: só o login por senha
    /// tem `otp_required`, e não o do Check Point (o gateway pede o OTP no meio do login), que no SAML também
    /// não tem usuário. Com certificado, o OpenVPN também não. Chamada em `ProfileStore::validated`.
    pub fn normalize_for_engine(&mut self) {
        let checkpoint = self.engine == Engine::Checkpoint;
        self.otp_required &= self.auth_type == AuthType::Password && !checkpoint;
        if self.auth_type == AuthType::Certificate || (self.auth_type == AuthType::Saml && checkpoint) {
            self.username = None;
        }
    }

    /// Profile com senha que exige OTP a cada conexão, no OpenVPN pelo `static-challenge` do arquivo; no Check Point
    /// o gateway pede o OTP no meio do login (`waiting-otp`).
    pub fn needs_otp(&self) -> bool {
        self.engine != Engine::Checkpoint && self.auth_type == AuthType::Password && self.otp_required
    }

    /// Só num login Fortinet por senha sem OTP o gateway pode responder com um push do FortiToken: é o
    /// critério da dica de olhar o telefone.
    pub fn may_push(&self) -> bool {
        self.engine == Engine::Fortinet && self.auth_type == AuthType::Password && !self.otp_required
    }

    /// O OTP que vale para este Profile: sem espaços nas pontas, e só se ele exigir OTP
    /// e o código não for vazio. Único ponto de normalização do OTP no app.
    pub fn otp_to_send<'a>(&self, otp: Option<&'a str>) -> Option<&'a str> {
        otp.map(str::trim).filter(|o| self.needs_otp() && !o.is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ConnectionState {
    Disconnected,
    /// `resuming`: o Helper reabre o túnel de uma Sessão que já esteve no ar (Reconexão automática).
    Connecting {
        profile_id: String,
        #[serde(default)]
        resuming: bool,
    },
    WaitingSaml { profile_id: String, url: String },
    /// Push do FortiToken enviado, aguardando aprovação no celular.
    WaitingPush { profile_id: String },
    /// O gateway pediu um OTP no meio do login (Check Point por senha, OpenVPN); `prompt` é o texto dele, e com
    /// `hidden` o código não aparece enquanto se digita.
    WaitingOtp {
        profile_id: String,
        prompt: String,
        #[serde(default)]
        hidden: bool,
    },
    Connected {
        profile_id: String,
        ip: String,
        since: DateTime<Utc>,
        /// Quando a autenticação expira no gateway; `None` se ele não informa.
        #[serde(default)]
        expires_at: Option<DateTime<Utc>>,
        /// DNS servers applied by the app on connect.
        dns_servers: Vec<String>,
        /// Domains that use this DNS; empty = the VPN's DNS is the global resolver.
        dns_domains: Vec<String>,
        /// Todo o tráfego da máquina passa pela VPN; a janela, a barra de menus e a notificação avisam.
        full_tunnel: bool,
    },
    Disconnecting,
    Error { message: String },
}

/// O endereço de login vem do gateway: só http(s) é aberto, nunca um caminho ou outro esquema.
pub fn is_web_url(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://")
}

/// O endereço com os caracteres que uma URL não aceita codificados, e o que já veio codificado intacto.
pub fn encode_invalid(url: &str) -> String {
    let bytes = url.as_bytes();
    let mut out = String::with_capacity(url.len());
    for (i, &b) in bytes.iter().enumerate() {
        let valid = match b {
            b'%' => bytes.get(i + 1..i + 3).is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit)),
            _ => b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&b),
        };
        if valid {
            out.push(b.into());
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// O aviso de full tunnel na barra de menus e na notificação.
pub const FULL_TUNNEL_NOTICE: &str = "Full tunnel: all traffic goes through the VPN";

impl ConnectionState {
    /// O Profile da Sessão ou do login em curso.
    pub fn profile_id(&self) -> Option<&str> {
        match self {
            Self::Connecting { profile_id, .. }
            | Self::WaitingSaml { profile_id, .. }
            | Self::WaitingPush { profile_id }
            | Self::WaitingOtp { profile_id, .. }
            | Self::Connected { profile_id, .. } => Some(profile_id),
            Self::Disconnected | Self::Disconnecting | Self::Error { .. } => None,
        }
    }

    pub fn is_full_tunnel(&self) -> bool {
        matches!(self, ConnectionState::Connected { full_tunnel: true, .. })
    }
}

impl Default for ConnectionState {
    fn default() -> Self {
        ConnectionState::Disconnected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_needs_otp() {
        let profile = |auth_type, otp_required| VpnProfile {
            auth_type,
            otp_required,
            ..VpnProfile::default()
        };
        assert!(profile(AuthType::Password, true).needs_otp());
        assert!(!profile(AuthType::Password, false).needs_otp());
        assert!(!profile(AuthType::Saml, true).needs_otp());
        assert!(!profile(AuthType::Saml, false).needs_otp());
        let checkpoint = VpnProfile { engine: Engine::Checkpoint, ..profile(AuthType::Password, true) };
        assert!(!checkpoint.needs_otp());
    }

    #[test]
    fn test_normalize_for_engine() {
        let checkpoint = |auth_type| VpnProfile {
            engine: Engine::Checkpoint,
            auth_type,
            username: Some("alice".into()),
            otp_required: true,
            ..VpnProfile::default()
        };
        // O Check Point por senha guarda o usuário; nenhum guarda `otp_required`.
        let mut password = checkpoint(AuthType::Password);
        password.normalize_for_engine();
        assert_eq!((password.auth_type, password.username.as_deref(), password.otp_required), (AuthType::Password, Some("alice"), false));
        let mut saml = checkpoint(AuthType::Saml);
        saml.normalize_for_engine();
        assert_eq!((saml.auth_type, saml.username, saml.otp_required), (AuthType::Saml, None, false));

        // Nenhum login no navegador tem OTP; no Fortinet o usuário fica, para a volta à senha.
        let mut browser = VpnProfile { auth_type: AuthType::Saml, username: Some("alice".into()), otp_required: true, ..VpnProfile::default() };
        browser.normalize_for_engine();
        assert_eq!((browser.auth_type, browser.username.as_deref(), browser.otp_required), (AuthType::Saml, Some("alice"), false));

        // O Fortinet por senha fica como está.
        let mut fortinet = VpnProfile { username: Some("alice".into()), otp_required: true, ..VpnProfile::default() };
        fortinet.normalize_for_engine();
        assert_eq!((fortinet.auth_type, fortinet.username.as_deref(), fortinet.otp_required), (AuthType::Password, Some("alice"), true));
    }

    #[test]
    fn test_otp_to_send() {
        let profile = |otp_required| VpnProfile { otp_required, ..VpnProfile::default() };
        assert_eq!(profile(true).otp_to_send(Some(" 123456 ")), Some("123456"));
        for blank in [None, Some(""), Some("   ")] {
            assert_eq!(profile(true).otp_to_send(blank), None);
        }
        // Sem otp_required um código sobrando não vale.
        assert_eq!(profile(false).otp_to_send(Some("123456")), None);
    }
}
