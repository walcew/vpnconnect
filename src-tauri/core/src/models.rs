use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, uniffi::Enum)]
pub enum AuthType {
    Password,
    Saml,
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
}

impl Engine {
    pub fn default_port(self) -> u16 {
        match self {
            Engine::Fortinet => 8443,
            Engine::Checkpoint => 443,
        }
    }

    /// A forma de login de um Profile novo: o Check Point começa pelo IdP.
    pub fn default_auth_type(self) -> AuthType {
        match self {
            Engine::Fortinet => AuthType::Password,
            Engine::Checkpoint => AuthType::Saml,
        }
    }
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
        }
    }
}

impl VpnProfile {
    /// O que o Profile guarda para o Engine e a forma de login, comum à GUI e à CLI: o SAML não tem
    /// `otp_required`, nem o Check Point (o gateway pede o OTP no meio do login), que no SAML também não
    /// tem usuário. Chamada em `ProfileStore::validated`.
    pub fn normalize_for_engine(&mut self) {
        let browser = self.auth_type == AuthType::Saml;
        let checkpoint = self.engine == Engine::Checkpoint;
        self.otp_required &= !browser && !checkpoint;
        if browser && checkpoint {
            self.username = None;
        }
    }

    /// Profile Fortinet com senha que exige OTP a cada conexão; no Check Point o gateway pede o OTP
    /// no meio do login (`waiting-otp`).
    pub fn needs_otp(&self) -> bool {
        self.engine == Engine::Fortinet && self.auth_type == AuthType::Password && self.otp_required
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
    /// O gateway pediu um OTP no meio do login (Check Point por senha); `prompt` é o texto dele.
    WaitingOtp { profile_id: String, prompt: String },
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
        /// Todo o tráfego da máquina passa pela VPN; a janela, a tray e a notificação avisam.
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

/// O aviso de full tunnel na tray e na notificação.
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConnectionStatusPayload {
    pub state: String,
    pub profile_id: Option<String>,
    pub ip: Option<String>,
    pub since: Option<String>,
    pub message: Option<String>,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub dns_domains: Vec<String>,
    #[serde(default)]
    pub full_tunnel: bool,
    /// Em `Connecting`: o Helper reconecta uma Sessão que já esteve no ar.
    #[serde(default)]
    pub resuming: bool,
}

impl From<&ConnectionState> for ConnectionStatusPayload {
    fn from(state: &ConnectionState) -> Self {
        match state {
            ConnectionState::Disconnected => ConnectionStatusPayload {
                state: "Disconnected".into(),
                profile_id: None,
                ip: None,
                since: None,
                message: None,
                ..Default::default()
            },
            ConnectionState::Connecting { profile_id, resuming } => ConnectionStatusPayload {
                state: "Connecting".into(),
                profile_id: Some(profile_id.clone()),
                ip: None,
                since: None,
                message: None,
                resuming: *resuming,
                ..Default::default()
            },
            ConnectionState::WaitingSaml { profile_id, url } => ConnectionStatusPayload {
                state: "WaitingSaml".into(),
                profile_id: Some(profile_id.clone()),
                ip: None,
                since: None,
                message: Some(url.clone()),
                ..Default::default()
            },
            ConnectionState::WaitingPush { profile_id } => ConnectionStatusPayload {
                state: "WaitingPush".into(),
                profile_id: Some(profile_id.clone()),
                ..Default::default()
            },
            ConnectionState::WaitingOtp { profile_id, prompt } => ConnectionStatusPayload {
                state: "WaitingOtp".into(),
                profile_id: Some(profile_id.clone()),
                message: Some(prompt.clone()),
                ..Default::default()
            },
            ConnectionState::Connected {
                profile_id,
                ip,
                since,
                expires_at: _,
                dns_servers,
                dns_domains,
                full_tunnel,
            } => ConnectionStatusPayload {
                state: "Connected".into(),
                profile_id: Some(profile_id.clone()),
                ip: Some(ip.clone()),
                since: Some(since.to_rfc3339()),
                message: None,
                dns_servers: dns_servers.clone(),
                dns_domains: dns_domains.clone(),
                full_tunnel: *full_tunnel,
                ..Default::default()
            },
            ConnectionState::Disconnecting => ConnectionStatusPayload {
                state: "Disconnecting".into(),
                profile_id: None,
                ip: None,
                since: None,
                message: None,
                ..Default::default()
            },
            ConnectionState::Error { message } => ConnectionStatusPayload {
                state: "Error".into(),
                profile_id: None,
                ip: None,
                since: None,
                message: Some(message.clone()),
                ..Default::default()
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogLinePayload {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BandwidthPayload {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_speed: f64,
    pub tx_speed: f64,
    pub timestamp: String,
}

/// Emitido pelo tray para a janela principal pedir o OTP de um Profile.
#[derive(Debug, Clone, Serialize)]
pub struct OtpRequestedPayload {
    pub profile_id: String,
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
