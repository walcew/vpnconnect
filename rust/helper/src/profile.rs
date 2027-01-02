//! O Profile como chega no `connect`, comum a todos os Engines.

use std::fmt;
use std::net::Ipv4Addr;

use serde::de::IgnoredAny;
use serde::Deserialize;

use crate::net::Route;

/// Métodos de autenticação que o Helper já fala.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Auth {
    Password,
    /// Navegador externo; sem username nem senha.
    Saml,
    /// OpenVPN: só o certificado, sem username nem senha.
    Certificate,
}

/// O Engine do Profile; sem o campo, Fortinet (Profiles de antes do Check Point).
#[derive(Debug, Clone, Copy, Default, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EngineKind {
    #[default]
    Fortinet,
    Checkpoint,
    Openvpn,
}

/// O que o Arquivo .ovpn define, só no Engine OpenVPN. Os certificados vêm em DER, em base64.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct OpenVpn {
    /// Tentados nesta ordem ou, com `remote_random`, numa sorteada.
    pub remotes: Vec<Remote>,
    pub remote_random: bool,
    pub ca: Vec<String>,
    /// O certificado do cliente e os intermediários dele; vazio no login só por senha.
    pub cert: Vec<String>,
    /// A proteção do canal de controle; a chave vai no corpo do `connect`.
    pub control_key: Option<ControlKey>,
    pub cipher: Option<String>,
    /// As que o gateway pode escolher; vazia, valem as do protocolo e a de reserva.
    pub data_ciphers: Vec<String>,
    /// A de um gateway que não negocia.
    pub data_ciphers_fallback: Option<String>,
    /// O digest do `tls-auth` e dos pacotes em CBC; sem ele, vale o SHA-1.
    pub auth: Option<String>,
    pub static_challenge: Option<IgnoredAny>,
    /// O certificado do gateway precisa dizer que é de servidor.
    pub remote_cert_tls: bool,
    pub verify_x509_name: Option<VerifyName>,
    pub tls_version_min: Option<String>,
    /// Em segundos; valem se o gateway não mandar os dele.
    pub ping: Option<u32>,
    pub ping_restart: Option<u32>,
    /// De quanto em quanto tempo renovar as chaves; 0 deixa só com o gateway.
    pub reneg_sec: Option<u32>,
    /// Quantos avisos de saída mandar por UDP; 0 não avisa.
    pub explicit_exit_notify: Option<u32>,
    pub tun_mtu: Option<u32>,
    /// Em CIDR IPv4, pela VPN; a `0.0.0.0/0` vale.
    pub routes: Vec<String>,
    /// Ignora as rotas e o DNS que o gateway manda.
    pub route_nopull: bool,
    pub redirect_gateway: bool,
    pub dns_servers: Vec<Ipv4Addr>,
    pub dns_domains: Vec<String>,
    /// Vale se o gateway não mandar o dele.
    pub compress: Option<Framing>,
}

/// O enquadramento de compressão dos pacotes, que vão sempre sem comprimir.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Framing {
    /// O do `comp-lzo no`.
    Lzo,
    /// O do `compress` sem valor.
    Stub,
    StubV2,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Remote {
    pub host: String,
    pub port: u16,
    pub proto: Proto,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Udp,
    Tcp,
}

/// Como o app e a CLI escrevem um gateway: `vpn.example.com:1194/udp`.
impl fmt::Display for Remote {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let proto = match self.proto {
            Proto::Udp => "udp",
            Proto::Tcp => "tcp",
        };
        write!(f, "{}:{}/{}", self.host, self.port, proto)
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ControlKey {
    /// `tls-auth`, `tls-crypt` ou `tls-crypt-v2`.
    pub kind: String,
    /// Só do `tls-auth`; sem ela, a chave vale igual nos dois sentidos.
    #[serde(default)]
    pub direction: Option<u8>,
}

/// O nome que o certificado do gateway tem de ter (`verify-x509-name`).
#[derive(Debug, Clone, Deserialize)]
pub struct VerifyName {
    pub name: String,
    pub matches: NameMatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NameMatch {
    /// O sujeito inteiro.
    Subject,
    Name,
    NamePrefix,
}

/// Só o que o Helper usa; o resto é ignorado.
#[derive(Debug, Clone, Deserialize)]
pub struct Profile {
    pub id: String,
    #[serde(default)]
    pub engine: EngineKind,
    pub host: String,
    pub port: u16,
    pub auth: Auth,
    /// Vazio no SAML e no login só por certificado.
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub trusted_certs: Vec<String>,
    /// Auto-trust: aceita qualquer certificado, só deste host.
    #[serde(default)]
    pub ignore_cert_errors: bool,
    /// Split DNS do Profile: se houver, só estes domínios usam o DNS da VPN, no lugar
    /// dos sufixos do gateway. Vazio mantém os sufixos do gateway.
    #[serde(default)]
    pub dns_match_domains: Vec<String>,
    /// Redes pela VPN, em CIDR IPv4: se houver, substituem as rotas do gateway, inclusive a
    /// default e o full tunnel. Vazio mantém as rotas do gateway. Validadas no `connect`.
    #[serde(default)]
    pub tunnel_routes: Vec<String>,
    /// `tunnel_routes` já lidas, preenchidas pelo `Session::connect`; nunca vêm do JSON.
    #[serde(skip)]
    pub tunnel_networks: Vec<Route>,
    /// DNS do sistema lido pela GUI antes de conectar (vazio com o fallback desligado ou
    /// sem DNS no sistema). Só valem, com os do Google, se o gateway não mandar servidor.
    #[serde(default)]
    pub dns_fallback_servers: Vec<Ipv4Addr>,
    /// Fortinet: realm do login; ausente ou vazio, o login por senha manda `realm=` vazio e o
    /// SAML omite o parâmetro da URL. Check Point: id da opção de login; ausente ou vazio usa a única opção
    /// do gateway para o método do Profile e, com várias, o `connect` termina com a lista delas.
    #[serde(default)]
    pub realm: Option<String>,
    #[serde(default)]
    pub openvpn: Option<OpenVpn>,
}
