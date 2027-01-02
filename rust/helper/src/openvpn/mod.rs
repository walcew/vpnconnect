//! Engine OpenVPN por UDP e TCP: o canal de controle em `control`, com a proteção de `wrap` e o TLS de `tls` dentro
//! dele, a troca das chaves, a configuração de `push` e os pacotes de `data`. Login e túnel são a mesma conexão. O
//! protocolo está em `docs/openvpn-protocol.md`.

mod control;
mod data;
pub(crate) mod keys;
mod link;
mod push;
#[cfg(test)]
mod tests;
mod tls;
mod wrap;

use std::collections::VecDeque;
use std::future::Future;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use data_encoding::BASE64;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::{ClientConfig, ClientConnection};
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;

use crate::engine::{self, ask_otp, clean, Credentials, Hopeless, LoginError, Tuning, Tunnel, TunnelError, Waiting, OTP_TIMEOUT};
use crate::net::{Packets, TunnelConfig};
use crate::profile::{self, Auth, Profile, Proto, Remote};
use crate::validation::is_valid_hostname;
use crate::LogFn;
use control::Control;
use data::{Cipher, DataChannel, CIPHERS, DEFAULT_CIPHER_COUNT};
use keys::{KeyMaterial, KeySource};
use link::Link;
use push::Settings;
use wrap::{ControlKey, Wrap};

/// Prazo da conexão e do TLS com cada endereço de gateway.
const STEP_TIMEOUT: Duration = Duration::from_secs(15);
/// Prazo entre mandar as credenciais e receber a configuração: o gateway pode consultar outro servidor
/// antes de responder. É o prazo de negociação padrão do protocolo.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(60);
/// O gateway só responde ao pedido de configuração depois de aceitar o login, e o cliente o repete. O que consulta outro
/// servidor ignora os de antes da resposta dele: o intervalo é o que o login ainda espera depois dela.
const PUSH_REQUEST_INTERVAL: Duration = Duration::from_secs(1);
/// Por quanto tempo a chave que sai ainda vale depois que a renovação começa; o padrão do protocolo.
const TRANSITION: Duration = Duration::from_secs(3600);
/// Com o mesmo prazo nos dois lados, quem pede as chaves novas é o gateway.
const RENEW_MARGIN: Duration = Duration::from_secs(1);
/// Depois de quantos pacotes uma chave se renova antes do prazo: bem longe do fim dos números e, com os maiores pacotes,
/// abaixo dos 2^36 blocos em que o AES-GCM ainda tem folga.
const MAX_PACKETS: u32 = 1 << 29;
/// Quantas vezes essa conta a chave anterior pode somar à espera de o gateway usar a nova: até 2^31, a metade dos números.
/// Com os maiores pacotes, isso passa dos 2^36 blocos. Vale a pena: a vantagem de quem ataca a cifra passa dos 2^-57
/// desse limite a uns 2^-54, e sem a folga o tráfego se perderia com uma chave que o gateway ainda não aceita.
const OLD_KEY_SLACK: u32 = 4;
/// Quantos códigos seguidos o gateway pode pedir num login.
const MAX_CHALLENGES: usize = 5;
/// Teto da configuração somada de todas as partes, para um gateway não crescer a memória sem limite.
const MAX_PUSH: usize = 256 * 1024;
/// O maior pacote cifrado que cabe inteiro na rede física. Por UDP, conta-se com os 1492 do PPPoE, onde ele sairia em
/// dois fragmentos, e saem os cabeçalhos do IP e do UDP. Por TCP, que se ajusta sozinho à rede, são 1500, e saem o IP,
/// o TCP com as opções e o tamanho que o protocolo põe antes de cada pacote.
const MAX_PACKET_UDP: u16 = 1492 - 20 - 8;
const MAX_PACKET_TCP: u16 = 1500 - 20 - 32 - 2;
/// O conteúdo de um pacote de sondagem, que não é um pacote IP.
const PING: [u8; 16] = [0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48];
/// O aviso de saída pelo canal de dados: a marca dos avisos do protocolo e o tipo 6.
const EXIT: [u8; 17] = [0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81, 0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c, 6];
/// O `IV_PROTO` que o Engine anuncia: dados com o id do par (bit 1), chaves pelo exportador do TLS (bit 3) e aviso de
/// saída pelo canal de controle (bit 7).
const PROTOCOL_FLAGS: u32 = 1 << 1 | 1 << 3 | 1 << 7;
/// As duas cifras que o `IV_NCP=2` promete. São também a lista padrão de um gateway 2.4.
const NCP_CIPHERS: [&str; 2] = ["AES-256-GCM", "AES-128-GCM"];
/// O intervalo de sondagem que conta depois de uma troca de rede se ninguém diz outro; o costume do protocolo.
const DEFAULT_PING: u32 = 10;
/// Prazo do aviso de saída quando quem encerra é o Engine; no `disconnect`, o prazo é da sessão.
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(1);
/// O `AUTH_FAILED` que não é do login: o gateway não fala nenhuma das cifras oferecidas.
const CIPHERS_REFUSED: &[u8] = b"AUTH_FAILED,Data channel cipher negotiation failed";

/// O Engine OpenVPN de um `connect`. O login deixa a conexão pronta em `established`, e o `open_tunnel` a leva.
pub struct OpenVpn {
    file: profile::OpenVpn,
    auth: Auth,
    username: String,
    /// As cifras oferecidas ao gateway: as do arquivo que o Engine fala.
    ciphers: Vec<&'static Cipher>,
    /// O HMAC dos pacotes em CBC e do `tls-auth`.
    digest: hmac::Algorithm,
    tls: Arc<ClientConfig>,
    control_key: Option<ControlKey>,
    step_timeout: Duration,
    login_timeout: Duration,
    otp_timeout: Duration,
    max_packets: u32,
    roams: bool,
    addresses: Option<&'static [SocketAddr]>,
    established: Mutex<Option<Established>>,
    /// Com que reabrir o túnel que caiu, no lugar da senha; None pede um login à sessão.
    reopens_with: Arc<Mutex<Option<Login>>>,
    /// Por onde a conexão seguinte começa, em relação ao gateway e ao endereço da anterior; None segue a ordem do arquivo.
    starts_at: Arc<Mutex<Option<(Remote, SocketAddr, First)>>>,
    /// A senha já saiu neste login, para algum gateway.
    password_out: AtomicBool,
    /// O túnel anterior caiu sem resposta de um gateway que pode estar com outra cifra (`other_cipher`).
    doubted: Arc<AtomicBool>,
    log: LogFn,
}

/// O gateway por onde a conexão seguinte começa: o mesmo ou o que vem depois dele no arquivo.
#[derive(Clone, Copy, PartialEq)]
enum First {
    Same,
    Next,
}

/// O que a mensagem de chaves leva para o gateway conferir; vazio no login só por certificado.
#[derive(Clone, Default)]
struct Login {
    username: String,
    password: String,
    /// O login da Sessão levou um código, e outro pede um novo, ainda que aqui vá um token.
    took_code: bool,
    /// A senha é o token do gateway.
    is_token: bool,
}

impl Login {
    /// A senha leva um código de uso único, que não pode ir a mais nenhum gateway.
    fn with_code(&self) -> bool {
        self.took_code && !self.is_token
    }

    /// Guarda o token que o gateway manda para valer no lugar da senha enquanto a Sessão durar.
    fn take_token<'a>(&mut self, options: impl Iterator<Item = &'a str> + Clone) {
        let value = |name| options.clone().filter_map(|o| o.split_once(' ')).filter(|(n, _)| *n == name).last().map(|(_, value)| value.trim());
        let user = value("auth-token-user").and_then(|user| BASE64.decode(user.as_bytes()).ok()).and_then(|user| String::from_utf8(user).ok());
        if let Some(token) = value("auth-token").filter(|token| !token.is_empty()) {
            self.username = user.unwrap_or_else(|| std::mem::take(&mut self.username));
            // Sem um usuário, o login é só por certificado, e o token não tem onde entrar.
            if !self.username.is_empty() {
                (self.password, self.is_token) = (token.into(), true);
            }
        }
    }
}

/// O pedido de um código no meio do login (CRV1).
struct Challenge {
    prompt: String,
    hidden: bool,
    /// Como o gateway reconhece a resposta, na conexão seguinte.
    state_id: String,
    username: String,
}

impl Challenge {
    /// Lê o que vem depois de `CRV1:`. O erro é do login, e sem o texto, que traz o `state_id`.
    fn parse(text: &str) -> Result<Self, LoginError> {
        let fields: Vec<_> = text.splitn(4, ':').collect();
        let &[flags, state_id, username, prompt] = &fields[..] else { return Err(Self::malformed()) };
        let username = BASE64.decode(username.as_bytes()).ok().and_then(|u| String::from_utf8(u).ok()).ok_or_else(Self::malformed)?;
        if state_id.is_empty() || [state_id, &username].iter().any(|t| t.contains(char::is_control)) {
            return Err(Self::malformed());
        }
        let has = |flag| flags.split(',').any(|f| f == flag);
        if !has("R") {
            // Sem resposta a dar, é só o aviso de por que o login não foi aceito.
            return Err(refused(prompt));
        }
        Ok(Self { prompt: prompt.into(), hidden: !has("E"), state_id: state_id.into(), username })
    }

    fn malformed() -> LoginError {
        LoginError::NeedsOtp("The gateway asked for a code in a way that could not be understood".into())
    }

    fn answer(self, code: &str) -> Login {
        let password = format!("CRV1::{}::{}", self.state_id, code);
        Login { username: self.username, password, took_code: true, is_token: false }
    }
}

/// Por que a conexão com um gateway não deu certo.
enum Failure {
    /// Rede ou prazo: outro gateway ainda pode responder.
    Network(String),
    /// O login acaba aqui, sem mais nenhum gateway.
    Login(LoginError),
    /// A senha foi aceita, e o gateway pede um código, a mandar a ele numa conexão nova.
    Challenge(Challenge),
    /// O gateway não quer este cliente de volta (`HALT`).
    Halt(String),
}

impl From<LoginError> for Failure {
    fn from(error: LoginError) -> Self {
        Self::Login(error)
    }
}

impl Failure {
    /// Uma resposta do gateway que não serve.
    fn end(reason: impl Into<String>) -> Self {
        Self::Login(LoginError::Failed(reason.into()))
    }

    fn reason(self) -> String {
        match self {
            Self::Network(reason) | Self::Halt(reason) => reason,
            Self::Login(error) => error.reason(),
            Self::Challenge(_) => "The gateway asked for a code".into(),
        }
    }
}

impl OpenVpn {
    /// De `credentials`, aqui só contam as chaves.
    pub fn new(profile: &Profile, credentials: &Credentials, log: LogFn, tuning: Tuning) -> Result<Self, String> {
        let file = profile.openvpn.clone().ok_or("The Profile has no OpenVPN settings")?;
        let username = profile.username.trim().to_string();
        match profile.auth {
            Auth::Password if username.is_empty() => return Err("An OpenVPN password Profile needs a user name".into()),
            Auth::Certificate if file.cert.is_empty() => return Err("The Profile has no certificate to log in with".into()),
            Auth::Saml => return Err("The OpenVPN Engine has no browser login".into()),
            _ => {}
        }
        if file.remotes.is_empty() {
            return Err("The Profile has no gateway".into());
        }
        if let Some(remote) = file.remotes.iter().find(|r| !is_valid_hostname(&r.host)) {
            return Err(format!("Invalid host: {}", remote.host));
        }
        // O importador já confere estes; num Profile mudado por fora, o erro vem antes de a senha sair.
        for route in &file.routes {
            push::file_route(route)?;
        }
        if let Some(domain) = file.dns_domains.iter().find(|d| !is_valid_hostname(d)) {
            return Err(format!("Invalid DNS domain: {}", domain));
        }
        let ciphers: Vec<_> = if file.data_ciphers.is_empty() {
            // Sem a lista, valem as do protocolo e a do arquivo, que já foi a única.
            let (defaults, others) = CIPHERS.split_at(DEFAULT_CIPHER_COUNT);
            defaults.iter().chain(others.iter().filter(|c| fallback(&file).is_some_and(|name| c.is_called(name)))).collect()
        } else {
            CIPHERS.iter().filter(|c| file.data_ciphers.iter().any(|name| c.is_called(name))).collect()
        };
        if ciphers.is_empty() {
            return Err(format!("None of the Profile's ciphers is supported: {}", file.data_ciphers.join(", ")));
        }
        let digest = wrap::digest(file.auth.as_deref())?;
        let control_key = file.control_key.as_ref().map(|k| ControlKey::new(k, digest, credentials.control_key.as_deref())).transpose()?;
        let tls = tls::config(&file, credentials.private_key.as_deref())?;
        Ok(Self {
            tls,
            control_key,
            auth: profile.auth,
            username,
            ciphers,
            digest,
            step_timeout: tuning.login_timeout.unwrap_or(STEP_TIMEOUT),
            login_timeout: tuning.login_timeout.unwrap_or(LOGIN_TIMEOUT),
            otp_timeout: tuning.login_timeout.unwrap_or(OTP_TIMEOUT),
            max_packets: tuning.max_packets.unwrap_or(MAX_PACKETS),
            established: Mutex::new(None),
            roams: tuning.roams,
            addresses: tuning.addresses,
            reopens_with: Arc::default(),
            starts_at: Arc::default(),
            password_out: AtomicBool::default(),
            doubted: Arc::default(),
            log,
            file,
        })
    }

    /// O motivo de um login que acabou sem nenhuma resposta: com a chave do canal de controle errada, o gateway
    /// não diz nada.
    fn suspect_key(&self, failure: Failure) -> Failure {
        match (&self.file.control_key, failure) {
            (Some(key), Failure::Network(reason)) => {
                let what = if key.kind == "tls-auth" { "tls-auth key, its key-direction or the auth digest" } else { &format!("{} key", key.kind) };
                Failure::Network(format!("{}: the {} in the .ovpn file may be wrong", reason, what))
            }
            (_, failure) => failure,
        }
    }

    /// A cifra da nossa linha de opções, a que um gateway 2.4 pode passar sem avisar.
    fn line_cipher(&self) -> &'static Cipher {
        fallback(&self.file).and_then(|name| data::cipher(name)).unwrap_or(self.ciphers[0])
    }

    /// A linha de opções, que o gateway compara com a dele e de que só registra as diferenças.
    fn options(&self, cipher: &Cipher, proto: Proto) -> String {
        format!(
            "V4,dev-type tun,tun-mtu 1500,proto {}{},cipher {},auth {},keysize {},key-method 2,tls-client",
            match proto {
                Proto::Udp => "UDPv4",
                Proto::Tcp => "TCPv4_CLIENT",
            },
            // Assim a linha anuncia qualquer enquadramento de compressão, e não só o deste nome.
            if self.file.compress.is_some() { ",comp-lzo" } else { "" },
            cipher.name,
            if cipher.is_cbc() { self.file.auth.as_deref().unwrap_or("SHA1") } else { "[null-digest]" },
            cipher.key_bits
        )
    }

    /// O primeiro login, com o código do `static-challenge` se o arquivo o pede.
    fn first_login(&self, credentials: &Credentials) -> Result<Login, LoginError> {
        if self.auth != Auth::Password {
            return Ok(Login::default());
        }
        let username = self.username.clone();
        if self.file.static_challenge.is_none() {
            return Ok(Login { username, password: credentials.password.clone(), ..Login::default() });
        }
        let code = credentials.otp.as_deref().map(str::trim).filter(|code| !code.is_empty());
        let code = code.ok_or_else(|| LoginError::NeedsOtp("This gateway asks for a code along with the password, and none was given".into()))?;
        let password = format!("SCRV1:{}:{}", BASE64.encode(credentials.password.as_bytes()), BASE64.encode(code.as_bytes()));
        Ok(Login { username, password, took_code: true, is_token: false })
    }

    /// Tenta os gateways do arquivo, um a um, até um aceitar o login. Sem `waiting`, um que peça um código encerra a tentativa.
    async fn connect(&self, login: &Login, waiting: Option<&(dyn Fn(Waiting) + Sync)>) -> Result<Established, LoginError> {
        let mut remotes = self.file.remotes.clone();
        if self.file.remote_random {
            shuffle(&mut remotes)?;
        }
        if let Some((last, _, first)) = &*self.starts_at.lock().unwrap() {
            if let Some(at) = remotes.iter().position(|r| r == last) {
                remotes.rotate_left(at + usize::from(*first == First::Next));
            }
        }
        let mut failures = Vec::new();
        for remote in &remotes {
            (self.log)(format!("trying the gateway {}", remote));
            match self.try_gateway(remote, login, waiting).await {
                Ok(established) => return Ok(established),
                Err(Failure::Login(error)) => return Err(error),
                Err(Failure::Halt(reason)) => return Err(LoginError::Unwanted(reason)),
                Err(Failure::Challenge(_)) => return Err(LoginError::NeedsOtp("The gateway kept asking for another code".into())),
                Err(Failure::Network(reason)) => {
                    (self.log)(format!("gateway {}: {}", remote, reason));
                    failures.push((remote, reason));
                }
            }
        }
        Err(LoginError::Failed(match failures.as_mut_slice() {
            [(_, reason)] => std::mem::take(reason),
            all => {
                let all: Vec<_> = all.iter().map(|(remote, reason)| format!("{}: {}", remote, reason)).collect();
                format!("Could not connect to any gateway. {}", all.join("; "))
            }
        }))
    }

    /// Outra conexão depois da queda, sem a senha: com o token do gateway ou só com o certificado.
    async fn reopen(&self) -> Result<Established, TunnelError> {
        let login = self.reopens_with.lock().unwrap().clone();
        let login = login.ok_or_else(|| TunnelError::Refused("The gateway gave no token to reopen the tunnel with".into()))?;
        self.connect(&login, None).await.map_err(|error| match error {
            LoginError::Failed(reason) | LoginError::Spent(reason) => TunnelError::Failed(reason),
            LoginError::Unwanted(reason) => TunnelError::Unwanted(reason),
            // O token não é a senha: a recusa dele não conta contra a conta da pessoa, e o login em silêncio ainda pode servir.
            // Sem resposta, ele também não se repete: o 2.4 o entrega como senha a quem confere o login.
            error => TunnelError::Refused(error.reason()),
        })
    }

    /// Tenta cada endereço do gateway, cada um com o seu prazo.
    async fn try_gateway(&self, remote: &Remote, login: &Login, waiting: Option<&(dyn Fn(Waiting) + Sync)>) -> Result<Established, Failure> {
        let resolved = async {
            match self.addresses {
                Some(addresses) => Ok(addresses.to_vec()),
                None => link::resolve(remote).await.map_err(Failure::Network),
            }
        };
        let mut addresses = within(Instant::now() + self.step_timeout, resolved).await?;
        if let Some((last, address, First::Same)) = &*self.starts_at.lock().unwrap() {
            // Atrás de um nome só pode haver vários gateways. Se ele já não traz este, fica a ordem do sistema.
            addresses.sort_by_key(|a| remote != last || a != address);
        }
        let (last, others) = addresses.split_last().expect("resolve returns at least one address");
        for address in others {
            match self.log_in(remote, *address, login, waiting).await {
                Err(Failure::Network(reason)) => (self.log)(format!("address {}: {}", address, reason)),
                done => return done,
            }
        }
        self.log_in(remote, *last, login, waiting).await
    }

    /// Conecta a um endereço e responde aos códigos que ele pedir, cada um numa conexão nova com ele mesmo.
    async fn log_in(&self, remote: &Remote, address: SocketAddr, login: &Login, waiting: Option<&(dyn Fn(Waiting) + Sync)>) -> Result<Established, Failure> {
        let mut attempt = self.establish(remote, address, login).await;
        for _ in 0..MAX_CHALLENGES {
            let Err(Failure::Challenge(challenge)) = attempt else { return attempt };
            let Some(waiting) = waiting else { return Err(LoginError::NeedsOtp("The gateway asked for a code".into()).into()) };
            let code = ask_otp(&challenge.prompt, challenge.hidden, self.otp_timeout, waiting).await?;
            attempt = self.establish(remote, address, &challenge.answer(&code)).await.map_err(|failure| match failure {
                // Nenhum outro gateway conhece este pedido.
                Failure::Network(reason) => Failure::end(format!("{}: the code could not be sent", reason)),
                failure => failure,
            });
        }
        attempt
    }

    /// Uma conexão inteira: da abertura da sessão à configuração.
    async fn establish(&self, remote: &Remote, address: SocketAddr, login: &Login) -> Result<Established, Failure> {
        let deadline = Instant::now() + self.step_timeout;
        let mut channel = within(deadline, Channel::open(remote, address, self.tls.clone(), self.control_key.clone())).await?;
        let started = within(deadline, channel.start()).await;
        // Por UDP, um erro antes do prazo é o de uma porta em que não há ninguém: a chave não tem culpa.
        let closed_port = remote.proto == Proto::Udp && Instant::now() < deadline;
        started.map_err(|e| if closed_port { e } else { self.suspect_key(e) })?;
        within(deadline, channel.handshake()).await.map_err(|failure| match failure {
            // O openvpn que recusa o certificado do cliente por UDP se cala, sem confirmar o pacote que o levou.
            Failure::Network(reason)
                if remote.proto == Proto::Udp && channel.key.tls.peer_certificates().is_some() && !self.file.cert.is_empty() =>
            {
                Failure::Network(format!("{}: it may have refused the certificate in the .ovpn file", reason))
            }
            failure => failure,
        })?;
        let negotiated = async {
            self.negotiate(&mut channel, login).await.map_err(|failure| match failure {
                // A senha já saiu: a conexão que cai aqui pode ser a recusa dela, e outro gateway a contaria de novo.
                Failure::Network(reason) if self.auth == Auth::Password => {
                    let reason = format!("{}: the gateway may have refused the login", reason);
                    Failure::Login(if channel.link.hung_up() { LoginError::MaybeRefused(reason) } else { LoginError::Failed(reason) })
                }
                failure => failure,
            })
        };
        let negotiated = within(Instant::now() + self.login_timeout, negotiated).await.map_err(|failure| match failure {
            // O gateway que se cala pode ter gastado o código.
            Failure::Network(reason) if login.with_code() => Failure::end(format!("{}: connect again with a new code", reason)),
            failure => failure,
        })?;
        let (settings, renewal, other_cipher) = negotiated;
        Ok(Established { remote: remote.clone(), address, channel, settings, renewal, other_cipher, first: None, roams: self.roams, log: self.log.clone() })
    }

    /// Troca as chaves, com as credenciais, e espera a configuração. Devolve também a dúvida sobre a cifra (`other_cipher`).
    async fn negotiate(&self, channel: &mut Channel, login: &Login) -> Result<(Settings, Renewal, Option<String>), Failure> {
        let ours = key_source()?;
        let proto = channel.link.proto();
        let message = key_message(&ours, &self.options(self.line_cipher(), proto), login, &peer_info(&self.ciphers))?;
        self.password_out.store(true, Ordering::Relaxed);
        channel.say(&message).await.map_err(Failure::Network)?;
        let message = loop {
            match channel.key.messages.pop_front() {
                Some(message) => break message,
                None => channel.receive().await.map(drop)?,
            }
        };
        check_refusal(&message)?;
        let theirs = server_source(&message).ok_or_else(|| Failure::end("Invalid key message from the gateway"))?;
        let gateway_cipher = server_cipher(&message);
        let options = self.request_settings(channel, gateway_cipher.as_deref()).await?;
        let mut settings = Settings::new(channel.link.gateway(), &options, &self.file, &self.log).map_err(Failure::end)?;

        let announced = self.line_cipher();
        // Mesmo fora da lista, a de reserva vale também se o gateway a escolher.
        let reserve = fallback(&self.file).and_then(|name| data::cipher(name));
        // Quem negocia manda a cifra a um cliente com o `IV_NCP=2`; quem não manda usa a da linha de opções dele. Sem o
        // `IV_NCP=2`, essa linha não basta: um 2.4 pode ter passado à cifra da nossa sem avisar.
        let picked = settings.cipher.as_ref().or(gateway_cipher.as_ref().filter(|_| offers_both_gcm(&self.ciphers)));
        let cipher = match picked {
            Some(name) => self.ciphers.iter().copied().chain(reserve).find(|c| c.is_called(name)).ok_or_else(|| {
                let problem = if data::cipher(name).is_some() { "not one of the Profile's" } else { "weak or not supported" };
                Failure::end(format!("The gateway picked the cipher {}, which is {}", clean(name), problem))
            })?,
            None => {
                if let (Some(name), None) = (fallback(&self.file), reserve) {
                    return Err(Failure::end(format!("The cipher {} is not supported", clean(name))));
                }
                // A da nossa linha, que é a de reserva se houver uma, salvo se a dele também foi oferecida e um 2.4 com a
                // lista padrão não trocaria de uma para a outra.
                let own = self.ciphers.iter().copied().find(|c| gateway_cipher.as_ref().is_some_and(|name| c.is_called(name)));
                own.filter(|_| !NCP_CIPHERS.contains(&announced.name)).unwrap_or(announced)
            }
        };
        // Quem não disse a cifra está com a da linha dele ou com a da nossa: falta dizer a que não escolhemos.
        let unsure = settings.cipher.is_none() && !offers_both_gcm(&self.ciphers);
        let other_cipher = gateway_cipher.as_deref().into_iter().chain([announced.name]).find(|name| unsure && !cipher.is_called(name));
        let other_cipher = other_cipher.map(|name| format!("it may use the cipher {} instead of {}", name, cipher.name));
        let keys = channel.key.material(&ours, &theirs, settings.exporter)?;
        let data = DataChannel::new(cipher, self.digest, settings.framing, &keys, settings.peer_id, 0);
        let max_packet = match proto {
            Proto::Udp => MAX_PACKET_UDP,
            Proto::Tcp => MAX_PACKET_TCP,
        };
        settings.tunnel.mtu = settings.tunnel.mtu.min(data.max_ip(max_packet));
        channel.key.data = Some(data);
        let mut login = login.clone();
        login.take_token(options.iter().map(String::as_str));
        let renewal = Renewal {
            by_certificate: self.auth == Auth::Certificate && !login.took_code,
            login,
            // A cifra não muda mais: as renovações só anunciam a que está em uso.
            options: self.options(cipher, proto),
            peer_info: peer_info(&[cipher]),
            cipher,
            digest: self.digest,
            timeout: self.login_timeout,
            max_packets: self.max_packets,
            due: renew_due(&settings),
            attempt_ends: Instant::now(),
            switch_at: None,
            late_at: None,
            unused: false,
        };
        Ok((settings, renewal, other_cipher))
    }

    /// Pede a configuração até o gateway mandar todas as partes, e devolve as opções. `gateway_cipher` só entra no motivo
    /// de uma recusa.
    async fn request_settings(&self, channel: &mut Channel, gateway_cipher: Option<&str>) -> Result<Vec<String>, Failure> {
        let mut options: Vec<String> = Vec::new();
        let mut size = 0;
        let mut ask = tokio::time::interval(PUSH_REQUEST_INTERVAL);
        loop {
            while let Some(message) = channel.key.messages.pop_front() {
                if message.starts_with(CIPHERS_REFUSED) {
                    let ours: Vec<_> = self.ciphers.iter().map(|c| c.name).collect();
                    // O 2.7 pode dizer na linha uma cifra que não está na lista dele.
                    let own = gateway_cipher.filter(|name| !self.ciphers.iter().any(|c| c.is_called(name)));
                    let own = own.map(|name| format!("; the gateway's own is {}", name)).unwrap_or_default();
                    return Err(Failure::end(format!("The gateway accepts none of the Profile's ciphers ({}){}", ours.join(", "), own)));
                }
                check_refusal(&message)?;
                if let Some((failure, _)) = farewell(&message) {
                    return Err(failure);
                }
                let text: String = String::from_utf8_lossy(&message).chars().filter(|c| !c.is_control()).collect();
                let Some(part) = text.strip_prefix("PUSH_REPLY") else {
                    (self.log)(message_line(&message));
                    continue;
                };
                size += part.len();
                if size > MAX_PUSH {
                    return Err(Failure::end("The gateway sent too many options"));
                }
                let more = part.split(',').any(|o| o == "push-continuation 2");
                options.extend(part.split(',').filter(|o| !o.is_empty() && !o.starts_with("push-continuation ")).map(String::from));
                if !more {
                    return Ok(options);
                }
            }
            tokio::select! {
                packet = channel.next() => channel.handle(&packet.map_err(Failure::Network)?).await.map(drop)?,
                _ = ask.tick(), if options.is_empty() => channel.say(b"PUSH_REQUEST\0").await.map_err(Failure::Network)?,
            }
        }
    }
}

/// Se o `IV_NCP=2` vai. Ele fala a um gateway antigo, que não lê a lista.
fn offers_both_gcm(ciphers: &[&Cipher]) -> bool {
    NCP_CIPHERS.iter().all(|name| ciphers.iter().any(|c| c.is_called(name)))
}

/// As informações deste cliente, que oferece estas cifras. O endereço físico da placa, que outros clientes mandam, não vai.
fn peer_info(ciphers: &[&Cipher]) -> String {
    let both = if offers_both_gcm(ciphers) { "IV_NCP=2\n" } else { "" };
    let ciphers: Vec<_> = ciphers.iter().map(|c| c.name).collect();
    // Os `STUB` dizem que o enquadramento de compressão é entendido; comprimir, nunca.
    format!(
        "IV_GUI_VER=VPN Connect {}\nIV_PROTO={}\n{}IV_CIPHERS={}\nIV_LZO_STUB=1\nIV_COMP_STUB=1\nIV_COMP_STUBv2=1\n",
        env!("CARGO_PKG_VERSION"),
        PROTOCOL_FLAGS,
        both,
        ciphers.join(":")
    )
}

/// A mensagem de chaves do cliente, que leva também o usuário, a senha e as informações dele.
fn key_message(source: &KeySource, options: &str, login: &Login, peer_info: &str) -> Result<Vec<u8>, LoginError> {
    let mut message = [&[0, 0, 0, 0, 2][..], &source.pre_master, &source.random1, &source.random2].concat();
    for text in [options, &login.username, &login.password, peer_info] {
        // Cada texto vai com o tamanho e um NUL no fim, que entra na conta; o vazio é só o tamanho zero.
        let text = if text.is_empty() { Vec::new() } else { [text.as_bytes(), b"\0"].concat() };
        let len = u16::try_from(text.len()).map_err(|_| LoginError::Failed("User name or password too long".into()))?;
        message.extend(len.to_be_bytes());
        message.extend(text);
    }
    Ok(message)
}

fn key_source() -> Result<KeySource, LoginError> {
    Ok(KeySource { pre_master: random()?, random1: random()?, random2: random()? })
}

/// A cifra que o arquivo manda usar com um gateway que não negocia.
fn fallback(file: &profile::OpenVpn) -> Option<&String> {
    file.data_ciphers_fallback.as_ref().or(file.cipher.as_ref())
}

/// Uma etapa do login, até `deadline`.
async fn within<T>(deadline: Instant, step: impl Future<Output = Result<T, Failure>>) -> Result<T, Failure> {
    tokio::time::timeout_at(deadline, step).await.map_err(|_| Failure::Network("The gateway did not answer in time".into()))?
}

fn random<const N: usize>() -> Result<[u8; N], LoginError> {
    let mut bytes = [0; N];
    SystemRandom::new().fill(&mut bytes).map_err(|_| LoginError::Failed("No random numbers from the system".into()))?;
    Ok(bytes)
}

/// Embaralha sem favorecer nenhuma ordem.
fn shuffle(remotes: &mut [Remote]) -> Result<(), LoginError> {
    for end in (1..remotes.len()).rev() {
        remotes.swap(end, (u64::from_be_bytes(random()?) % (end as u64 + 1)) as usize);
    }
    Ok(())
}

/// A linha do log de uma mensagem do gateway: só o tipo, porque o resto pode levar segredo.
fn message_line(message: &[u8]) -> String {
    let text = String::from_utf8_lossy(message);
    format!("gateway message: {}", clean(text.split([',', ':']).next().unwrap_or_default()))
}

/// Erro se a mensagem diz que o login não foi aceito ou precisa de mais um passo.
fn check_refusal(message: &[u8]) -> Result<(), Failure> {
    let text = String::from_utf8_lossy(message);
    let text = text.trim_end_matches('\0');
    if let Some(reason) = text.strip_prefix("AUTH_FAILED") {
        let reason = reason.trim_start_matches(',');
        return Err(match reason.strip_prefix("CRV1:") {
            Some(challenge) => Failure::Challenge(Challenge::parse(challenge)?),
            // Num formato que não é o do protocolo, o motivo ainda mostraria o `state_id`.
            None if clean(reason).to_ascii_uppercase().contains("CRV1:") => Challenge::malformed().into(),
            None => refused(reason).into(),
        });
    }
    // O pedido de um passo por fora da senha: a página do navegador (`WEB_AUTH`, `OPEN_URL`) ou um código por outra via
    // (`CR_TEXT`). O `AUTH_PENDING` vem antes dele. O texto pode trazer o endereço, que não sai daqui.
    if ["AUTH_PENDING", "INFO_PRE,", "INFO,", "CR_TEXT"].iter().any(|kind| text.starts_with(kind)) {
        let reason = "The gateway requires another login step, such as signing in through the browser, which is not supported";
        return Err(LoginError::Unsupported(reason.into()).into());
    }
    Ok(())
}

/// O gateway encerra a conexão e diz por quê: `RESTART` e `EXIT` contam como queda, e o `HALT` não quer a volta. Com o
/// `RESTART`, vem também por onde recomeçar: pelo mesmo gateway ou, com a opção `N`, pelo seguinte.
fn farewell(message: &[u8]) -> Option<(Failure, Option<First>)> {
    let text = String::from_utf8_lossy(message);
    let text = text.trim_end_matches('\0');
    let (kind, rest) = text.split_once(',').unwrap_or((text, ""));
    let (flags, said) = rest.strip_prefix('[').and_then(|rest| rest.split_once(']')).unwrap_or(("", rest));
    let said = clean(said.trim_start_matches(','));
    let with = |what: &str| if said.is_empty() { what.to_string() } else { format!("{}: {}", what, said) };
    match kind {
        "RESTART" => {
            let first = if flags.contains('N') { First::Next } else { First::Same };
            Some((Failure::Network(with("The gateway asked to reconnect")), Some(first)))
        }
        "EXIT" => Some((Failure::Network(with("The gateway left the session")), None)),
        "HALT" => Some((Failure::Halt(with("The gateway ended the session and does not want this client back")), None)),
        _ => None,
    }
}

fn refused(reason: &str) -> LoginError {
    let reason = clean(reason);
    let detail = if reason.is_empty() { String::new() } else { format!(": {}", reason) };
    LoginError::Refused(format!("The gateway refused the login{}", detail))
}

/// A cifra da linha de opções do gateway, o texto que vem depois da fonte de chaves e do tamanho dele.
fn server_cipher(message: &[u8]) -> Option<String> {
    let line = message.get(5 + 64 + 2..)?.split(|b| *b == 0).next()?;
    String::from_utf8_lossy(line).split(',').find_map(|o| o.strip_prefix("cipher ")).map(|name| clean(name).to_ascii_uppercase())
}

/// A fonte de chaves do gateway: zeros, o método 2 e os dois números aleatórios.
fn server_source(message: &[u8]) -> Option<KeySource> {
    let random = message.strip_prefix(&[0, 0, 0, 0, 2])?;
    let (random1, rest) = random.split_first_chunk()?;
    Some(KeySource { pre_master: [0; 48], random1: *random1, random2: *rest.first_chunk()? })
}

/// Uma chave negociada ou em negociação: o canal de controle dela, o TLS dentro dele e, no fim, os pacotes de dados.
struct Key {
    control: Control,
    tls: ClientConnection,
    /// Bytes do TLS que ainda não formam um registro.
    records: Vec<u8>,
    /// Mensagens do gateway ainda não lidas. Cada uma vem num registro do TLS.
    messages: VecDeque<Vec<u8>>,
    /// Numa renovação, a nossa parte, depois que a mensagem de chaves saiu e até a do gateway chegar.
    source: Option<KeySource>,
    data: Option<DataChannel>,
    /// Quando ela deixa de valer, decidido no começo da renovação que a troca.
    ends: Option<Instant>,
}

impl Key {
    /// Fora da pilha: os futures do login copiam a conexão a cada camada.
    fn new(tls: Arc<ClientConfig>, control: Control) -> Result<Box<Self>, Failure> {
        let tls = ClientConnection::new(tls, tls::unused_name()).map_err(|e| Failure::end(tls::describe(e)))?;
        Ok(Box::new(Self { control, tls, records: Vec::new(), messages: VecDeque::new(), source: None, data: None, ends: None }))
    }

    /// O TLS terminou e o gateway confirmou a parte do cliente. No TLS 1.3 o cliente termina antes de saber se o
    /// certificado dele foi aceito, e a senha sairia antes da recusa; por UDP, o prazo dela é também bem mais longo.
    fn is_ready(&self) -> bool {
        self.control.is_open() && !self.tls.is_handshaking() && !self.control.is_pending()
    }

    fn accept(&mut self, packet: &[u8]) -> Result<bool, String> {
        let Some(tls) = self.control.receive(packet)? else { return Ok(false) };
        self.records.extend(tls);
        // Um registro por vez: o cabeçalho tem 5 bytes, e o tamanho está nos dois últimos.
        while let Some(len) = self.records.get(3..5).map(|l| 5 + usize::from(u16::from_be_bytes([l[0], l[1]]))) {
            if self.records.len() < len {
                break;
            }
            let record: Vec<u8> = self.records.drain(..len).collect();
            let mut unread = &record[..];
            while !unread.is_empty() && self.tls.read_tls(&mut unread).map_err(|e| e.to_string())? > 0 {
                self.tls.process_new_packets().map_err(tls::describe)?;
            }
            let mut message = Vec::new();
            // Sem mais texto o rustls responde `WouldBlock`, ou o fim se o gateway fechou o TLS.
            let _ = self.tls.reader().read_to_end(&mut message);
            if !message.is_empty() {
                self.messages.push_back(message);
            }
        }
        Ok(true)
    }

    /// Põe uma mensagem na fila, num registro do TLS.
    fn write(&mut self, message: &[u8]) -> Result<(), String> {
        self.tls.writer().write_all(message).map_err(|e| e.to_string())
    }

    /// Os pacotes prontos para sair. Antes da resposta do gateway ao reset, o TLS espera.
    fn outgoing(&mut self, wrap: &mut Wrap) -> Result<Vec<Vec<u8>>, String> {
        let mut records = Vec::new();
        while self.control.is_open() && self.tls.wants_write() {
            self.tls.write_tls(&mut records).map_err(|e| e.to_string())?;
        }
        self.control.push(&records);
        Ok(self.control.outgoing(wrap))
    }

    /// As chaves do canal de dados, do exportador deste TLS ou das partes que os dois lados trocaram nele.
    fn material(&self, ours: &KeySource, theirs: &KeySource, exporter: bool) -> Result<KeyMaterial, Failure> {
        if exporter {
            return self.tls.export_keying_material([0; keys::KEYS_LEN], keys::EXPORTER_LABEL, None).map_err(|e| Failure::end(e.to_string()));
        }
        let peer = self.control.peer.ok_or_else(|| Failure::end("The gateway has no session"))?;
        Ok(keys::from_sources(ours, theirs, &self.control.session, &peer))
    }
}

/// A conversa com o gateway: a ligação, a proteção do canal de controle e as chaves.
struct Channel {
    link: Link,
    wrap: Wrap,
    tls: Arc<ClientConfig>,
    /// A última negociada ou, no login, a primeira.
    key: Box<Key>,
    /// A anterior, que ainda vale durante a transição.
    old: Option<Box<Key>>,
    /// A que está sendo negociada no lugar de `key`.
    new: Option<Box<Key>>,
}

impl Channel {
    /// Conecta, sem mandar nada ainda. A sessão, as chaves e o socket são só desta conexão.
    async fn open(remote: &Remote, address: SocketAddr, tls: Arc<ClientConfig>, key: Option<ControlKey>) -> Result<Self, Failure> {
        let wrap = Wrap::new(key);
        let key = Key::new(tls.clone(), Control::new(random()?, wrap.sends_wrapped_key(), remote.proto))?;
        let link = Link::connect(remote, address).await.map_err(Failure::Network)?;
        Ok(Self { link, wrap, tls, key, old: None, new: None })
    }

    fn keys(&mut self) -> impl Iterator<Item = &mut Key> {
        [Some(&mut self.key), self.old.as_mut(), self.new.as_mut()].into_iter().flatten().map(Box::as_mut)
    }

    /// Abre a sessão nova. O TLS só começa depois que o gateway responde.
    async fn start(&mut self) -> Result<(), Failure> {
        self.flush().await.map_err(Failure::Network)?;
        while self.key.control.peer.is_none() {
            self.receive().await?;
        }
        self.link.heard();
        Ok(())
    }

    async fn handshake(&mut self) -> Result<(), Failure> {
        while !self.key.is_ready() {
            self.receive().await?;
        }
        Ok(())
    }

    /// O próximo pacote do gateway. Enquanto ele não chega, manda de novo o que se perdeu no caminho.
    async fn next(&mut self) -> Result<Vec<u8>, String> {
        loop {
            let resend_at = self.keys().filter_map(|key| key.control.resend_at()).min();
            tokio::select! {
                packet = self.link.recv() => return packet,
                // Só por UDP, em que o envio não espera nem fica pela metade se for cancelado.
                _ = tokio::time::sleep_until(resend_at.unwrap_or_else(Instant::now)), if resend_at.is_some() => self.flush().await?,
            }
        }
    }

    /// Espera o próximo pacote do gateway e o trata.
    async fn receive(&mut self) -> Result<bool, Failure> {
        let packet = self.next().await.map_err(Failure::Network)?;
        self.handle(&packet).await
    }

    /// Trata um pacote de controle como veio. Falso se ele foi descartado.
    async fn handle(&mut self, packet: &[u8]) -> Result<bool, Failure> {
        if control::is_data(packet) {
            return Ok(false);
        }
        match self.wrap.open(packet) {
            Some(packet) => self.accept(&packet).await,
            None => Ok(false),
        }
    }

    /// Entrega um pacote de controle, já sem a proteção, à chave dele e manda o que ele fez sair: confirmação, TLS ou o
    /// alerta de uma recusa.
    async fn accept(&mut self, packet: &[u8]) -> Result<bool, Failure> {
        let Some(key) = self.keys().find(|key| key.control.key_id == control::key_id(packet)) else { return Ok(false) };
        let accepted = key.accept(packet);
        let sent = self.flush().await.map_err(Failure::Network);
        accepted.map_err(Failure::end).and_then(|fresh| sent.map(|()| fresh))
    }

    /// Manda uma mensagem ao gateway.
    async fn say(&mut self, message: &[u8]) -> Result<(), String> {
        self.key.write(message)?;
        self.flush().await
    }

    /// Manda o que cada chave tem pronto.
    async fn flush(&mut self) -> Result<(), String> {
        for key in [Some(&mut self.key), self.old.as_mut(), self.new.as_mut()].into_iter().flatten() {
            for packet in key.outgoing(&mut self.wrap)? {
                self.link.send(&packet).await?;
            }
        }
        Ok(())
    }
}

/// O que a renovação repete da primeira negociação, e os prazos dela.
struct Renewal {
    /// A senha da Sessão ou o token que o gateway mandou no lugar dela.
    login: Login,
    /// Outra conexão entra só com o certificado.
    by_certificate: bool,
    options: String,
    peer_info: String,
    cipher: &'static Cipher,
    digest: hmac::Algorithm,
    /// O prazo de cada tentativa.
    timeout: Duration,
    /// Depois de quantos pacotes a chave em uso se renova antes do prazo.
    max_packets: u32,
    /// Quando pedir chaves novas; None deixa só com o gateway.
    due: Option<Instant>,
    /// Até quando vale a tentativa em curso.
    attempt_ends: Instant,
    /// Até quando mandar com a chave anterior, se o gateway não usar a nova antes. Um que continua na anterior adia.
    switch_at: Option<Instant>,
    /// Quando o gateway já devia estar usando a nova.
    late_at: Option<Instant>,
    /// Ele passou disso ainda com a anterior: o 2.4 não diz que recusou o login de uma renovação.
    unused: bool,
}

impl Renewal {
    /// O login de outra conexão, se ele dispensa a senha.
    fn reopens_with(&self) -> Option<Login> {
        if self.by_certificate {
            return Some(Login::default());
        }
        self.login.is_token.then(|| self.login.clone())
    }

    /// O que a recusa do login, com o túnel no ar, quer dizer para a volta. Nada, se quem foi recusado é o token e o
    /// certificado ainda serve.
    fn refusal(&self) -> Option<Hopeless> {
        match (self.login.is_token, self.by_certificate) {
            (false, _) => Some(Hopeless::Login),
            (true, false) => Some(Hopeless::Token),
            (true, true) => None,
        }
    }

    /// O fim do motivo de uma recusa.
    fn connect_again(&self) -> &'static str {
        if self.login.took_code {
            "connect again with a new code"
        } else {
            "connect again"
        }
    }
}

/// Uma conexão com o login aceito e a configuração recebida.
struct Established {
    remote: Remote,
    address: SocketAddr,
    channel: Channel,
    settings: Settings,
    renewal: Renewal,
    /// O que dizer se o gateway não responder: ele pode estar com outra cifra, sem ter como saber antes dos pacotes dele.
    other_cipher: Option<String>,
    /// O que o gateway disse ao encerrar sobre por onde recomeçar (`farewell`).
    first: Option<First>,
    roams: bool,
    log: LogFn,
}

impl Established {
    /// Por TCP, fechar a conexão já encerra a sessão no gateway.
    fn says_goodbye(&self) -> bool {
        self.channel.link.proto() == Proto::Udp && self.settings.exit_notices > 0
    }

    /// Avisa da saída. Pelo canal de controle, espera o gateway confirmar; o prazo é de quem chama.
    async fn say_goodbye(&mut self) -> Result<(), String> {
        if self.settings.exit_by_control {
            // O gateway só lê o canal de controle da chave mais nova: uma renovação em curso termina antes.
            let mut told = None;
            loop {
                let id = self.channel.key.control.key_id;
                if self.channel.new.is_none() && told != Some(id) {
                    self.channel.say(b"EXIT\0").await?;
                    told = Some(id);
                }
                if self.channel.new.is_none() && !self.channel.key.control.is_pending() {
                    return Ok(());
                }
                let packet = self.channel.next().await?;
                if !control::is_data(&packet) {
                    self.handle(&packet).await.map_err(Failure::reason)?;
                }
            }
        }
        for _ in 0..self.settings.exit_notices {
            let Some(packet) = self.sending().seal(&EXIT) else { break };
            self.channel.link.send(&packet).await?;
        }
        Ok(())
    }

    /// O gateway encerrou a conexão e disse por quê: a cifra não é suspeita, e não há a quem avisar da saída. O login de uma
    /// renovação que ele nunca usou continua suspeito.
    fn left(&mut self, (failure, first): (Failure, Option<First>)) -> Failure {
        (self.first, self.other_cipher, self.settings.exit_notices) = (first, None, 0);
        failure
    }

    /// A rede mudou ou o sistema acordou: pergunta ao gateway se ele ainda está aí, do endereço local de agora. Um endereço
    /// novo só serve a um cliente que o gateway reconhece pelo id do par.
    async fn ask_if_alive(&mut self) -> Result<(), Failure> {
        if self.settings.peer_id.is_some() {
            match self.channel.link.roam(self.settings.tunnel.ip, self.roams).await {
                Ok(true) => (self.log)("the local address changed: going on with the gateway from the new one".into()),
                Ok(false) => {}
                Err(e) => (self.log)(format!("no way to the gateway yet: {}", e)),
            }
        }
        // Vai primeiro um pacote de dados: é por ele que o gateway reconhece o cliente no endereço novo.
        if let Some(ping) = self.seal(&PING) {
            self.channel.link.send(&ping).await.map_err(Failure::Network)?;
        }
        // A sondagem não tem resposta, e a do gateway pode demorar. Um pacote de controle, ele confirma; numa renovação, já há.
        if self.channel.new.is_none() && !self.channel.key.control.is_pending() {
            self.channel.key.control.ask_for_ack();
        }
        self.channel.flush().await.map_err(Failure::Network)
    }

    /// O gateway ainda não mostrou que aceitou o login de uma renovação: a mensagem de chaves dele não diz, e só usar a chave
    /// nova mostra. Depois dela, o token não conta: ele pode ir de novo na volta, que um servidor que recomeçou aceita.
    fn awaits_verdict(&self) -> bool {
        let unanswered = self.channel.new.as_ref().is_some_and(|new| new.source.is_some());
        // O `switch_at` não serve: outra renovação o apaga, e a dúvida continua.
        unanswered || (self.renewal.late_at.is_some() && !self.renewal.login.is_token)
    }

    /// Os pacotes da chave com que se manda agora.
    fn sending(&mut self) -> &mut DataChannel {
        let key = match &mut self.channel.old {
            Some(old) if self.renewal.switch_at.is_some() => old,
            _ => &mut self.channel.key,
        };
        key.data.as_mut().expect("a negotiated key has its data channel")
    }

    /// Cifra um pacote; None se os números da chave acabaram. Bem antes disso, pede uma nova.
    fn seal(&mut self, content: &[u8]) -> Option<Vec<u8>> {
        let data = self.sending();
        let packet = data.seal(content)?;
        let sent = data.sent();
        // A anterior já passou da conta: ela segue, porque o gateway que ainda não aceitou a nova descartaria o que fosse com
        // ela. No fim da folga, outra renovação: ao começar, ela faz o 2.4 aceitar a nova, se o login dela já foi decidido.
        let slack = if self.renewal.switch_at.is_some() { OLD_KEY_SLACK } else { 1 };
        if sent >= self.renewal.max_packets.saturating_mul(slack) && self.channel.new.is_none() {
            // Um pacote atrás do outro não pode empurrar o pedido para a frente.
            let now = Instant::now();
            self.renewal.due = Some(self.renewal.due.map_or(now, |due| due.min(now)));
        }
        Some(packet)
    }

    /// Decifra um pacote com a chave dele e tira o enquadramento; None se ele não conta como vindo do gateway.
    fn open(&mut self, packet: &[u8]) -> Option<Result<Vec<u8>, &'static str>> {
        let id = control::key_id(packet);
        let data = self.channel.keys().find(|key| key.control.key_id == id)?.data.as_mut()?;
        let content = data.open(packet)?;
        let content = data.unframe(content);
        self.other_cipher = None;
        let renewal = &mut self.renewal;
        if id == self.channel.key.control.key_id {
            // O gateway já aceitou o login desta chave: antes disso, um que demora a decidir descartaria o que fosse com ela.
            (renewal.switch_at, renewal.late_at, renewal.unused) = (None, None, false);
        } else {
            renewal.switch_at = renewal.switch_at.map(|_| Instant::now() + renewal.timeout);
            renewal.unused |= past(renewal.late_at);
        }
        Some(content)
    }

    /// Trata um pacote de controle, e a renovação anda com ele. Falso se ele foi descartado.
    async fn handle(&mut self, packet: &[u8]) -> Result<bool, Failure> {
        let Some(packet) = self.channel.wrap.open(packet) else { return Ok(false) };
        let current = &self.channel.key.control;
        // Se os dois lados pedem ao mesmo tempo, a chave é a mesma, e o pedido do gateway serve de resposta ao nosso.
        if control::opcode(&packet) == control::SOFT_RESET_V1
            && self.channel.new.is_none()
            && control::key_id(&packet) == current.next_key_id()
            && current.is_from_peer(&packet)
        {
            self.begin()?;
        }
        let renewing = self.channel.new.is_some();
        let handled = async {
            let fresh = self.channel.accept(&packet).await?;
            self.advance().await?;
            Ok(fresh)
        };
        handled.await.map_err(|failure| match failure {
            Failure::Login(LoginError::Failed(reason)) if renewing => Failure::end(format!("Could not renew the keys: {}", reason)),
            failure => failure,
        })
    }

    /// Põe na fila o reset de uma chave nova.
    fn begin(&mut self) -> Result<(), Failure> {
        let now = Instant::now();
        let renewal = &mut self.renewal;
        // O fim conta da primeira tentativa.
        self.channel.key.ends.get_or_insert(now + TRANSITION);
        // O gateway guarda só duas chaves: ao começar outra, ele esquece a anterior.
        renewal.switch_at = None;
        renewal.attempt_ends = now + renewal.timeout;
        // Se o prazo passar, o Engine tenta de novo, ainda que o pedido tenha sido do gateway.
        renewal.due = Some(now);
        self.channel.new = Some(Key::new(self.channel.tls.clone(), self.channel.key.control.renew())?);
        Ok(())
    }

    /// O próximo passo da renovação em curso, se ela já pode dá-lo, e as mensagens do gateway.
    async fn advance(&mut self) -> Result<(), Failure> {
        let renewal = &mut self.renewal;
        if let Some(mut new) = self.channel.new.take() {
            let message = new.messages.pop_front();
            if let (Some(ours), Some(message)) = (&new.source, message) {
                check_refusal(&message)?;
                let theirs = server_source(&message).ok_or_else(|| Failure::end("Invalid key message from the gateway"))?;
                let keys = new.material(ours, &theirs, self.settings.exporter)?;
                let (framing, peer_id) = (self.settings.framing, self.settings.peer_id);
                new.data = Some(DataChannel::new(renewal.cipher, renewal.digest, framing, &keys, peer_id, new.control.key_id));
                self.channel.old = Some(std::mem::replace(&mut self.channel.key, new));
                // O gateway da comunidade só passa à chave nova depois do prazo dele, que é o mesmo.
                let now = Instant::now();
                renewal.switch_at = Some(now + renewal.timeout);
                (renewal.late_at, renewal.unused) = (Some(now + renewal.timeout * 3 / 2), false);
                renewal.due = renew_due(&self.settings);
            } else {
                let speaks = new.source.is_none() && new.is_ready();
                if speaks {
                    let ours = key_source()?;
                    new.write(&key_message(&ours, &renewal.options, &renewal.login, &renewal.peer_info)?).map_err(Failure::end)?;
                    new.source = Some(ours);
                }
                self.channel.new = Some(new);
                if speaks {
                    self.channel.flush().await.map_err(Failure::Network)?;
                }
            }
        }
        let keys = [Some(&mut self.channel.key), self.channel.old.as_mut()].into_iter().flatten();
        let messages: Vec<_> = keys.flat_map(|key| key.messages.drain(..)).collect();
        for message in messages {
            (self.log)(message_line(&message));
            if let Some(farewell) = farewell(&message) {
                return Err(self.left(farewell));
            }
            // Até o gateway usar a chave nova, o login dela pode pedir mais um passo.
            if message.starts_with(b"AUTH_FAILED") || self.renewal.switch_at.is_some() {
                check_refusal(&message)?;
            }
            if let Some(options) = String::from_utf8_lossy(&message).trim_end_matches('\0').strip_prefix("PUSH_REPLY,") {
                self.renewal.login.take_token(options.split(','));
            }
        }
        Ok(())
    }

    /// Quando `tick` tem o que fazer.
    fn next_tick(&self) -> Option<Instant> {
        let Renewal { due, attempt_ends, switch_at, .. } = self.renewal;
        let attempt = if self.channel.new.is_some() { Some(attempt_ends) } else { due };
        let old_ends = self.channel.old.as_ref().and_then(|old| old.ends);
        [attempt, old_ends, self.channel.key.ends, switch_at].into_iter().flatten().min()
    }

    /// O que vence com o tempo: as chaves, a transição entre elas e a tentativa em curso.
    async fn tick(&mut self) -> Result<(), Failure> {
        if past(self.renewal.switch_at) {
            self.renewal.switch_at = None;
        }
        let silent = |detail: &str| Failure::Network(format!("Could not renew the keys: The gateway did not answer in time{}", detail));
        if self.channel.old.as_ref().is_some_and(|old| past(old.ends)) {
            self.channel.old = None;
        }
        if past(self.channel.key.ends) {
            return Err(silent(""));
        }
        if self.channel.new.is_some() && past(Some(self.renewal.attempt_ends)) {
            // O silêncio pode ser a recusa da senha, e cada tentativa a repetiria sem saber. A Reconexão automática pode
            // agir: o login dela tem resposta e para na primeira recusa.
            if self.channel.new.take().is_some_and(|new| new.source.is_some()) && !self.renewal.login.password.is_empty() {
                return Err(silent(": it may have refused the login"));
            }
        }
        if self.channel.new.is_none() && past(self.renewal.due) {
            self.begin()?;
            self.channel.flush().await.map_err(Failure::Network)?;
        }
        Ok(())
    }
}

fn past(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|at| at <= Instant::now())
}

/// Quando o Engine pede chaves novas, contado de agora.
fn renew_due(settings: &Settings) -> Option<Instant> {
    settings.reneg_sec.map(|seconds| Instant::now() + Duration::from_secs(seconds.into()) + RENEW_MARGIN)
}

/// Até quando esperar um sinal do gateway.
struct Watchdog {
    heard: Instant,
    /// O prazo desde o último sinal, o `ping-restart`.
    silence: Duration,
    /// A rede mudou ou o sistema acordou, e nada chegou do gateway desde então.
    doubt: Option<Instant>,
    /// O prazo para essa dúvida: dois intervalos de sondagem.
    grace: Duration,
    /// O aviso de que a rede mudou.
    probe: Arc<Notify>,
}

impl Watchdog {
    fn heard(&mut self) {
        (self.heard, self.doubt) = (Instant::now(), None);
    }

    fn deadline(&self) -> Instant {
        let silence = self.heard + self.silence;
        self.doubt.map_or(silence, |since| silence.min(since + self.grace))
    }

    fn reason(&self) -> String {
        let after = if self.doubt.is_some() { " after the network changed or the machine woke up" } else { "" };
        format!("Tunnel dropped: No response from the gateway{}", after)
    }

    /// Uma escrita na conexão, com o mesmo prazo: num TCP meio aberto ela travaria quem espera. Se a rede muda no meio
    /// dela, o prazo encurta.
    async fn write<T>(&self, write: impl Future<Output = Result<T, Failure>>) -> Result<T, Failure> {
        tokio::pin!(write);
        let mut deadline = self.deadline();
        let mut changed = false;
        loop {
            tokio::select! {
                biased;
                written = &mut write => {
                    if changed {
                        // O aviso ainda é de quem conduz o túnel.
                        self.probe.notify_one();
                    }
                    return written;
                }
                _ = tokio::time::sleep_until(deadline) => return Err(Failure::Network("Write timed out".into())),
                _ = self.probe.notified(), if !changed => {
                    changed = true;
                    deadline = deadline.min(Instant::now() + self.grace);
                }
            }
        }
    }
}

/// O motivo da queda. Se a mesma autenticação não serve para voltar, preenche `hopeless`.
fn dropped(failure: Failure, renewal: &Renewal, hopeless: &OnceLock<Hopeless>) -> String {
    if let Failure::Network(reason) | Failure::Login(LoginError::Failed(reason)) = failure {
        return format!("Tunnel dropped: {}", reason);
    }
    if let Failure::Halt(reason) = failure {
        let _ = hopeless.set(Hopeless::Tunnel);
        return format!("Tunnel dropped: {}", reason);
    }
    if let Some(refusal) = renewal.refusal() {
        let _ = hopeless.set(refusal);
    }
    format!("Could not renew the keys: {}; {}", failure.reason(), renewal.connect_again())
}

/// Conduz o túnel até ele cair e devolve o motivo. Uma sondagem sai depois de `ping` sem nada mandar e a
/// cada `probe`; `ping-restart` sem ouvir o gateway derruba o túnel, ou, depois de um `probe`, dois `ping`. `stop` avisa
/// o gateway da saída e termina. `hopeless` sai preenchido se outra conexão com a mesma autenticação não serve.
async fn run(
    established: &mut Established,
    hopeless: &OnceLock<Hopeless>,
    probe: Arc<Notify>,
    stop: Arc<Notify>,
    to_iface: mpsc::Sender<Vec<u8>>,
    mut from_iface: mpsc::Receiver<Vec<u8>>,
) -> String {
    /// Sem o intervalo do gateway, um tão longo que nunca chega.
    const NEVER: u32 = u32::MAX;
    let interval = |seconds: Option<u32>| Duration::from_secs(seconds.unwrap_or(NEVER).into());
    let ping = interval(established.settings.ping);
    let mut watchdog = Watchdog {
        heard: Instant::now(),
        silence: interval(established.settings.ping_restart),
        doubt: None,
        grace: interval(established.settings.ping.or(Some(DEFAULT_PING))) * 2,
        probe: probe.clone(),
    };
    let mut sent = Instant::now();
    loop {
        let tick = established.next_tick();
        let out = tokio::select! {
            packet = established.channel.next() => {
                let packet = match packet {
                    Ok(packet) => packet,
                    Err(e) => return dropped(Failure::Network(e), &established.renewal, hopeless),
                };
                if control::is_data(&packet) {
                    let Some(content) = established.open(&packet) else { continue };
                    watchdog.heard();
                    let ip = match content {
                        // O `explicit-exit-notify` do gateway.
                        Ok(ip) if ip == EXIT => {
                            let farewell = farewell(b"EXIT").expect("EXIT is a farewell");
                            return dropped(established.left(farewell), &established.renewal, hopeless);
                        }
                        Ok(ip) => ip,
                        // Seguir em frente perderia pacotes, parte deles ou todos, com a Sessão parecendo boa.
                        Err(reason) => {
                            let _ = hopeless.set(Hopeless::Tunnel);
                            return format!("Tunnel dropped: {}", reason);
                        }
                    };
                    // Só IPv4 vai para a interface. A sondagem e os outros avisos do protocolo não são pacotes IP.
                    if ip.first().is_some_and(|b| b >> 4 == 4) {
                        // A interface já pode ter sido desfeita no teardown.
                        let _ = to_iface.send(ip).await;
                    }
                    continue;
                }
                match watchdog.write(established.handle(&packet)).await {
                    Ok(true) => watchdog.heard(),
                    Ok(false) => {}
                    Err(failure) => return dropped(failure, &established.renewal, hopeless),
                }
                continue;
            }
            Some(packet) = from_iface.recv() => packet,
            _ = tokio::time::sleep_until(sent + ping) => PING.to_vec(),
            _ = probe.notified() => {
                watchdog.doubt = Some(Instant::now());
                if let Err(failure) = watchdog.write(established.ask_if_alive()).await {
                    return dropped(failure, &established.renewal, hopeless);
                }
                sent = Instant::now();
                continue;
            }
            _ = tokio::time::sleep_until(tick.unwrap_or_else(Instant::now)), if tick.is_some() => {
                match watchdog.write(established.tick()).await {
                    Ok(()) => continue,
                    Err(failure) => return dropped(failure, &established.renewal, hopeless),
                }
            }
            _ = stop.notified() => {
                let _ = established.say_goodbye().await;
                return "Closed by the user".into();
            }
            _ = tokio::time::sleep_until(watchdog.deadline()) => return watchdog.reason(),
        };
        let Some(packet) = established.seal(&out) else {
            return "Tunnel dropped: The keys ran out of packet numbers before the gateway renewed them".into();
        };
        let write = async { established.channel.link.send(&packet).await.map_err(Failure::Network) };
        if let Err(failure) = watchdog.write(write).await {
            return dropped(failure, &established.renewal, hopeless);
        }
        sent = Instant::now();
    }
}

impl engine::Engine for OpenVpn {
    async fn login(&mut self, credentials: &Credentials, waiting: &(dyn Fn(Waiting) + Sync)) -> Result<(), LoginError> {
        let login = self.first_login(credentials)?;
        self.password_out.store(false, Ordering::Relaxed);
        let mut established = self.connect(&login, Some(waiting)).await.map_err(|error| match error {
            LoginError::Failed(reason) if self.password_out.load(Ordering::Relaxed) => LoginError::Spent(reason),
            error => error,
        })?;
        let login = &mut established.renewal.login;
        if login.with_code() {
            // O código já foi usado: uma renovação sem token leva só a senha.
            (login.username, login.password) = (self.username.clone(), credentials.password.clone());
        }
        *self.established.lock().unwrap() = Some(established);
        Ok(())
    }

    /// Usa a conexão do login e, depois que ela cai, abre outra.
    async fn open_tunnel(&self, _: DateTime<Utc>) -> Result<(TunnelConfig, Packets, Tunnel), TunnelError> {
        let from_login = self.established.lock().unwrap().take();
        let reopened = from_login.is_none();
        let mut established = match from_login {
            Some(established) => established,
            None => self.reopen().await?,
        };
        let config = established.settings.tunnel.clone();
        let (to_iface, rx) = mpsc::channel(256);
        let (tx, from_iface) = mpsc::channel(256);
        let probe = Arc::new(Notify::new());
        let stop = Arc::new(Notify::new());
        let says_goodbye = established.says_goodbye();
        let hopeless = Arc::new(OnceLock::new());
        let (probing, stopping, over, doubted) = (probe.clone(), stop.clone(), hopeless.clone(), self.doubted.clone());
        let (reopens_with, starts_at) = (self.reopens_with.clone(), self.starts_at.clone());
        let task = tokio::spawn(async move {
            let reason = run(&mut established, &over, probing, stopping, to_iface, from_iface).await;
            let login = established.renewal.reopens_with();
            // O token, em geral, só vale no gateway que o deu.
            let same = login.as_ref().filter(|login| login.is_token).map(|_| First::Same);
            *starts_at.lock().unwrap() = established.first.or(same).map(|first| (established.remote.clone(), established.address, first));
            *reopens_with.lock().unwrap() = login;
            // Quem desiste é o Engine: o gateway está vivo e, por UDP, só sabe da saída pelo aviso.
            if over.get().is_some() && established.says_goodbye() {
                let _ = tokio::time::timeout(GOODBYE_TIMEOUT, established.say_goodbye()).await;
            }
            let unanswered = established.sending().is_unanswered();
            let renewal = &established.renewal;
            // O 2.4 recusa sem dizer nada: segue vivo e nunca usa a chave nova. Há quem feche a conexão.
            let suspect = renewal.unused || (established.channel.link.hung_up() && established.awaits_verdict());
            let refusal = renewal.refusal().filter(|_| suspect && !renewal.login.password.is_empty() && over.get().is_none());
            if let Some(refusal) = refusal {
                // Um login em silêncio repetiria a senha, se foi ela que não serviu.
                let _ = over.set(refusal);
                return format!("{}: it may have refused the login when the keys were renewed; {}", reason, renewal.connect_again());
            }
            match &established.other_cipher {
                Some(doubt) if unanswered => {
                    // Uma queda assim também pode ser só da rede. Na segunda seguida, a cifra é a suspeita.
                    if doubted.swap(true, Ordering::Relaxed) {
                        let _ = over.set(Hopeless::Tunnel);
                    }
                    format!("{}: {}", reason, doubt)
                }
                _ => {
                    doubted.store(false, Ordering::Relaxed);
                    reason
                }
            }
        });
        let tunnel = Tunnel::new(task, probe).with_hopeless(hopeless);
        let tunnel = if reopened { tunnel.with_pause() } else { tunnel };
        Ok((config, Packets { tx, rx }, if says_goodbye { tunnel.with_stop(stop) } else { tunnel }))
    }

    /// A despedida vai pelo túnel. Aqui ela só falta se ele ainda não foi aberto.
    async fn logout(&self) -> Result<(), String> {
        let established = self.established.lock().unwrap().take();
        match established {
            Some(mut e) if e.says_goodbye() => e.say_goodbye().await,
            _ => Ok(()),
        }
    }
}
