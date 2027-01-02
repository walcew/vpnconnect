//! Cliente do protocolo do Helper: a GUI e a CLI usam o mesmo.
//!
//! Comandos vão em conexões curtas (uma resposta por comando, erro síncrono);
//! os eventos de estado e de log chegam por uma conexão longa que reabre sozinha
//! se o Helper reiniciar.

use std::io::{BufRead, BufReader, Read, Write};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use data_encoding::BASE64;
use serde_json::{json, Value};

use crate::models::*;

#[cfg_attr(windows, path = "helper_client/windows.rs")]
pub(crate) mod system;

const TIMEOUT: Duration = Duration::from_secs(5);
pub const RECONNECT_MIN: Duration = Duration::from_secs(1);
pub const RECONNECT_MAX: Duration = Duration::from_secs(15);

/// A próxima espera de reconexão: o dobro da atual, até `RECONNECT_MAX`.
pub fn next_delay(delay: Duration) -> Duration {
    (delay * 2).min(RECONNECT_MAX)
}

/// O request `status`; o Helper começa a mandar os eventos depois dele.
pub fn status_request() -> Value {
    json!({"v": 2, "cmd": "status"})
}

/// A recusa do uid sai sem envelope (`refuse` em helper/src/server.rs).
pub fn is_uid_refusal(frame: &Value) -> bool {
    frame["type"].as_str().is_none() && frame["ok"] == false
}

pub enum Incoming {
    /// `question` só vem no `disconnected` de um login que a pessoa pode destravar; `cause` só no
    /// `disconnected` de uma sessão que caiu ou expirou.
    State { state: ConnectionState, question: Option<Question>, cause: Option<Cause> },
    /// A sessão expira em `expires_at` (RFC 3339); o Helper avisa uma vez, com antecedência.
    Expiring(String),
    Log(String),
    Bandwidth(Totals),
}

/// O que a pessoa precisa decidir para o login que falhou passar na próxima tentativa.
#[derive(Debug, Clone, PartialEq)]
pub enum Question {
    /// Confiar ou não no certificado que o gateway apresentou: o sha256 dele.
    Certificate(String),
    /// Qual destas opções de login usar, na ordem do gateway.
    LoginOption(Vec<LoginOption>),
}

impl Question {
    pub(crate) fn parse(frame: &Value) -> Option<Self> {
        if let Some(digest) = frame["cert_digest"].as_str().filter(|d| is_sha256_hex(d)) {
            return Some(Self::Certificate(digest.to_string()));
        }
        let options: Vec<LoginOption> = serde_json::from_value(frame["login_options"].clone()).ok()?;
        (!options.is_empty()).then_some(Self::LoginOption(options))
    }
}

/// `cause` do `disconnected`: por que uma sessão conectada caiu, ou `LoginFailed` se o gateway
/// recusou o login.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Cause {
    TunnelDropped,
    Expired,
    LoginFailed,
}

impl Cause {
    /// Valor desconhecido (de um Helper mais novo) vira None: sem notificação.
    pub(crate) fn parse(v: &Value) -> Option<Self> {
        match v.as_str()? {
            "tunnel-dropped" => Some(Self::TunnelDropped),
            "expired" => Some(Self::Expired),
            "login-failed" => Some(Self::LoginFailed),
            _ => None,
        }
    }
}

/// Totais acumulados da sessão, contados pelo Engine.
#[derive(Clone, Copy)]
pub struct Totals {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Por que um comando ao Helper falhou. Vira `String` (a mesma mensagem) onde a GUI só mostra o erro.
#[derive(Debug)]
pub enum HelperError {
    /// Socket ausente ou inacessível, ou conexão que caiu sem resposta: o Helper não está rodando.
    Unavailable(String),
    /// O Helper recusou quem conectou; quem ele atende é o `system::WHO_CAN_USE`.
    Unauthorized,
    /// O Helper recebeu o comando e respondeu com erro.
    Refused(String),
}

impl std::fmt::Display for HelperError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(m) | Self::Refused(m) => f.write_str(m),
            Self::Unauthorized => write!(f, "Helper refused this user: {}", system::WHO_CAN_USE),
        }
    }
}

impl From<HelperError> for String {
    fn from(e: HelperError) -> Self {
        e.to_string()
    }
}

/// Caminho do socket do Helper; com `VPNCONNECT_TEST_HOME`, o `helper.sock` de lá.
pub fn socket_path() -> PathBuf {
    system::address(crate::paths::test_home())
}

/// Como o `connect` se autentica no gateway.
pub enum Credentials {
    Password { username: String, password: String },
    /// Pelo navegador externo, sem usuário nem senha.
    Saml,
    /// Sem `login` (usuário e senha), só com o certificado do Profile.
    OpenVpn { login: Option<(String, String)>, private_key: Option<Vec<u8>>, control_key: Option<Vec<u8>> },
}

/// Corpo do `connect`: senha, chaves e OTP só viajam aqui, nunca em argv. O OTP já vem normalizado por
/// `VpnProfile::otp_to_send`; sem ele e com o gateway oferecendo push, o Helper pede o push.
/// `dns_fallback_servers` é o DNS do sistema lido antes de conectar (vazio com o fallback
/// desligado); o Helper o usa, com os do Google, só se o gateway não mandar DNS.
/// `auto_reconnect` vem sempre das settings: o Helper trata a ausência como desligado.
pub fn connect_request(profile: &VpnProfile, creds: &Credentials, otp: Option<&str>, dns_fallback_servers: &[String], auto_reconnect: bool) -> Value {
    let mut req = json!({
        "v": 2,
        "cmd": "connect",
        "profile": {
            "id": profile.id,
            "engine": profile.engine,
            "host": profile.host,
            "port": profile.port,
            "auth": match creds {
                Credentials::Password { .. } | Credentials::OpenVpn { login: Some(_), .. } => "password",
                Credentials::Saml => "saml",
                Credentials::OpenVpn { login: None, .. } => "certificate",
            },
            "trusted_certs": profile.trusted_certs,
            "ignore_cert_errors": profile.ignore_cert_errors,
            "dns_match_domains": profile.dns_match_domains,
            "tunnel_routes": profile.tunnel_routes,
            "dns_fallback_servers": dns_fallback_servers,
            "realm": profile.realm,
        },
        "otp": otp,
        "auto_reconnect": auto_reconnect,
    });
    if let Credentials::Password { username, password } | Credentials::OpenVpn { login: Some((username, password)), .. } = creds {
        req["profile"]["username"] = json!(username);
        req["password"] = json!(password);
    }
    // As chaves são binárias: no JSON, vão em base64, como os certificados do bloco.
    if let Credentials::OpenVpn { private_key, control_key, .. } = creds {
        req["profile"]["openvpn"] = json!(profile.openvpn);
        req["private_key"] = json!(private_key.as_ref().map(|k| BASE64.encode(k)));
        req["control_key"] = json!(control_key.as_ref().map(|k| BASE64.encode(k)));
    }
    req
}

/// Uma conexão com o Helper, aberta por `system::open` no canal que o sistema tem.
pub(crate) trait Stream: Read + Write + Send {
    /// Quanto as próximas leituras esperam; o prazo que vence volta como `WouldBlock` ou `TimedOut`.
    /// Com a conexão fechada do outro lado, o que chegou antes ainda se lê.
    fn set_read_timeout(&self, wait: Duration);
}

fn open(path: &Path) -> Result<Box<dyn Stream>, HelperError> {
    system::open(path, TIMEOUT)
}

fn send(stream: &mut dyn Stream, cmd: &Value) -> Result<(), String> {
    writeln!(stream, "{}", cmd).map_err(|e| format!("Failed to send request: {}", e))
}

/// Uma conexão com o Helper: requests e, depois do primeiro, os eventos da sessão.
pub struct Channel {
    reader: BufReader<Box<dyn Stream>>,
    /// A linha em leitura; um prazo que vence no meio dela não perde o que já chegou.
    line: String,
}

impl Channel {
    pub fn open(path: &Path) -> Result<Self, HelperError> {
        Ok(Self { reader: BufReader::new(open(path)?), line: String::new() })
    }

    /// Envia `cmd` sem esperar a resposta; quem quer os eventos lê com [`Channel::next`].
    pub fn send(&mut self, cmd: &Value) -> Result<(), HelperError> {
        send(self.reader.get_mut().as_mut(), cmd).map_err(|e| match self.next(Duration::ZERO) {
            // Quem recusa responde e fecha sem ler o request: a recusa já está à espera, e só a escrita falhou.
            Ok(Some(frame)) if is_uid_refusal(&frame) => HelperError::Unauthorized,
            _ => HelperError::Unavailable(e),
        })
    }

    /// Envia `cmd` e devolve a resposta; eventos intercalados são descartados.
    pub fn request(&mut self, cmd: &Value) -> Result<Value, HelperError> {
        self.send(cmd)?;
        loop {
            let frame = self
                .next(TIMEOUT)?
                .ok_or_else(|| HelperError::Unavailable("Timed out waiting for the helper response".into()))?;
            check_refusal(&frame)?;
            if frame["type"] == "response" {
                return Ok(frame);
            }
        }
    }

    /// O próximo quadro em até `wait`; `None` se o prazo venceu antes.
    pub fn next(&mut self, wait: Duration) -> Result<Option<Value>, HelperError> {
        use HelperError::Unavailable;
        self.reader.get_ref().set_read_timeout(wait.max(Duration::from_millis(1)));
        match self.reader.read_line(&mut self.line) {
            Ok(0) => Err(Unavailable("Helper closed the connection".into())),
            Ok(_) => {
                let frame = serde_json::from_str(&self.line).map_err(|e| Unavailable(format!("Failed to parse response: {}", e)));
                self.line.clear();
                frame.map(Some)
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => Ok(None),
            Err(e) => Err(Unavailable(format!("Failed to read response: {}", e))),
        }
    }
}

fn check_refusal(frame: &Value) -> Result<(), HelperError> {
    if is_uid_refusal(frame) {
        return Err(HelperError::Unauthorized);
    }
    if frame["type"] == "response" && frame["ok"] != true {
        return Err(HelperError::Refused(frame["error"].as_str().unwrap_or("Unknown helper error").to_string()));
    }
    Ok(())
}

/// Envia um comando numa conexão curta e devolve a resposta.
fn request(path: &Path, cmd: &Value) -> Result<Value, HelperError> {
    Channel::open(path)?.request(cmd)
}

pub fn connect(path: &Path, profile: &VpnProfile, creds: &Credentials, otp: Option<&str>, dns_fallback_servers: &[String], auto_reconnect: bool) -> Result<(), HelperError> {
    request(path, &connect_request(profile, creds, otp, dns_fallback_servers, auto_reconnect)).map(|_| ())
}

/// Manda o OTP que o gateway pediu no meio do login (`waiting-otp`).
pub fn send_otp(path: &Path, otp: &str) -> Result<(), HelperError> {
    request(path, &json!({"v": 2, "cmd": "otp", "otp": otp})).map(|_| ())
}

pub fn disconnect(path: &Path) -> Result<(), HelperError> {
    request(path, &json!({"v": 2, "cmd": "disconnect"})).map(|_| ())
}

/// Quanto [`end_session`] espera pelo `disconnected` depois de pedir o `disconnect`. Curto nos testes
/// deste crate, que esperam o prazo vencer.
const END_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 30 });

/// O estado final de um [`end_session`], como o Helper o mandou.
pub enum SessionEnd {
    /// Não havia Sessão nem login.
    NoSession(Value),
    Ended(Value),
    /// O prazo venceu e a Sessão continua: a mensagem.
    StillActive(String),
}

/// Encerra a Sessão conectada ou o login pendente e espera o fim. Com `only`, só se for desse Profile:
/// a de outro não é tocada e conta como não haver Sessão. Sem ele, venha de onde vier.
pub fn end_session(path: &Path, only: Option<&str>) -> Result<SessionEnd, HelperError> {
    let mut channel = Channel::open(path)?;
    let current = channel.request(&status_request())?;
    let another = current["profile_id"].as_str().is_some_and(|id| only.is_some_and(|only| only != id));
    if current["state"] == "disconnected" || another {
        return Ok(SessionEnd::NoSession(current));
    }
    // Lê tudo em ordem: se a Sessão acabou nesse meio tempo, o `disconnected` pode vir antes da resposta.
    channel.send(&json!({"v": 2, "cmd": "disconnect"}))?;
    let deadline = Instant::now() + END_TIMEOUT;
    while let Some(frame) = channel.next(deadline.saturating_duration_since(Instant::now()))? {
        if frame["event"] == "state" && frame["state"] == "disconnected" {
            return Ok(SessionEnd::Ended(frame));
        }
        check_refusal(&frame)?;
    }
    // O Helper descarta eventos de um cliente que se atrasa, e o `disconnected` pode ser um deles.
    let current = channel.request(&status_request())?;
    if current["state"] == "disconnected" {
        return Ok(SessionEnd::Ended(current));
    }
    Ok(SessionEnd::StillActive(format!("The session is still {} after {} s", current["state"], END_TIMEOUT.as_secs())))
}

/// Versão do Helper instalado; `Err` se ele não está rodando.
pub fn version(path: &Path) -> Result<String, HelperError> {
    let resp = request(path, &json!({"v": 2, "cmd": "version"}))?;
    resp["version"].as_str().map(str::to_string).ok_or_else(|| HelperError::Unavailable("Helper returned no version".into()))
}

/// A resposta do `status` como o Helper a manda (envelope incluso).
pub fn status_frame(path: &Path) -> Result<Value, HelperError> {
    request(path, &status_request())
}

fn str_list(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// Converte o estado do contrato (evento ou resposta de `status`) no
/// `ConnectionState` que a GUI e a CLI consomem.
fn parse_state(v: &Value) -> Option<ConnectionState> {
    let text = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    Some(match v["state"].as_str()? {
        // `reason` presente = o Helper desconectou por um motivo (ex.: login recusado).
        "disconnected" => match v["reason"].as_str().filter(|r| !r.is_empty()) {
            Some(reason) => ConnectionState::Error { message: reason.to_string() },
            None => ConnectionState::Disconnected,
        },
        "connecting" => ConnectionState::Connecting { profile_id: text("profile_id"), resuming: v["resuming"].as_bool().unwrap_or(false) },
        "waiting-saml" => ConnectionState::WaitingSaml { profile_id: text("profile_id"), url: text("url") },
        "waiting-push" => ConnectionState::WaitingPush { profile_id: text("profile_id") },
        "waiting-otp" => ConnectionState::WaitingOtp { profile_id: text("profile_id"), prompt: text("prompt"), hidden: v["hidden"].as_bool().unwrap_or(false) },
        "connected" => ConnectionState::Connected {
            profile_id: text("profile_id"),
            ip: v["ip"].as_str().unwrap_or("unknown").to_string(),
            since: v["since"]
                .as_str()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(Utc::now),
            expires_at: v["expires_at"].as_str().and_then(|s| DateTime::parse_from_rfc3339(s).ok()).map(|d| d.with_timezone(&Utc)),
            dns_servers: str_list(&v["dns_servers"]),
            dns_domains: str_list(&v["dns_suffixes"]),
            full_tunnel: v["full_tunnel"].as_bool().unwrap_or(false),
        },
        _ => return None,
    })
}

pub fn parse_frame(frame: &Value) -> Option<Incoming> {
    match (frame["type"].as_str()?, frame["event"].as_str()) {
        ("event", Some("state")) | ("response", _) => {
            let (question, cause) = (Question::parse(frame), Cause::parse(&frame["cause"]));
            parse_state(frame).map(|state| Incoming::State { state, question, cause })
        }
        ("event", Some("expiring")) => frame["expires_at"].as_str().map(|t| Incoming::Expiring(t.to_string())),
        ("event", Some("log")) => frame["line"].as_str().map(|l| Incoming::Log(l.to_string())),
        ("event", Some("bandwidth")) => {
            Some(Incoming::Bandwidth(Totals { rx_bytes: frame["rx_bytes"].as_u64()?, tx_bytes: frame["tx_bytes"].as_u64()? }))
        }
        _ => None,
    }
}

/// Uma conexão longa: pede `status` e repassa estados e logs até ela cair.
/// `Err` só quando nem conectou.
fn listen_once(path: &Path, on: &mut impl FnMut(Watched)) -> Result<(), String> {
    let mut stream = open(path)?;
    send(stream.as_mut(), &status_request())?;
    on(Watched::Opened);
    for line in BufReader::new(stream).lines() {
        let Ok(line) = line else { break };
        if let Some(incoming) = serde_json::from_str(&line).ok().as_ref().and_then(parse_frame) {
            on(Watched::Frame(incoming));
        }
    }
    Ok(())
}

/// O que o canal de eventos de [`watch`] conta.
pub enum Watched {
    /// O canal abriu: o que vem a seguir é o estado de agora em diante.
    Opened,
    Frame(Incoming),
    /// Uma tentativa de abrir falhou: não há Helper no ar, nem Sessão, que vive no processo dele.
    Gone,
}

/// Mantém a conexão de eventos aberta, reabrindo com espera crescente (1s a 15s) quando o Helper some. A
/// queda que reabre logo não passa por [`Watched::Gone`]. A espera fica por conta de quem chama: `pause`
/// devolve `true` se foi interrompida porque vale tentar já, e a espera crescente recomeça; com `Break`,
/// ninguém mais ouve.
pub(crate) fn watch(path: &Path, mut pause: impl FnMut(Duration) -> ControlFlow<(), bool>, mut on: impl FnMut(Watched)) {
    let mut delay = RECONNECT_MIN;
    loop {
        delay = match listen_once(path, &mut on) {
            Ok(()) => RECONNECT_MIN,
            Err(e) => {
                on(Watched::Gone);
                log::debug!("Helper event channel unavailable: {}", e);
                next_delay(delay)
            }
        };
        match pause(delay) {
            ControlFlow::Continue(true) => delay = RECONNECT_MIN,
            ControlFlow::Continue(false) => {}
            ControlFlow::Break(()) => return,
        }
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::mpsc;
    use vpnconnect_fake_helper::channel;

    fn temp_socket_path() -> PathBuf {
        std::env::temp_dir().join(format!("ovg-{}.sock", &uuid::Uuid::new_v4().simple().to_string()[..8]))
    }

    /// Helper falso: cada conexão recebe `greeting` (linhas enviadas ao abrir, como o
    /// evento de estado inicial) e depois responde a cada comando com `reply(cmd)`.
    /// Os comandos recebidos vão para o canal devolvido.
    fn fake_helper(
        greeting: Vec<Value>,
        reply: impl Fn(&Value) -> Vec<Value> + Send + 'static,
    ) -> (PathBuf, mpsc::Receiver<Value>) {
        let path = temp_socket_path();
        let listener = channel::listen(&path).unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            loop {
                let mut stream = listener.accept().unwrap();
                for g in &greeting {
                    writeln!(stream, "{}", g).unwrap();
                }
                let tx = tx.clone();
                let reader = BufReader::new(stream.try_clone().unwrap());
                for line in reader.lines().map_while(Result::ok) {
                    let cmd: Value = serde_json::from_str(&line).unwrap();
                    for frame in reply(&cmd) {
                        writeln!(stream, "{}", frame).unwrap();
                    }
                    tx.send(cmd).unwrap();
                }
            }
        });
        (path, rx)
    }

    fn ok() -> Value {
        json!({"v": 2, "type": "response", "ok": true})
    }

    fn event(body: Value) -> Value {
        let mut frame = json!({"v": 2, "type": "event"});
        frame.as_object_mut().unwrap().extend(body.as_object().unwrap().clone());
        frame
    }

    fn password_creds() -> Credentials {
        Credentials::Password { username: "alice".into(), password: "s3cret".into() }
    }

    fn password_profile() -> VpnProfile {
        VpnProfile {
            id: "p1".into(),
            host: "vpn.example.com".into(),
            port: 443,
            username: Some("alice".into()),
            trusted_certs: vec!["abc".into()],
            dns_match_domains: vec!["corp.example.com".into()],
            tunnel_routes: vec!["10.0.0.0/8".into()],
            ..VpnProfile::default()
        }
    }

    #[test]
    fn a_refusal_that_closes_before_the_request_is_still_a_refusal() {
        let path = temp_socket_path();
        let listener = channel::listen(&path).unwrap();
        let helper = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap();
            writeln!(stream, "{}", vpnconnect_fake_helper::unauthorized()).unwrap();
            stream.close();
        });
        let mut channel = Channel::open(&path).unwrap();
        helper.join().unwrap();
        assert!(matches!(channel.request(&status_request()), Err(HelperError::Unauthorized)));
    }

    #[test]
    fn connect_sends_the_contract_json_with_credentials_in_the_body() {
        let (path, rx) = fake_helper(vec![], |_| vec![ok()]);
        connect(&path, &password_profile(), &password_creds(), None, &["192.168.0.1".to_string()], true).unwrap();
        assert_eq!(
            rx.recv().unwrap(),
            json!({
                "v": 2, "cmd": "connect",
                "profile": {
                    "id": "p1", "engine": "fortinet", "host": "vpn.example.com", "port": 443, "auth": "password",
                    "username": "alice", "trusted_certs": ["abc"], "ignore_cert_errors": false,
                    "dns_match_domains": ["corp.example.com"], "tunnel_routes": ["10.0.0.0/8"],
                    "dns_fallback_servers": ["192.168.0.1"], "realm": null
                },
                "password": "s3cret", "otp": null, "auto_reconnect": true
            })
        );
    }

    #[test]
    fn version_asks_the_helper_and_reads_its_answer() {
        let (path, rx) = fake_helper(vec![], |_| vec![json!({"v": 2, "type": "response", "ok": true, "version": "0.4.0"})]);
        assert_eq!(version(&path).unwrap(), "0.4.0");
        assert_eq!(rx.recv().unwrap(), json!({"v": 2, "cmd": "version"}));
    }

    #[test]
    fn version_fails_when_the_helper_is_not_running() {
        assert!(version(&temp_socket_path()).is_err());
    }

    #[test]
    fn connect_carries_the_profile_realm() {
        let (path, rx) = fake_helper(vec![], |_| vec![ok()]);
        let profile = VpnProfile { realm: Some("corp".into()), ..password_profile() };
        connect(&path, &profile, &password_creds(), None, &[], true).unwrap();
        assert_eq!(rx.recv().unwrap()["profile"]["realm"], "corp");
    }

    #[test]
    fn only_a_well_formed_digest_is_read_from_the_frame() {
        let frame = |d: &str| json!({"v": 2, "type": "event", "event": "state", "state": "disconnected", "reason": "x", "cert_digest": d});
        let digest = "ab".repeat(32);
        assert!(matches!(parse_frame(&frame(&digest)), Some(Incoming::State { question: Some(Question::Certificate(d)), .. }) if d == digest));
        assert!(matches!(parse_frame(&frame("not a digest")), Some(Incoming::State { question: None, .. })));
    }

    #[test]
    fn connect_sends_the_engine_of_a_checkpoint_profile() {
        let (path, rx) = fake_helper(vec![], |_| vec![ok()]);
        let profile = VpnProfile { engine: Engine::Checkpoint, auth_type: AuthType::Saml, username: None, ..password_profile() };
        connect(&path, &profile, &Credentials::Saml, None, &[], false).unwrap();
        let req = rx.recv().unwrap();
        assert_eq!((req["profile"]["engine"].clone(), req["profile"]["auth"].clone()), (json!("checkpoint"), json!("saml")));
    }

    #[test]
    fn connect_sends_the_otp_in_the_body() {
        let (path, rx) = fake_helper(vec![], |_| vec![ok()]);
        let mut profile = password_profile();
        profile.otp_required = true;
        connect(&path, &profile, &password_creds(), Some("123456"), &[], true).unwrap();
        assert_eq!(rx.recv().unwrap()["otp"], "123456");
    }

    #[test]
    fn helper_error_comes_back_as_err_even_after_events() {
        let (path, _rx) = fake_helper(
            vec![event(json!({"event": "state", "state": "disconnected"}))],
            |_| vec![json!({"v": 2, "type": "response", "ok": false, "error": "Invalid request: nope"})],
        );
        assert_eq!(String::from(disconnect(&path).unwrap_err()), "Invalid request: nope");
    }

    #[test]
    fn end_session_does_not_wait_for_a_session_that_ended_before_the_disconnect() {
        let ended = json!({"v": 2, "type": "response", "ok": true, "state": "disconnected"});
        let asked = std::sync::atomic::AtomicBool::new(false);
        let (path, _rx) = fake_helper(vec![], move |cmd| match cmd["cmd"].as_str() {
            Some("status") if !asked.swap(true, std::sync::atomic::Ordering::Relaxed) => {
                vec![json!({"v": 2, "type": "response", "ok": true, "state": "connected"})]
            }
            Some("status") => vec![ended.clone()],
            // O evento do fim sai antes da resposta, e nenhum outro vem depois.
            _ => vec![event(json!({"event": "state", "state": "disconnected"})), ok()],
        });
        let (tx, done) = mpsc::channel();
        std::thread::spawn(move || tx.send(matches!(end_session(&path, None), Ok(SessionEnd::Ended(_)))));
        assert_eq!(done.recv_timeout(Duration::from_secs(5)), Ok(true));
    }

    #[test]
    fn status_returns_the_connected_state() {
        let (path, _rx) = fake_helper(vec![], |_| {
            vec![json!({"v": 2, "type": "response", "ok": true, "state": "connected",
                "profile_id": "p1", "ip": "10.0.0.2", "since": "2026-01-01T10:00:00Z",
                "dns_servers": ["10.0.0.1"], "dns_suffixes": ["corp.example.com"], "expires_at": "2026-01-01T18:00:00Z", "full_tunnel": true})]
        });
        match parse_state(&status_frame(&path).unwrap()).unwrap() {
            ConnectionState::Connected { profile_id, ip, dns_servers, dns_domains, since, expires_at, full_tunnel } => {
                assert_eq!((profile_id.as_str(), ip.as_str()), ("p1", "10.0.0.2"));
                assert!(full_tunnel);
                assert_eq!(dns_servers, ["10.0.0.1"]);
                assert_eq!(dns_domains, ["corp.example.com"]);
                assert_eq!(since.to_rfc3339(), "2026-01-01T10:00:00+00:00");
                assert_eq!(expires_at.map(|at| at.to_rfc3339()).as_deref(), Some("2026-01-01T18:00:00+00:00"));
            }
            other => panic!("unexpected state: {:?}", other),
        }
    }

    #[test]
    fn parse_state_maps_every_kind() {
        assert!(matches!(parse_state(&json!({"state": "disconnected"})), Some(ConnectionState::Disconnected)));
        assert!(matches!(
            parse_state(&json!({"state": "disconnected", "reason": "Login failed"})),
            Some(ConnectionState::Error { message }) if message == "Login failed"
        ));
        assert!(matches!(
            parse_state(&json!({"state": "connecting", "profile_id": "p1"})),
            Some(ConnectionState::Connecting { profile_id, .. }) if profile_id == "p1"
        ));
        assert!(matches!(
            parse_state(&json!({"state": "waiting-push", "profile_id": "p1"})),
            Some(ConnectionState::WaitingPush { profile_id }) if profile_id == "p1"
        ));
        assert!(parse_state(&json!({"state": "weird"})).is_none());
    }

    /// Os quadros do canal de eventos, com a espera de verdade entre as tentativas.
    fn run_events(path: PathBuf) -> mpsc::Receiver<Incoming> {
        let (tx, events) = mpsc::channel();
        let pause = |delay| {
            std::thread::sleep(delay);
            ControlFlow::Continue(false)
        };
        std::thread::spawn(move || {
            watch(&path, pause, |watched| {
                if let Watched::Frame(incoming) = watched {
                    let _ = tx.send(incoming);
                }
            })
        });
        events
    }

    #[test]
    fn event_channel_syncs_status_and_forwards_events() {
        let greeting = vec![event(json!({"event": "state", "state": "connecting", "profile_id": "p1"}))];
        let (path, rx) = fake_helper(greeting, |cmd| match cmd["cmd"].as_str() {
            Some("status") => vec![
                json!({"v": 2, "type": "response", "ok": true, "state": "disconnected"}),
                event(json!({"event": "log", "line": "hello"})),
            ],
            _ => vec![],
        });
        let events = run_events(path.clone());

        let next = || events.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!(matches!(next(), Incoming::State { state: ConnectionState::Connecting { .. }, .. }));
        // A resposta do `status` pedido ao abrir sincroniza o estado.
        assert!(matches!(next(), Incoming::State { state: ConnectionState::Disconnected, .. }));
        assert!(matches!(next(), Incoming::Log(l) if l == "hello"));
        assert_eq!(rx.recv().unwrap()["cmd"], "status");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn event_channel_reopens_when_the_helper_comes_back() {
        // Helper ausente no início; sobe depois e o canal conecta sozinho.
        let path = temp_socket_path();
        let events = run_events(path.clone());
        std::thread::sleep(Duration::from_millis(300));

        let listener = channel::listen(&path).unwrap();
        std::thread::spawn(move || {
            let mut s = listener.accept().unwrap();
            writeln!(s, "{}", event(json!({"event": "state", "state": "disconnected"}))).unwrap();
            std::thread::sleep(Duration::from_secs(1));
        });
        assert!(matches!(
            events.recv_timeout(Duration::from_secs(5)).unwrap(),
            Incoming::State { state: ConnectionState::Disconnected, .. }
        ));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn saml_connect_sends_no_username_or_password() {
        let (path, rx) = fake_helper(vec![], |_| vec![ok()]);
        let profile = VpnProfile { auth_type: AuthType::Saml, username: None, ..password_profile() };
        connect(&path, &profile, &Credentials::Saml, None, &[], false).unwrap();
        assert_eq!(
            rx.recv().unwrap(),
            json!({
                "v": 2, "cmd": "connect",
                "profile": {
                    "id": "p1", "engine": "fortinet", "host": "vpn.example.com", "port": 443, "auth": "saml",
                    "trusted_certs": ["abc"], "ignore_cert_errors": false,
                    "dns_match_domains": ["corp.example.com"], "tunnel_routes": ["10.0.0.0/8"],
                    "dns_fallback_servers": [], "realm": null
                },
                "otp": null, "auto_reconnect": false
            })
        );
    }

    #[test]
    fn waiting_saml_becomes_waiting_saml_with_the_url() {
        let frame = event(json!({"event": "state", "state": "waiting-saml", "profile_id": "p1", "url": "https://vpn/remote/saml/start?redirect=1"}));
        assert!(matches!(
            parse_frame(&frame),
            Some(Incoming::State { state: ConnectionState::WaitingSaml { profile_id, url }, .. })
                if profile_id == "p1" && url == "https://vpn/remote/saml/start?redirect=1"
        ));
    }

    #[test]
    fn cause_and_expiring_are_read_from_the_frames() {
        let frame = event(json!({"event": "state", "state": "disconnected", "reason": "Session expired", "cause": "expired"}));
        assert!(matches!(parse_frame(&frame), Some(Incoming::State { cause: Some(Cause::Expired), .. })));
        let frame = event(json!({"event": "state", "state": "disconnected", "reason": "Login failed: x", "cause": "login-failed"}));
        assert!(matches!(parse_frame(&frame), Some(Incoming::State { cause: Some(Cause::LoginFailed), .. })));
        let frame = event(json!({"event": "state", "state": "disconnected", "reason": "x", "cause": "something-new"}));
        assert!(matches!(parse_frame(&frame), Some(Incoming::State { cause: None, .. })));
        let frame = event(json!({"event": "expiring", "expires_at": "2026-01-01T10:00:00Z"}));
        assert!(matches!(parse_frame(&frame), Some(Incoming::Expiring(t)) if t == "2026-01-01T10:00:00Z"));
    }
}
