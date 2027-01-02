//! Apoio aos testes no seam da sessão: cliente do socket, fake da camada de SO, apoio comum
//! dos gateways falsos (TLS e HTTP) e gateways Fortinet, Check Point e OpenVPN falsos.

pub mod fake_checkpoint;
pub mod fake_gateway;
pub mod fake_openvpn;
pub mod fake_os;
pub mod fake_server;
pub mod weak_certs;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, Lines};

use tokio_rustls::rustls::RootCertStore;

use crate::engine::Tuning;
use crate::server::{serve, system, Authorizer};
use crate::session::{Reconnect, Session};
use crate::tls::CertTrust;
use fake_os::FakeOs;

static NEXT: AtomicU32 = AtomicU32::new(0);

/// Serializa os testes que escutam ou testam o `sso_port` do `FakeGateway`: com um de cada
/// vez, nenhum outro teste prende a porta que um deles espera achar livre ou fechada.
pub static SAML_PORTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub struct Client {
    lines: Lines<BufReader<Box<dyn AsyncRead + Send + Unpin>>>,
    writer: Box<dyn AsyncWrite + Send + Unpin>,
}

impl Client {
    pub async fn send(&mut self, msg: Value) {
        let _ = self.writer.write_all(format!("{}\n", msg).as_bytes()).await;
    }

    /// Próxima linha do servidor, ou None no EOF.
    pub async fn recv(&mut self) -> Option<Value> {
        let line = tokio::time::timeout(Duration::from_secs(5), self.lines.next_line())
            .await
            .expect("timeout waiting for the server")
            .unwrap()?;
        Some(serde_json::from_str(&line).unwrap())
    }

    /// Próximo quadro que não é evento de log nem de banda, que chegam a qualquer momento.
    pub async fn recv_skipping_logs(&mut self) -> Value {
        loop {
            let v = self.recv().await.expect("server closed the connection");
            if v["event"] != "log" && v["event"] != "bandwidth" {
                return v;
            }
        }
    }
}

/// O prazo de autenticação conta do início do login, `waited` segundos antes do `since`, mais o que o próprio login
/// levou: alguns, numa máquina carregada.
pub fn assert_counts_from_the_login(state: &Value, auth_timeout: u64, waited: i64) {
    let at = |key: &str| chrono::DateTime::parse_from_rfc3339(state[key].as_str().unwrap()).unwrap();
    let login = auth_timeout as i64 - (at("expires_at") - at("since")).num_seconds();
    assert!((waited..waited + 60).contains(&login), "{}: {}", login, state);
}

/// Sobe o servidor num endereço temporário (nunca no do Helper instalado) com o fake de SO.
pub async fn start(authorizer: Authorizer) -> (PathBuf, Arc<Session>) {
    start_server(authorizer, Arc::new(FakeOs::default())).await
}

/// Servidor sem checagem de uid com o fake de SO dado, que volta para inspeção.
pub async fn start_with_os(os: FakeOs) -> (PathBuf, Arc<Session>, Arc<FakeOs>) {
    let os = Arc::new(os);
    let (path, session) = start_server(allow_all(), os.clone()).await;
    (path, session, os)
}

/// Servidor com o fake de SO padrão e a validação de certificado usando estas raízes em vez das do sistema.
pub async fn start_with_roots(roots: RootCertStore) -> (PathBuf, Arc<Session>) {
    start_session(allow_all(), Session::with_trust(Arc::new(FakeOs::default()), CertTrust::with_roots(roots))).await
}

/// Como `start_with_os`, com um prazo curto para o push.
pub async fn start_with_push_timeout(timeout: Duration) -> (PathBuf, Arc<Session>, Arc<FakeOs>) {
    let os = Arc::new(FakeOs::default());
    let (path, session) = start_session(allow_all(), Session::new(os.clone()).with_tuning(Tuning { push_timeout: Some(timeout), ..Default::default() })).await;
    (path, session, os)
}

/// Como `start_with_os`, com a banda emitida neste intervalo em vez de a cada segundo.
pub async fn start_with_bandwidth_interval(interval: Duration) -> (PathBuf, Arc<Session>, Arc<FakeOs>) {
    let os = Arc::new(FakeOs::default());
    let (path, session) = start_session(allow_all(), Session::new(os.clone()).with_bandwidth_interval(interval)).await;
    (path, session, os)
}

/// Como `start_with_os`, com o keepalive do Engine e a conferência do relógio neste intervalo em vez de a cada 10 s.
pub async fn start_with_keepalive(interval: Duration) -> (PathBuf, Arc<Session>, Arc<FakeOs>) {
    let os = Arc::new(FakeOs::default());
    let session = Session::new(os.clone()).with_tuning(Tuning { keepalive: Some(interval), ..Default::default() }).with_clock_check(interval);
    let (path, session) = start_session(allow_all(), session).await;
    (path, session, os)
}

async fn start_server(authorizer: Authorizer, os: Arc<FakeOs>) -> (PathBuf, Arc<Session>) {
    start_session(authorizer, Session::new(os)).await
}

pub async fn start_session(authorizer: Authorizer, session: Session) -> (PathBuf, Arc<Session>) {
    let path = system::temp_address(&format!("ovg-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let listener = system::bind(&path).unwrap();
    let session = Arc::new(session);
    tokio::spawn(serve(listener, session.clone(), authorizer));
    (path, session)
}

pub async fn connect(path: &PathBuf) -> Client {
    let (r, writer) = tokio::io::split(system::connect(path).await.unwrap());
    Client { lines: BufReader::new(Box::new(r) as _).lines(), writer: Box::new(writer) }
}

/// Cliente já com o evento inicial de estado lido.
pub async fn client(path: &PathBuf) -> Client {
    let mut c = connect(path).await;
    c.send(json!({"v": 2, "cmd": "status"})).await;
    assert_eq!(c.recv_skipping_logs().await["state"], "disconnected");
    assert_eq!(c.recv_skipping_logs().await["type"], "response");
    c
}

/// Manda o `disconnect` e devolve o estado `disconnected` que vem depois.
pub async fn disconnect(c: &mut Client) -> Value {
    c.send(json!({"v": 2, "cmd": "disconnect"})).await;
    loop {
        let v = c.recv_skipping_logs().await;
        if v["type"] == "response" {
            assert_eq!(v["ok"], true);
        } else if v["state"] == "disconnected" {
            return v;
        }
    }
}

/// Prazos curtos da Reconexão automática; o `stable` de produção deixa as quedas de um teste na mesma janela.
pub fn quick_reconnect() -> Reconnect {
    Reconnect { window: Duration::from_secs(5), first_wait: Duration::from_millis(50), max_wait: Duration::from_millis(200), ..Reconnect::default() }
}

pub fn allow_all() -> Authorizer {
    Arc::new(|_| true)
}
