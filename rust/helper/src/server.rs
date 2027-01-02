use std::future::Future;
use std::io;
use std::path::Path;
use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::broadcast::error::RecvError;

use crate::engine::Credentials;
use crate::net::{self, SystemOs};
use crate::protocol::{Frame, FrameKind, Request, Response, PROTOCOL_VERSION};
use crate::session::{Event, Session};

#[cfg_attr(windows, path = "server/windows.rs")]
pub mod system;

use system::Peer;

/// Decide se quem conectou pode usar o canal.
pub type Authorizer = Arc<dyn Fn(&Peer) -> bool + Send + Sync>;

/// Onde o Helper escuta, no canal que o sistema tem. A implementação real é a de `system::bind`.
pub trait Listener: Send + 'static {
    type Connection: Connection;
    /// Espera o próximo cliente.
    fn accept(&mut self) -> impl Future<Output = io::Result<Self::Connection>> + Send;
}

/// A conexão de um cliente.
pub trait Connection: AsyncRead + AsyncWrite + Send + 'static {
    /// Quem está do outro lado, segundo o sistema.
    fn peer(&self) -> io::Result<Peer>;
}

/// Atende até `shutdown` voltar; aí encerra a sessão ativa antes de sair, para não deixar
/// DNS e rotas aplicados com o Helper parado.
pub async fn run(shutdown: impl Future<Output = ()>) -> Result<(), Box<dyn std::error::Error>> {
    let address = Path::new(system::SOCKET_PATH);
    let listener = system::bind(address)?;
    log::info!("Listening on {}", address.display());
    let session = Arc::new(Session::new(Arc::new(SystemOs::default())));
    let watched = session.clone();
    tokio::spawn(async move { net::watch::run(|| watched.network_changed()).await });
    tokio::select! {
        _ = serve(listener, session.clone(), system::authorizer()) => {}
        _ = shutdown => session.shutdown().await,
    }
    system::unbind(address);
    Ok(())
}

/// Cada conexão roda numa task própria, para um cliente lento não travar o accept.
pub async fn serve(mut listener: impl Listener, session: Arc<Session>, authorizer: Authorizer) {
    loop {
        match listener.accept().await {
            Ok(stream) => {
                let session = session.clone();
                let authorizer = authorizer.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(stream, session, authorizer).await {
                        log::error!("Connection error: {}", e);
                    }
                });
            }
            Err(e) => {
                log::error!("Accept error: {}", e);
            }
        }
    }
}

async fn refuse(writer: &mut (impl AsyncWrite + Unpin), peer: &Peer) -> Result<(), Box<dyn std::error::Error>> {
    log::warn!("Refused {}", peer);
    write_line(writer, &Response::error("Unauthorized".to_string())).await
}

async fn handle_connection(
    stream: impl Connection,
    session: Arc<Session>,
    authorizer: Authorizer,
) -> Result<(), Box<dyn std::error::Error>> {
    let peer = stream.peer()?;
    let (reader, mut writer) = tokio::io::split(stream);

    if !authorizer(&peer) {
        return refuse(&mut writer, &peer).await;
    }

    let mut lines = BufReader::new(reader).lines();

    // A primeira linha já é uma requisição. Ela pode trazer a senha, por isso nunca vai ao log.
    let Some(first) = lines.next_line().await? else {
        return Ok(());
    };
    if first.trim().is_empty() {
        return Ok(());
    }
    let parsed = serde_json::from_str::<Value>(first.trim());

    // Assina antes de responder para não perder eventos, e começa pelo estado atual.
    // A conexão é longa, então a autorização é reavaliada a cada requisição e a cada
    // evento: o usuário do console pode mudar (troca rápida de usuário) depois do accept.
    let mut events = session.subscribe();
    write_frame(&mut writer, FrameKind::Event, &Event::State(session.state())).await?;
    let mut pending = Some(parsed);
    loop {
        let parsed = match pending.take() {
            Some(p) => p,
            None => tokio::select! {
                line = lines.next_line() => match line? {
                    Some(l) if l.trim().is_empty() => continue,
                    Some(l) => serde_json::from_str::<Value>(&l),
                    None => return Ok(()),
                },
                event = events.recv() => {
                    match event {
                        Ok(e) => {
                            if !authorizer(&peer) {
                                return refuse(&mut writer, &peer).await;
                            }
                            write_frame(&mut writer, FrameKind::Event, &e).await?
                        }
                        Err(RecvError::Lagged(n)) => log::warn!("Client lagged, {} events dropped", n),
                        Err(RecvError::Closed) => return Ok(()),
                    }
                    continue;
                }
            },
        };
        if !authorizer(&peer) {
            return refuse(&mut writer, &peer).await;
        }
        let response = handle_request(&session, parsed);
        write_frame(&mut writer, FrameKind::Response, &response).await?;
    }
}

fn handle_request(session: &Arc<Session>, parsed: serde_json::Result<Value>) -> Response {
    let request = parsed
        .map_err(|e| format!("Invalid request: {}", e))
        .and_then(Request::from_value);
    match request {
        Ok(Request::Status) => Response::ok(Some(session.state())),
        Ok(Request::Version) => Response::version(env!("CARGO_PKG_VERSION")),
        Ok(Request::Disconnect) => {
            session.disconnect();
            Response::ok(None)
        }
        Ok(Request::Cancel) => {
            session.cancel();
            Response::ok(None)
        }
        Ok(Request::Connect { profile, password, otp, private_key, control_key, auto_reconnect }) => match session.connect(*profile, Credentials { password, otp, private_key, control_key }, auto_reconnect) {
            Ok(()) => Response::ok(None),
            Err(e) => Response::error(e),
        },
        Ok(Request::Otp { otp }) => match session.answer_otp(&otp) {
            Ok(()) => Response::ok(None),
            Err(e) => Response::error(e),
        },
        Err(msg) => Response::error(msg),
    }
}

async fn write_line<T: Serialize>(
    writer: &mut (impl AsyncWrite + Unpin),
    value: &T,
) -> Result<(), Box<dyn std::error::Error>> {
    let json = serde_json::to_string(value)?;
    log::debug!("Responding: {}", json);
    writer.write_all(json.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    Ok(())
}

async fn write_frame<T: Serialize>(
    writer: &mut (impl AsyncWrite + Unpin),
    kind: FrameKind,
    body: &T,
) -> Result<(), Box<dyn std::error::Error>> {
    write_line(writer, &Frame { v: PROTOCOL_VERSION, kind, body }).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Event;
    use crate::testing::{allow_all, connect, start};
    use serde_json::json;
    use std::sync::atomic::Ordering;

    #[tokio::test]
    async fn version_reports_the_helper_version() {
        let (path, _s) = start(allow_all()).await;
        let mut c = connect(&path).await;
        c.send(json!({"v": 2, "cmd": "version"})).await;
        c.recv().await.unwrap(); // evento inicial de estado
        assert_eq!(
            c.recv().await.unwrap(),
            json!({"v": 2, "type": "response", "ok": true, "version": env!("CARGO_PKG_VERSION")})
        );
    }

    #[tokio::test]
    async fn request_without_protocol_version_is_an_error() {
        let (path, _s) = start(allow_all()).await;
        let mut c = connect(&path).await;
        c.send(json!({"cmd": "status"})).await;
        c.recv().await.unwrap(); // evento inicial de estado
        let r = c.recv().await.unwrap();
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("version"));
    }

    #[tokio::test]
    async fn status_reports_disconnected_after_initial_state_event() {
        let (path, _s) = start(allow_all()).await;
        let mut c = connect(&path).await;
        c.send(json!({"v": 2, "cmd": "status"})).await;
        assert_eq!(
            c.recv().await.unwrap(),
            json!({"v": 2, "type": "event", "event": "state", "state": "disconnected"})
        );
        assert_eq!(
            c.recv().await.unwrap(),
            json!({"v": 2, "type": "response", "ok": true, "state": "disconnected"})
        );
    }

    #[tokio::test]
    async fn connection_stays_open_and_receives_events() {
        let (path, session) = start(allow_all()).await;
        let mut c = connect(&path).await;
        c.send(json!({"v": 2, "cmd": "status"})).await;
        c.recv().await.unwrap();
        c.recv().await.unwrap();

        session.emit(Event::Log { line: "hello".into() });
        assert_eq!(
            c.recv().await.unwrap(),
            json!({"v": 2, "type": "event", "event": "log", "line": "hello"})
        );

        // A mesma conexão continua atendendo requisições.
        c.send(json!({"v": 2, "cmd": "status"})).await;
        assert_eq!(c.recv().await.unwrap()["type"], "response");
    }

    #[tokio::test]
    async fn disconnect_without_session_is_a_noop() {
        let (path, _s) = start(allow_all()).await;
        let mut c = connect(&path).await;
        c.send(json!({"v": 2, "cmd": "disconnect"})).await;
        c.recv().await.unwrap(); // evento inicial de estado
        assert_eq!(
            c.recv().await.unwrap(),
            json!({"v": 2, "type": "response", "ok": true})
        );
        let log = c.recv().await.unwrap();
        assert_eq!(log["event"], "log");
        assert!(log["line"].as_str().unwrap().contains("no active session"));
    }

    #[tokio::test]
    async fn rejects_bad_requests_without_closing() {
        let (path, _s) = start(allow_all()).await;
        let mut c = connect(&path).await;
        c.send(json!({"v": 2, "cmd": "status"})).await;
        c.recv().await.unwrap();
        c.recv().await.unwrap();

        c.send(json!({"v": 2, "cmd": "nope"})).await;
        let r = c.recv().await.unwrap();
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().starts_with("Invalid request"));

        c.send(json!({"v": 3, "cmd": "status"})).await;
        let r = c.recv().await.unwrap();
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("version"));

        c.send(json!({"v": 2, "cmd": "status"})).await;
        assert_eq!(c.recv().await.unwrap()["ok"], true);
    }

    #[tokio::test]
    async fn unauthorized_peer_is_refused() {
        let (path, _s) = start(Arc::new(|_| false)).await;
        let mut c = connect(&path).await;
        c.send(json!({"v": 2, "cmd": "status"})).await;
        assert_eq!(
            c.recv().await.unwrap(),
            json!({"ok": false, "error": "Unauthorized"})
        );
        assert!(c.recv().await.is_none());
    }

    #[tokio::test]
    async fn request_is_refused_when_authorization_is_revoked_mid_connection() {
        use std::sync::atomic::AtomicBool;
        let allowed = Arc::new(AtomicBool::new(true));
        let a = allowed.clone();
        let (path, _s) = start(Arc::new(move |_| a.load(Ordering::SeqCst))).await;
        let mut c = connect(&path).await;
        c.send(json!({"v": 2, "cmd": "status"})).await;
        c.recv().await.unwrap();
        assert_eq!(c.recv().await.unwrap()["ok"], true);

        // Troca rápida de usuário: o peer deixa de ser o usuário do console.
        allowed.store(false, Ordering::SeqCst);
        c.send(json!({"v": 2, "cmd": "disconnect"})).await;
        assert_eq!(
            c.recv().await.unwrap(),
            json!({"ok": false, "error": "Unauthorized"})
        );
        assert!(c.recv().await.is_none());
    }

    #[tokio::test]
    async fn events_stop_when_authorization_is_revoked_mid_connection() {
        use std::sync::atomic::AtomicBool;
        let allowed = Arc::new(AtomicBool::new(true));
        let a = allowed.clone();
        let (path, session) = start(Arc::new(move |_| a.load(Ordering::SeqCst))).await;
        let mut c = connect(&path).await;
        c.send(json!({"v": 2, "cmd": "status"})).await;
        c.recv().await.unwrap();
        c.recv().await.unwrap();

        allowed.store(false, Ordering::SeqCst);
        session.emit(Event::Log { line: "secret".into() });
        assert_eq!(
            c.recv().await.unwrap(),
            json!({"ok": false, "error": "Unauthorized"})
        );
        assert!(c.recv().await.is_none());
    }
}
