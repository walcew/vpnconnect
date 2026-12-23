//! Helper falso roteirizado, dos testes de ponta a ponta da CLI e dos testes da fachada. Só entra
//! como `dev-dependency`: não faz parte de nenhum build.
//!
//! Escuta no socket do diretório de teste e fala o protocolo v2 como o Helper real: cada
//! conexão recebe primeiro o evento `state` com o estado atual e depois, a cada request, os
//! quadros que o roteiro do teste devolver (a `response` e os eventos que vierem depois).
//! Com [`FakeHelper::emit`] o teste muda o estado, e todas as conexões abertas recebem o evento.
//! Os requests recebidos ficam registrados para o teste conferir.

use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

type Script = dyn Fn(&Value) -> Vec<Value> + Send + Sync;

/// Solto, fecha o socket e as conexões: as threads dele não passam do teste.
pub struct FakeHelper {
    socket: PathBuf,
    requests: Arc<Mutex<Vec<Value>>>,
    live: Arc<Mutex<Live>>,
}

/// O estado atual e as conexões que já o receberam, sob o mesmo lock: nenhuma perde uma mudança.
struct Live {
    state: Value,
    streams: Vec<UnixStream>,
    closed: bool,
}

impl Live {
    fn change(&mut self, new: Value) {
        for stream in &mut self.streams {
            write(stream, &state(new.clone()));
        }
        self.state = new;
    }
}

impl Drop for FakeHelper {
    fn drop(&mut self) {
        self.live.lock().unwrap_or_else(|e| e.into_inner()).closed = true;
        self.drop_connections();
        // Acorda o `accept`, que então vê o fim.
        let _ = UnixStream::connect(&self.socket);
    }
}

impl FakeHelper {
    /// Sobe o Helper em `socket` com o estado `state` (o corpo do evento, ex.
    /// `{"state": "disconnected"}`). `script` responde a cada request com a lista de quadros.
    pub fn start(socket: &Path, state: Value, script: impl Fn(&Value) -> Vec<Value> + Send + Sync + 'static) -> Self {
        let listener = UnixListener::bind(socket).unwrap();
        let live = Arc::new(Mutex::new(Live { state, streams: Vec::new(), closed: false }));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let script: Arc<Script> = Arc::new(script);
        let helper = Self { socket: socket.to_path_buf(), requests: requests.clone(), live: live.clone() };
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                if live.lock().unwrap().closed {
                    break;
                }
                let (live, script, log) = (live.clone(), script.clone(), requests.clone());
                std::thread::spawn(move || {
                    let reader = BufReader::new(stream.try_clone().unwrap());
                    let mut greeted = false;
                    for line in reader.lines().map_while(Result::ok) {
                        let request: Value = serde_json::from_str(&line).unwrap();
                        // Como o Helper real: o estado atual sai antes da primeira resposta.
                        if !greeted {
                            greeted = true;
                            let mut live = live.lock().unwrap();
                            if live.closed {
                                return;
                            }
                            write(&mut stream, &event(state_event(&live.state)));
                            live.streams.push(stream.try_clone().unwrap());
                        }
                        log.lock().unwrap().push(request.clone());
                        for frame in script(&request) {
                            // `hang_up()` fecha a conexão, como um Helper que reinicia.
                            if frame.is_null() {
                                let _ = stream.shutdown(Shutdown::Both);
                                return;
                            }
                            if frame == current_state() {
                                let live = live.lock().unwrap();
                                write(&mut stream, &response(live.state.clone()));
                                continue;
                            }
                            if let Some(new) = frame.get("become") {
                                live.lock().unwrap().change(new.clone());
                                continue;
                            }
                            write(&mut stream, &frame);
                        }
                    }
                });
            }
        });
        helper
    }

    /// Helper que responde `status` com o estado atual, `version` com a versão e o resto com ok.
    /// Como no real, o `connect` aceito já deixa o estado em `connecting`.
    pub fn with_state(socket: &Path, state: Value) -> Self {
        Self::start(socket, state, |req| match req["cmd"].as_str() {
            Some("status") => vec![current_state()],
            Some("version") => vec![response(json!({"version": env!("CARGO_PKG_VERSION")}))],
            Some("connect") => {
                vec![change_to(json!({"state": "connecting", "profile_id": req["profile"]["id"]})), response(json!({}))]
            }
            _ => vec![response(json!({}))],
        })
    }

    /// Muda o estado e manda o evento a todas as conexões abertas.
    pub fn emit(&self, new: Value) {
        self.live.lock().unwrap().change(new);
    }

    /// Manda o evento só à conexão aberta mais antiga, a do canal de eventos do cliente, sem mudar o
    /// estado: para o teste decidir a ordem entre ele e a resposta a um request.
    pub fn emit_to_watcher(&self, new: Value) {
        write(&mut self.live.lock().unwrap().streams[0], &state(new));
    }

    /// Manda um quadro qualquer a todas as conexões abertas.
    pub fn broadcast(&self, frame: Value) {
        for stream in &mut self.live.lock().unwrap().streams {
            write(stream, &frame);
        }
    }

    /// Fecha as conexões abertas, como um Helper que reinicia; quem reabrir recebe o estado atual.
    pub fn drop_connections(&self) {
        for stream in self.live.lock().unwrap_or_else(|e| e.into_inner()).streams.drain(..) {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    /// Helper sem sessão, na versão do app: `status` responde `disconnected` e o `connect`
    /// responde ok seguido dos quadros de `after_connect` (o roteiro da sessão).
    pub fn idle(socket: &Path, after_connect: Vec<Value>) -> Self {
        let idle = json!({"state": "disconnected"});
        Self::start(socket, idle.clone(), move |req| match req["cmd"].as_str() {
            Some("status") => vec![response(idle.clone())],
            Some("version") => vec![response(json!({"version": env!("CARGO_PKG_VERSION")}))],
            Some("connect") => [vec![response(json!({}))], after_connect.clone()].concat(),
            _ => vec![response(json!({}))],
        })
    }

    pub fn requests(&self) -> Vec<Value> {
        self.requests.lock().unwrap().clone()
    }

    /// Os `cmd` dos requests recebidos, em ordem.
    pub fn commands(&self) -> Vec<String> {
        self.requests().iter().map(|r| r["cmd"].as_str().unwrap_or_default().to_string()).collect()
    }

    /// Espera até 5 s pelo request `cmd`.
    pub fn wait_for(&self, cmd: &str) {
        for _ in 0..100 {
            if self.commands().iter().any(|c| c == cmd) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("no {cmd} request; got {:?}", self.commands());
    }
}

/// Um quadro numa escrita só, para o de outra thread não entrar no meio.
fn write(stream: &mut UnixStream, frame: &Value) {
    let _ = stream.write_all(format!("{frame}\n").as_bytes());
}

fn state_event(state: &Value) -> Value {
    let mut body = json!({"event": "state"});
    body.as_object_mut().unwrap().extend(state.as_object().unwrap().clone());
    body
}

/// `response` com `ok: true` e os campos de `body`.
pub fn response(body: Value) -> Value {
    let mut frame = json!({"v": 2, "type": "response", "ok": true});
    frame.as_object_mut().unwrap().extend(body.as_object().unwrap().clone());
    frame
}

/// `event` com os campos de `body` (que leva o `event`).
pub fn event(body: Value) -> Value {
    let mut frame = json!({"v": 2, "type": "event"});
    frame.as_object_mut().unwrap().extend(body.as_object().unwrap().clone());
    frame
}

/// `response` com `ok: false` e o erro.
pub fn refusal(error: &str) -> Value {
    json!({"v": 2, "type": "response", "ok": false, "error": error})
}

/// Evento `state` com os campos de `body` (que leva o `state`).
pub fn state(body: Value) -> Value {
    event(state_event(&body))
}

/// A recusa do Helper a um uid que não é root nem o usuário do console: sai sem envelope.
pub fn unauthorized() -> Value {
    json!({"ok": false, "error": "Unauthorized"})
}

/// Um quadro especial do roteiro: o Helper fecha esta conexão ao chegar nele.
pub fn hang_up() -> Value {
    Value::Null
}

/// Um quadro especial do roteiro: a resposta com o estado atual, escrita sob o lock dele para não
/// chegar depois de uma mudança mais nova.
pub fn current_state() -> Value {
    json!("current state")
}

/// Um quadro especial do roteiro: muda o estado neste ponto, como [`FakeHelper::emit`].
pub fn change_to(state: Value) -> Value {
    json!({"become": state})
}
