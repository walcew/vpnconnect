//! O Engine Check Point no seam da sessão: cliente do socket, sessão real, `FakeOs` e gateway
//! Check Point falso. O navegador é simulado chamando o listener de login.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::engine::{Tuning, TunnelError};
use crate::net::Route;
use crate::checkpoint::slim::DISCONNECT_CODE;
use crate::session::Session;
use crate::testing::fake_checkpoint::*;
use crate::testing::fake_gateway::{FakeGateway, GatewayOptions, PASSWORD, PROFILE_ID};
use crate::testing::fake_os::{FakeOs, OsCall};
use crate::testing::{allow_all, client, disconnect, quick_reconnect, start_session, Client, SAML_PORTS};

/// Sessão com o listener de login na porta do gateway falso; `bandwidth` encurta o intervalo da banda.
async fn start(gw: &FakeCheckpoint, bandwidth: Option<Duration>) -> (PathBuf, Arc<FakeOs>) {
    start_tuned(gw, bandwidth, Tuning::default()).await
}

/// `start` com prazos encurtados; a porta do listener é sempre a do gateway falso.
async fn start_tuned(gw: &FakeCheckpoint, bandwidth: Option<Duration>, tuning: Tuning) -> (PathBuf, Arc<FakeOs>) {
    let (path, os, _session) = start_built(gw, tuning, |s| match bandwidth {
        Some(interval) => s.with_bandwidth_interval(interval),
        None => s,
    })
    .await;
    (path, os)
}

/// Sessão com `tuning` e a porta do listener do gateway falso; `build` acrescenta o resto (relógio,
/// conferência do relógio). Devolve também a sessão, para injetar a troca de rede.
async fn start_built(gw: &FakeCheckpoint, tuning: Tuning, build: impl FnOnce(Session) -> Session) -> (PathBuf, Arc<FakeOs>, Arc<Session>) {
    let os = Arc::new(FakeOs::default());
    let session = build(Session::new(os.clone()).with_tuning(Tuning { login_port: Some(gw.login_port), ..tuning }));
    let (path, session) = start_session(allow_all(), session).await;
    (path, os, session)
}

fn connect_cmd(profile: Value) -> Value {
    json!({"v": 2, "cmd": "connect", "profile": profile})
}

/// Manda `<linha> HTTP/1.1` ao listener de login, como o navegador, e devolve a resposta.
async fn browser(port: u16, line: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!("{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/html\r\n\r\n", line, port);
    s.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut resp)).await.unwrap().unwrap();
    String::from_utf8_lossy(&resp).into_owned()
}

/// Conecta pelo IdP: espera o `waiting-saml`, entrega o código no listener e devolve o estado
/// `connected` com todos os quadros vistos até ele.
async fn idp_connect(c: &mut Client, gw: &FakeCheckpoint, profile: Value) -> (Value, Vec<Value>) {
    idp_connect_with(c, gw, connect_cmd(profile)).await
}

/// `idp_connect` com este `connect`.
async fn idp_connect_with(c: &mut Client, gw: &FakeCheckpoint, cmd: Value) -> (Value, Vec<Value>) {
    c.send(cmd).await;
    let mut frames = Vec::new();
    loop {
        let v = c.recv().await.expect("server closed the connection");
        frames.push(v.clone());
        if v["state"] == "waiting-saml" {
            assert_eq!(v, json!({"v": 2, "type": "event", "event": "state", "state": "waiting-saml", "profile_id": PROFILE_ID, "url": IDP_URL}));
            let resp = browser(gw.login_port, &format!("GET /{}", IDP_CODE)).await;
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "{}", resp);
        }
        if v["state"] == "connected" {
            assert!(frames.iter().any(|f| f["state"] == "waiting-saml"), "connected without waiting-saml");
            return (v, frames);
        }
        assert_ne!(v["state"], "disconnected", "{}", v);
    }
}

fn route(addr: &str, mask: &str) -> Route {
    Route { addr: addr.parse().unwrap(), mask: mask.parse().unwrap() }
}

#[tokio::test]
async fn idp_login_connects_and_applies_the_gateway_network_without_leaking_secrets() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let (state, mut frames) = idp_connect(&mut c, &gw, gw.profile()).await;

    assert_eq!(state["profile_id"], PROFILE_ID);
    assert_eq!(state["ip"], ASSIGNED_IP.to_string());
    assert_eq!(state["dns_servers"], json!(DNS.map(|d| d.to_string())));
    assert_eq!(state["dns_suffixes"], json!(DNS_SUFFIXES));
    let since = chrono::DateTime::parse_from_rfc3339(state["since"].as_str().unwrap()).unwrap();
    let expires = chrono::DateTime::parse_from_rfc3339(state["expires_at"].as_str().unwrap()).unwrap();
    // O prazo conta do início do login, um pouco antes do `since`; os dois truncados em segundos.
    let ttl = (expires - since).num_seconds();
    assert!(ttl == AUTH_TIMEOUT as i64 || ttl == AUTH_TIMEOUT as i64 - 1, "{}", ttl);

    // O protocolo não dá par: o próprio IP do túnel; sem MTU anunciado, 1350.
    let mut calls = vec![OsCall::AddGatewayRoute(IpAddr::V4(Ipv4Addr::LOCALHOST)), OsCall::Up { ip: ASSIGNED_IP, peer: ASSIGNED_IP, mtu: 1350 }];
    calls.extend(ROUTES.iter().map(|(a, m)| OsCall::AddRoute(route(a, m))));
    calls.push(OsCall::SetDns { servers: DNS.to_vec(), suffixes: DNS_SUFFIXES.map(String::from).to_vec(), global: false });
    assert_eq!(os.calls(), calls);

    // As faixas vêm do `ClientSettings` da sessão autenticada; a do próprio gateway é ignorada.
    let settings = gw.requests().into_iter().find(|r| r.text("RequestHeader:type") == Some("ClientSettings")).expect("no ClientSettings request");
    assert_eq!(settings.text("RequestHeader:session_id"), Some("5e55-0001"));
    assert_eq!(settings.text("RequestHeader:protocol_version"), Some("100"));
    assert_eq!(settings.get("RequestData").and_then(|d| d.name()), Some("ClientSettings"));
    assert!(frames.iter().any(|f| f["line"] == "ignoring advertised route 127.0.0.1/255.255.255.255: it is the gateway's own address"), "no ignoring log");

    // O listener fecha depois do código.
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", gw.login_port)).await.is_err());

    // O Engine se declara cliente macOS.
    let login = gw.requests().into_iter().find(|r| r.text("RequestHeader:type") == Some("UserPass")).expect("no login request");
    assert_eq!(login.text("RequestData:selectedLoginOption"), Some(LOGIN_OPTION));
    assert_eq!(login.text("RequestData:client_logging_data:os_name"), Some("macOS"));
    assert_eq!(login.text("RequestData:client_logging_data:client_name"), Some("VPN Connect"));

    // O signout também não pode vazar: todos os quadros até o `disconnected`, logs inclusive.
    c.send(json!({"v": 2, "cmd": "disconnect"})).await;
    loop {
        let v = c.recv().await.expect("server closed the connection");
        frames.push(v.clone());
        if v["state"] == "disconnected" {
            break;
        }
    }
    assert_eq!(gw.logouts(), 1);
    // O 699 do gateway ao `Signout` depois do túnel não é falha do logout.
    assert!(frames.iter().any(|f| f["line"] == "logged out"), "no signout log");
    assert!(frames.iter().any(|f| f["line"].as_str().is_some_and(|l| l.contains("return code 699"))), "no 699 log");
    let secrets = [ACTIVE_KEY.to_string(), crate::checkpoint::sexp::obfuscate(ACTIVE_KEY.as_bytes()), IDP_CODE.to_string()];
    for f in &frames {
        for secret in &secrets {
            assert!(!f.to_string().contains(secret.as_str()), "secret leaked: {}", f);
        }
    }
}

#[tokio::test]
async fn huge_gateway_timeouts_are_capped_and_the_tunnel_comes_up() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions { huge_timeouts: true, ..Default::default() }).await;
    let (path, _os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let (state, frames) = idp_connect(&mut c, &gw, gw.profile()).await;
    let since = chrono::DateTime::parse_from_rfc3339(state["since"].as_str().unwrap()).unwrap();
    let expires = chrono::DateTime::parse_from_rfc3339(state["expires_at"].as_str().unwrap()).unwrap();
    let ttl = (expires - since).num_seconds();
    assert!((30 * 24 * 3600 - 1..=30 * 24 * 3600).contains(&ttl), "{}", ttl);
    for name in ["authentication", "keepalive"] {
        assert!(frames.iter().any(|f| f["line"].as_str().is_some_and(|l| l.contains(name) && l.contains("capped"))), "no cap log for {}", name);
    }
    assert_eq!(disconnect(&mut c).await["state"], "disconnected");
}

/// Rotas aplicadas, na ordem.
fn added_routes(os: &FakeOs) -> Vec<Route> {
    os.calls().into_iter().filter_map(|c| if let OsCall::AddRoute(r) = c { Some(r) } else { None }).collect()
}

#[tokio::test]
async fn hello_reply_ranges_join_the_client_settings_ranges_without_duplicates() {
    let _ports = SAML_PORTS.lock().await;
    let (_gw, mut c, os, _, _) = connected(CheckpointOptions { hello_range: true, ..Default::default() }, Tuning::default(), |s| s).await;
    assert_eq!(added_routes(&os), ROUTES.map(|(a, m)| route(a, m)));
    assert_eq!(disconnect(&mut c).await["state"], "disconnected");
}

#[tokio::test]
async fn refused_client_settings_without_hello_ranges_fails_the_connect_and_signs_out() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions { refuse_client_settings: true, ..Default::default() }).await;
    let (mut c, os) = waiting(&gw, Tuning::default()).await;
    assert!(browser(gw.login_port, &format!("GET /{}", IDP_CODE)).await.starts_with("HTTP/1.1 200 OK"));
    let mut lines = Vec::new();
    let state = loop {
        let v = c.recv().await.expect("server closed the connection");
        match v["line"].as_str() {
            Some(l) => lines.push(l.to_string()),
            None if v["event"] == "state" => break v,
            None => {}
        }
    };
    assert_eq!(state["state"], "disconnected", "{}", state);
    assert!(state["reason"].as_str().unwrap().contains("Could not get the network ranges from the gateway"), "{}", state);
    assert!(os.calls().is_empty(), "{:?}", os.calls());
    assert_eq!(gw.logouts(), 1);
    // Sem despedida pelo túnel, o 699 do `Signout` continua falha do logout.
    assert!(gw.farewell().await.is_none());
    assert!(lines.iter().any(|l| l.starts_with("logout failed") && l.contains("699")), "{:?}", lines);
}

#[tokio::test]
async fn refused_client_settings_with_hello_ranges_keeps_the_hello_routes() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions { hello_range: true, refuse_client_settings: true, ..Default::default() }).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let (_, frames) = idp_connect(&mut c, &gw, gw.profile()).await;
    assert_eq!(added_routes(&os), ROUTES.map(|(a, m)| route(a, m)));
    assert!(frames.iter().any(|f| f["line"].as_str().is_some_and(|l| l.starts_with("using the hello_reply ranges only"))), "no fallback log");
    assert_eq!(disconnect(&mut c).await["state"], "disconnected");
}

#[tokio::test]
async fn client_settings_without_ranges_and_no_hello_ranges_fails_the_connect_and_signs_out() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions { settings_ranges: Some(vec![]), ..Default::default() }).await;
    let (mut c, os) = waiting(&gw, Tuning::default()).await;
    assert!(browser(gw.login_port, &format!("GET /{}", IDP_CODE)).await.starts_with("HTTP/1.1 200 OK"));
    let state = next_state(&mut c).await;
    assert_eq!(state["state"], "disconnected", "{}", state);
    assert_eq!(state["reason"], "The gateway announced no network ranges for the tunnel", "{}", state);
    assert!(os.calls().is_empty(), "{:?}", os.calls());
    assert_eq!(gw.logouts(), 1);
}

#[tokio::test]
async fn ranges_starting_in_zero_slash_eight_are_dropped_with_a_log() {
    let _ports = SAML_PORTS.lock().await;
    let mut ranges = RANGES.to_vec();
    ranges.push(("0.0.0.1", "255.255.255.255"));
    let gw = FakeCheckpoint::start(CheckpointOptions { settings_ranges: Some(ranges), ..Default::default() }).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let (_, frames) = idp_connect(&mut c, &gw, gw.profile()).await;
    assert_eq!(added_routes(&os), ROUTES.map(|(a, m)| route(a, m)));
    assert!(frames.iter().any(|f| f["line"] == "ignoring advertised range 0.0.0.1-255.255.255.255: it starts in 0.0.0.0/8"), "no ignoring log");
    assert_eq!(disconnect(&mut c).await["state"], "disconnected");
}

#[test]
fn range_routes_drop_repeats_and_refuse_too_many_ranges_or_routes() {
    let log: crate::LogFn = Arc::new(|_| {});
    let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
    let repeated = [(ip("10.1.0.0"), ip("10.1.255.255")), (ip("10.1.0.0"), ip("10.1.255.255")), (ip("10.1.0.0"), ip("10.1.0.255"))];
    let routes = super::range_routes(&repeated, &log).unwrap();
    assert_eq!(routes, [route("10.1.0.0", "255.255.0.0"), route("10.1.0.0", "255.255.255.0")]);

    let many = vec![(ip("10.0.0.1"), ip("10.0.0.1")); 1025];
    assert!(super::range_routes(&many, &log).unwrap_err().contains("more than the limit of 1024"));
    // Cada faixa .1–.254 vira 14 blocos: 300 faixas passam de 4096 rotas.
    let wide: Vec<_> = (0..300u32).map(|i| (Ipv4Addr::from(0x0a00_0001 + (i << 8)), Ipv4Addr::from(0x0a00_00fe + (i << 8)))).collect();
    assert!(super::range_routes(&wide, &log).unwrap_err().contains("more than 4096 routes"));
}

#[test]
fn gateway_error_message_is_cut_and_stripped_of_control_characters() {
    use crate::checkpoint::sexp::{obfuscate, Sexp};
    use crate::engine::LoginError;
    let message = format!("bad\x1b[31m\nlogin{}", "x".repeat(1000));
    let data = Sexp::obj("", vec![("authn_status", Sexp::val("done")), ("error_message", Sexp::val(obfuscate(message.as_bytes())))]);
    let Err(LoginError::Refused(reason)) = super::CheckPoint::auth_step(&data) else { panic!("not a refusal") };
    assert!(reason.starts_with("Login failed: bad[31mlogin"), "{}", reason);
    assert!(!reason.chars().any(char::is_control) && reason.len() < 250, "{}", reason);
}

#[tokio::test]
async fn profile_match_domains_replace_the_gateway_suffixes() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let mut profile = gw.profile();
    profile["dns_match_domains"] = json!(["intra.example"]);
    let (state, _) = idp_connect(&mut c, &gw, profile).await;
    assert_eq!(state["dns_servers"], json!(DNS.map(|d| d.to_string())));
    assert_eq!(state["dns_suffixes"], json!(["intra.example"]));
    assert!(os.calls().contains(&OsCall::SetDns { servers: DNS.to_vec(), suffixes: vec!["intra.example".into()], global: false }));
}

#[tokio::test]
async fn profile_networks_replace_the_gateway_ranges() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let mut profile = gw.profile();
    profile["tunnel_routes"] = json!(["192.0.2.0/24"]);
    let (state, _) = idp_connect(&mut c, &gw, profile).await;
    assert_eq!(added_routes(&os), [route("192.0.2.0", "255.255.255.0")]);
    assert_eq!(state["full_tunnel"], false, "{}", state);
}

/// Próximo evento de banda, como (rx, tx).
async fn next_bandwidth(c: &mut Client) -> (u64, u64) {
    loop {
        let v = c.recv().await.expect("server closed the connection");
        if v["event"] == "bandwidth" {
            return (v["rx_bytes"].as_u64().unwrap(), v["tx_bytes"].as_u64().unwrap());
        }
    }
}

#[tokio::test]
async fn ip_packets_flow_both_ways_and_bandwidth_counts_them() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (path, os) = start(&gw, Some(Duration::from_millis(50))).await;
    let mut c = client(&path).await;
    idp_connect(&mut c, &gw, gw.profile()).await;
    let mut iface = os.take_packets();

    let outbound = vec![0x45; 100];
    iface.tx.send(outbound.clone()).await.unwrap();
    assert_eq!(gw.recv_ip().await, outbound);
    let inbound = vec![0x45, 0, 0, 40, 9, 8, 7, 6];
    gw.send_ip(inbound.clone());
    assert_eq!(tokio::time::timeout(Duration::from_secs(5), iface.rx.recv()).await.unwrap(), Some(inbound));
    // Um tick pode cair entre os dois sentidos; o total final é o que importa.
    loop {
        let (rx, tx) = next_bandwidth(&mut c).await;
        assert!(rx <= 8 && tx <= 100, "{} {}", rx, tx);
        if (rx, tx) == (8, 100) {
            break;
        }
    }
}

#[tokio::test]
async fn disconnect_signs_out_at_the_gateway_and_tears_everything_down() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    idp_connect(&mut c, &gw, gw.profile()).await;
    let state = disconnect(&mut c).await;
    assert_eq!(state, json!({"v": 2, "type": "event", "event": "state", "state": "disconnected"}));
    assert_eq!(gw.logouts(), 1);
    // Como o cpyvpn: `disconnect` pelo túnel antes do `Signout`, que o gateway responde com 699.
    // O falso só registra o `Signout` depois do fim do túnel, e o `disconnect` na leitura dele.
    let tail: Vec<_> = gw.requests().iter().rev().take(2).map(|r| r.text("RequestHeader:type").or(r.name()).unwrap_or_default().to_string()).collect();
    assert_eq!(tail, ["Signout", "disconnect"]);
    assert_eq!(gw.farewell().await.unwrap().text("code"), Some(DISCONNECT_CODE));
    assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
    assert_eq!(os.saved_state(), None);
    assert!(os.calls().contains(&OsCall::Down) && os.calls().contains(&OsCall::RemoveDns));
}

#[tokio::test]
async fn mute_gateway_on_signout_does_not_hold_the_disconnect() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions { mute_logout: true, ..Default::default() }).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    idp_connect(&mut c, &gw, gw.profile()).await;
    let started = Instant::now();
    let state = disconnect(&mut c).await;
    assert!(started.elapsed() < Duration::from_millis(2500), "took {:?}", started.elapsed());
    assert!(state.get("reason").is_none(), "{}", state);
    assert_eq!(gw.logouts(), 1);
    assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
}

/// Pior caso da user story 32 da #43: despedida travada num túnel que o gateway parou de ler e
/// `Signout` sem resposta. Despedida e logout dividem o prazo do logout, como antes da despedida.
#[tokio::test]
async fn stuck_farewell_and_mute_signout_do_not_hold_the_disconnect() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions { mute_logout: true, ..Default::default() }).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    idp_connect(&mut c, &gw, gw.profile()).await;
    let iface = os.take_packets();
    gw.stop_reading();
    // Tráfego até o buffer de envio encher; a despedida fica atrás dele.
    tokio::spawn(async move { while iface.tx.send(vec![0x45; 1300]).await.is_ok() {} });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = Instant::now();
    let state = disconnect(&mut c).await;
    assert!(started.elapsed() < Duration::from_millis(2500), "took {:?}", started.elapsed());
    assert!(state.get("reason").is_none(), "{}", state);
    assert_eq!(gw.logouts(), 1);
    assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
}

#[tokio::test]
async fn untrusted_certificate_is_refused_with_its_digest() {
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let mut profile = gw.profile();
    profile["trusted_certs"] = json!(["00"]);
    c.send(connect_cmd(profile)).await;
    let state = loop {
        let v = c.recv_skipping_logs().await;
        if v["state"] == "disconnected" {
            break v;
        }
    };
    assert!(state["reason"].as_str().unwrap().contains(&gw.digest), "{}", state);
    assert_eq!(state["cert_digest"], gw.digest);
    assert!(state.get("cause").is_none(), "{}", state);
    assert!(gw.requests().is_empty());
    assert!(os.calls().is_empty());
}

/// Responde a um `connect` com o erro, sem estado novo.
async fn refused(c: &mut Client, cmd: Value) -> String {
    c.send(cmd).await;
    let r = c.recv_skipping_logs().await;
    assert_eq!(r["type"], "response", "{}", r);
    assert_eq!(r["ok"], false, "{}", r);
    r["error"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn checkpoint_connect_is_refused_while_a_fortinet_session_is_active() {
    let fortinet = FakeGateway::start(GatewayOptions::default()).await;
    let checkpoint = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (path, _os) = start(&checkpoint, None).await;
    let mut c = client(&path).await;
    c.send(json!({"v": 2, "cmd": "connect", "profile": fortinet.profile(), "password": PASSWORD})).await;
    loop {
        if c.recv_skipping_logs().await["state"] == "connected" {
            break;
        }
    }
    assert!(refused(&mut c, connect_cmd(checkpoint.profile())).await.contains("already active"));
    assert!(checkpoint.requests().is_empty());
}

#[tokio::test]
async fn fortinet_connect_is_refused_while_a_checkpoint_session_is_active() {
    let _ports = SAML_PORTS.lock().await;
    let fortinet = FakeGateway::start(GatewayOptions::default()).await;
    let checkpoint = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (path, _os) = start(&checkpoint, None).await;
    let mut c = client(&path).await;
    idp_connect(&mut c, &checkpoint, checkpoint.profile()).await;
    let cmd = json!({"v": 2, "cmd": "connect", "profile": fortinet.profile(), "password": PASSWORD});
    assert!(refused(&mut c, cmd).await.contains("already active"));
    assert!(fortinet.realms().is_empty(), "the Fortinet login started");
}

/// Sem `engine` o Profile é Fortinet: é o que toda a suíte da sessão já exercita.
#[tokio::test]
async fn unknown_engine_is_an_invalid_request() {
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let mut profile = gw.profile();
    profile["engine"] = json!("ipsec");
    let error = refused(&mut c, connect_cmd(profile)).await;
    assert!(error.contains("Invalid request") && error.contains("ipsec"), "{}", error);
    assert!(gw.requests().is_empty());
    assert!(os.calls().is_empty());
}

#[tokio::test]
async fn password_profile_without_a_user_name_is_refused_before_any_login() {
    let gw = FakeCheckpoint::start(password_options()).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let mut profile = gw.password_profile();
    profile["username"] = json!("  ");
    let error = refused(&mut c, password_connect_cmd(profile, CP_PASSWORD)).await;
    assert!(error.contains("needs a user name"), "{}", error);
    assert!(gw.requests().is_empty());
    assert!(os.calls().is_empty());
}

// ---- Login por senha, com o OTP que o gateway pede ----

fn password_options() -> CheckpointOptions {
    CheckpointOptions { login_options: Some(vec![("vpn_Corp_Pass", "password"), (PASSWORD_OPTION, "password"), (LOGIN_OPTION, "identity_provider")]), ..Default::default() }
}

fn password_connect_cmd(profile: Value, password: &str) -> Value {
    json!({"v": 2, "cmd": "connect", "profile": profile, "password": password})
}

fn otp_cmd(otp: &str) -> Value {
    json!({"v": 2, "cmd": "otp", "otp": otp})
}

/// Conecta por senha até o `waiting-otp`; devolve o estado e os quadros vistos.
async fn waiting_otp(gw: &FakeCheckpoint, tuning: Tuning) -> (Client, Arc<FakeOs>, Value) {
    let (path, os) = start_tuned(gw, None, tuning).await;
    let mut c = client(&path).await;
    let state = next_state_after(&mut c, password_connect_cmd(gw.password_profile(), CP_PASSWORD)).await;
    (c, os, state)
}

/// Manda o OTP e devolve a resposta.
async fn answer(c: &mut Client, otp: &str) -> Value {
    c.send(otp_cmd(otp)).await;
    loop {
        let v = c.recv_skipping_logs().await;
        if v["type"] == "response" {
            return v;
        }
    }
}

#[tokio::test]
async fn password_login_waits_for_the_emailed_otp_and_connects_without_leaking_secrets() {
    let gw = FakeCheckpoint::start(password_options()).await;
    let (mut c, os, state) = waiting_otp(&gw, Tuning::default()).await;
    assert_eq!(state, json!({"v": 2, "type": "event", "event": "state", "state": "waiting-otp", "profile_id": PROFILE_ID, "prompt": OTP_PROMPT}));
    let login = gw.requests().into_iter().find(|r| r.text("RequestHeader:type") == Some("UserPass")).expect("no login request");
    assert_eq!(login.text("RequestData:selectedLoginOption"), Some(PASSWORD_OPTION));

    assert_eq!(answer(&mut c, &format!(" {} ", EMAIL_OTP)).await["ok"], true);
    let mut frames = Vec::new();
    let connected = loop {
        let v = c.recv().await.expect("server closed the connection");
        frames.push(v.clone());
        if v["state"] == "connected" {
            break v;
        }
        assert_ne!(v["state"], "disconnected", "{}", v);
    };
    assert!(frames.iter().any(|f| f["state"] == "connecting"), "the OTP did not move the session back to connecting");
    assert_eq!(connected["ip"], ASSIGNED_IP.to_string());
    assert!(!os.calls().is_empty());
    // Senha e OTP nunca saem em evento nem em log.
    let seen = frames.iter().map(Value::to_string).collect::<String>();
    for secret in [CP_PASSWORD, EMAIL_OTP] {
        assert!(!seen.contains(secret), "{} leaked: {}", secret, seen);
    }
}

#[tokio::test]
async fn wrong_password_is_login_failed_without_asking_for_an_otp() {
    let gw = FakeCheckpoint::start(password_options()).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let state = next_state_after(&mut c, password_connect_cmd(gw.password_profile(), "wrong")).await;
    assert_eq!(state["state"], "disconnected", "{}", state);
    assert!(state["reason"].as_str().unwrap().contains("Wrong user name or password"), "{}", state);
    assert_eq!(state["cause"], "login-failed", "{}", state);
    assert!(os.calls().is_empty());
}

#[tokio::test]
async fn wrong_otp_is_login_failed() {
    let gw = FakeCheckpoint::start(password_options()).await;
    let (mut c, os, state) = waiting_otp(&gw, Tuning::default()).await;
    assert_eq!(state["state"], "waiting-otp", "{}", state);
    assert_eq!(answer(&mut c, "000000").await["ok"], true);
    let state = loop {
        let v = next_state(&mut c).await;
        if v["state"] != "connecting" {
            break v;
        }
    };
    assert_eq!(state["state"], "disconnected", "{}", state);
    assert_eq!(state["cause"], "login-failed", "{}", state);
    assert!(os.calls().is_empty());
}

#[tokio::test]
async fn otp_without_a_login_waiting_for_one_is_refused() {
    let gw = FakeCheckpoint::start(password_options()).await;
    let (path, _os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let resp = answer(&mut c, EMAIL_OTP).await;
    assert_eq!(resp["ok"], false);
    assert!(resp["error"].as_str().unwrap().contains("No login is waiting for an OTP"), "{}", resp);
}

#[tokio::test]
async fn invalid_otp_is_refused_and_the_login_keeps_waiting() {
    let gw = FakeCheckpoint::start(password_options()).await;
    let (mut c, _os, state) = waiting_otp(&gw, Tuning::default()).await;
    assert_eq!(state["state"], "waiting-otp", "{}", state);
    for bad in ["", "   ", "12\n34", "código", &"1".repeat(257)] {
        let resp = answer(&mut c, bad).await;
        assert_eq!(resp["ok"], false, "{bad:?}");
        assert_eq!(resp["error"], "Invalid OTP", "{bad:?}");
    }
    assert_eq!(answer(&mut c, EMAIL_OTP).await["ok"], true);
    loop {
        let v = next_state(&mut c).await;
        assert_ne!(v["state"], "disconnected", "{}", v);
        if v["state"] == "connected" {
            break;
        }
    }
}

#[tokio::test]
async fn cancel_while_waiting_for_the_otp_ends_the_login() {
    let gw = FakeCheckpoint::start(password_options()).await;
    let (mut c, os, _state) = waiting_otp(&gw, Tuning::default()).await;
    c.send(json!({"v": 2, "cmd": "cancel"})).await;
    assert_eq!(c.recv_skipping_logs().await["ok"], true);
    assert_eq!(next_state(&mut c).await, json!({"v": 2, "type": "event", "event": "state", "state": "disconnected"}));
    assert!(!answer(&mut c, EMAIL_OTP).await["ok"].as_bool().unwrap());
    assert!(os.calls().is_empty());
}

#[tokio::test]
async fn otp_wait_times_out_with_a_clear_reason() {
    let gw = FakeCheckpoint::start(password_options()).await;
    let (mut c, os, _state) = waiting_otp(&gw, Tuning { login_timeout: Some(Duration::from_millis(300)), ..Default::default() }).await;
    let state = next_state(&mut c).await;
    assert_eq!(state["state"], "disconnected");
    assert!(state["reason"].as_str().unwrap().contains("No OTP was entered within 0.3 s"), "{}", state);
    assert!(state.get("cause").is_none(), "{}", state);
    assert!(os.calls().is_empty());
}

#[tokio::test]
async fn several_password_options_without_realm_come_back_for_the_person_to_choose() {
    let gw = FakeCheckpoint::start(password_options()).await;
    let (path, _os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let mut profile = gw.password_profile();
    profile["realm"] = Value::Null;
    let state = next_state_after(&mut c, password_connect_cmd(profile, CP_PASSWORD)).await;
    let reason = state["reason"].as_str().unwrap();
    assert!(reason.contains(&format!("several password logins; set the login option to one of: vpn_Corp_Pass, {}", PASSWORD_OPTION)), "{}", reason);
    // Na ordem do gateway, e só as do método do Profile.
    assert_eq!(state["login_options"], json!([{"id": "vpn_Corp_Pass", "name": "Corp Pass"}, {"id": PASSWORD_OPTION, "name": "Standard"}]));
    assert!(state.get("cause").is_none(), "{}", state);
    assert!(gw.requests().iter().all(|r| r.text("RequestHeader:type") == Some("ClientHello")), "the login started");
}

/// Conecta por senha com o `realm` dado num gateway que esconde `hidden`: o primeiro estado que não seja
/// `connecting` e a opção que o login levou, se começou.
async fn login_with_hidden(hidden: &[&'static str], realm: Option<&str>) -> (Value, Option<String>) {
    let gw = FakeCheckpoint::start(CheckpointOptions { hidden_options: hidden.to_vec(), ..password_options() }).await;
    let (path, _os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let mut profile = gw.password_profile();
    profile["realm"] = json!(realm);
    let state = next_state_after(&mut c, password_connect_cmd(profile, CP_PASSWORD)).await;
    let login = gw.requests().into_iter().find(|r| r.text("RequestHeader:type") == Some("UserPass"));
    (state, login.and_then(|l| l.text("RequestData:selectedLoginOption").map(str::to_string)))
}

#[tokio::test]
async fn an_option_the_gateway_hides_is_left_out_while_a_visible_one_fits() {
    let (state, option) = login_with_hidden(&["vpn_Corp_Pass"], None).await;
    assert_eq!((&state["state"], option.as_deref()), (&json!("waiting-otp"), Some(PASSWORD_OPTION)));
    // Escrita no Profile, a escondida ainda vale.
    let (_, option) = login_with_hidden(&[PASSWORD_OPTION], Some(PASSWORD_OPTION)).await;
    assert_eq!(option.as_deref(), Some(PASSWORD_OPTION));
}

#[tokio::test]
async fn options_all_hidden_are_offered_as_if_visible() {
    let (state, option) = login_with_hidden(&["vpn_Corp_Pass", PASSWORD_OPTION], None).await;
    let ids: Vec<_> = state["login_options"].as_array().unwrap().iter().map(|o| o["id"].clone()).collect();
    assert_eq!((ids, option), (vec![json!("vpn_Corp_Pass"), json!(PASSWORD_OPTION)], None));
}

#[tokio::test]
async fn an_option_with_an_id_no_profile_can_keep_is_not_offered() {
    let odd = ("vpn Corp\u{1b}[2J", "password");
    let login = |options: Vec<(&'static str, &'static str)>| async {
        let gw = FakeCheckpoint::start(CheckpointOptions { login_options: Some(options), ..Default::default() }).await;
        let (path, _os) = start(&gw, None).await;
        let mut c = client(&path).await;
        let mut profile = gw.password_profile();
        profile["realm"] = Value::Null;
        next_state_after(&mut c, password_connect_cmd(profile, CP_PASSWORD)).await
    };
    let state = login(vec![odd, ("vpn_Corp_Pass", "password"), (PASSWORD_OPTION, "password")]).await;
    let ids: Vec<_> = state["login_options"].as_array().unwrap().iter().map(|o| o["id"].clone()).collect();
    assert_eq!(ids, [json!("vpn_Corp_Pass"), json!(PASSWORD_OPTION)]);
    // Com uma só que sirva, não há o que escolher.
    assert_eq!(login(vec![odd, (PASSWORD_OPTION, "password")]).await["state"], "waiting-otp");
}

#[tokio::test]
async fn password_profile_on_an_idp_login_option_fails() {
    let gw = FakeCheckpoint::start(password_options()).await;
    let (path, _os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let mut profile = gw.password_profile();
    profile["realm"] = json!(LOGIN_OPTION);
    let state = next_state_after(&mut c, password_connect_cmd(profile, CP_PASSWORD)).await;
    assert!(state["reason"].as_str().unwrap().contains(&format!("{} is not a password login", LOGIN_OPTION)), "{}", state);
}

// ---- Recusas do login e listener ----

/// Manda o `connect` e devolve o primeiro estado que não seja `connecting`.
async fn next_state_after_connect(c: &mut Client, profile: Value) -> Value {
    next_state_after(c, connect_cmd(profile)).await
}

/// Manda `cmd` e devolve o primeiro estado que não seja `connecting`.
async fn next_state_after(c: &mut Client, cmd: Value) -> Value {
    c.send(cmd).await;
    loop {
        let v = c.recv_skipping_logs().await;
        if v["event"] == "state" && v["state"] != "connecting" {
            return v;
        }
    }
}

/// Próximo estado depois do `waiting-saml`.
async fn next_state(c: &mut Client) -> Value {
    loop {
        let v = c.recv_skipping_logs().await;
        if v["event"] == "state" {
            return v;
        }
    }
}

/// Falha do login com razão e sem `cause`, antes do início da autenticação (logo sem listener).
async fn login_fails_before_the_listener(options: CheckpointOptions, realm: Option<&str>) -> String {
    let gw = FakeCheckpoint::start(options).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let mut profile = gw.profile();
    if let Some(realm) = realm {
        profile["realm"] = json!(realm);
    }
    let state = next_state_after_connect(&mut c, profile).await;
    assert_eq!(state["state"], "disconnected", "{}", state);
    assert!(state.get("cause").is_none(), "{}", state);
    assert!(gw.requests().iter().all(|r| r.text("RequestHeader:type") == Some("ClientHello")), "the login started");
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", gw.login_port)).await.is_err(), "the listener opened");
    assert!(os.calls().is_empty());
    state["reason"].as_str().unwrap().to_string()
}

fn several_idp() -> CheckpointOptions {
    CheckpointOptions { login_options: Some(vec![("vpn_Other_SSO", "identity_provider"), ("vpn_Pass", "password"), (LOGIN_OPTION, "identity_provider")]), ..Default::default() }
}

#[tokio::test]
async fn realm_picks_the_login_option_among_several() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(several_idp()).await;
    let (path, _os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let mut profile = gw.profile();
    profile["realm"] = json!(LOGIN_OPTION);
    idp_connect(&mut c, &gw, profile).await;
    let login = gw.requests().into_iter().find(|r| r.text("RequestHeader:type") == Some("UserPass")).expect("no login request");
    assert_eq!(login.text("RequestData:selectedLoginOption"), Some(LOGIN_OPTION));
}

#[tokio::test]
async fn several_idp_options_without_realm_list_the_ids() {
    let reason = login_fails_before_the_listener(several_idp(), None).await;
    assert!(reason.contains("several identity provider logins") && reason.contains(&format!("vpn_Other_SSO, {}", LOGIN_OPTION)), "{}", reason);
    assert!(!reason.contains("vpn_Pass"), "{}", reason);
}

#[tokio::test]
async fn unknown_login_option_fails_with_the_available_ids() {
    let reason = login_fails_before_the_listener(several_idp(), Some("vpn_Missing")).await;
    assert!(reason.contains("no login option vpn_Missing") && reason.contains("vpn_Pass"), "{}", reason);
}

#[tokio::test]
async fn login_option_of_another_type_fails() {
    let reason = login_fails_before_the_listener(several_idp(), Some("vpn_Pass")).await;
    assert!(reason.contains("vpn_Pass is not an identity provider login"), "{}", reason);
}

#[tokio::test]
async fn gateway_without_idp_options_fails() {
    let options = CheckpointOptions { login_options: Some(vec![("vpn_Pass", "password")]), ..Default::default() };
    let reason = login_fails_before_the_listener(options, None).await;
    assert!(reason.contains("offers no identity provider login"), "{}", reason);
}

#[tokio::test]
async fn gateway_without_the_ssl_tunnel_fails() {
    let reason = login_fails_before_the_listener(CheckpointOptions { no_ssl: true, ..Default::default() }, None).await;
    assert!(reason.contains("does not offer the SSL tunnel"), "{}", reason);
}

#[tokio::test]
async fn invalid_login_option_in_the_profile_is_refused_before_any_login() {
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    for realm in ["vpn sso".to_string(), "x".repeat(65)] {
        let mut profile = gw.profile();
        profile["realm"] = json!(realm);
        let error = refused(&mut c, connect_cmd(profile)).await;
        assert!(error.contains("Invalid login option"), "{}", error);
    }
    assert!(gw.requests().is_empty());
    assert!(os.calls().is_empty());
}

/// Conecta até o `waiting-saml`, com o listener de pé.
async fn waiting(gw: &FakeCheckpoint, tuning: Tuning) -> (Client, Arc<FakeOs>) {
    let (path, os) = start_tuned(gw, None, tuning).await;
    let mut c = client(&path).await;
    let state = next_state_after_connect(&mut c, gw.profile()).await;
    assert_eq!(state["state"], "waiting-saml", "{}", state);
    (c, os)
}

/// Manda `<linha> HTTP/1.1` ao listener e devolve a resposta, vazia se ele fechar sem responder.
async fn local_request(port: u16, line: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = s.write_all(format!("{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", line, port).as_bytes()).await;
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut resp)).await.unwrap();
    String::from_utf8_lossy(&resp).into_owned()
}

#[tokio::test]
async fn code_refused_by_the_gateway_is_login_failed() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (mut c, os) = waiting(&gw, Tuning::default()).await;
    assert!(browser(gw.login_port, "GET /wrong-code").await.starts_with("HTTP/1.1 200 OK"));
    let state = next_state(&mut c).await;
    assert_eq!(state["state"], "disconnected");
    assert!(state["reason"].as_str().unwrap().contains("Authentication failed"), "{}", state);
    assert_eq!(state["cause"], "login-failed", "{}", state);
    assert!(os.calls().is_empty());
}

#[tokio::test]
async fn invalid_requests_get_400_and_the_login_goes_on() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (mut c, _os) = waiting(&gw, Tuning::default()).await;
    for line in [
        "GET /abc;rm%20-rf".to_string(),
        format!("GET /{}", "a".repeat(1025)),
        format!("GET /{}", "a".repeat(9000)),
        format!("POST /{}", IDP_CODE),
        "GET /".to_string(),
    ] {
        let resp = local_request(gw.login_port, &line).await;
        // Acima do teto do cabeçalho o listener fecha sem resposta.
        assert!(resp.starts_with("HTTP/1.1 400") || (line.len() > 8192 && resp.is_empty()), "{}: {}", &line[..20.min(line.len())], resp);
    }
    assert!(browser(gw.login_port, &format!("GET /{}", IDP_CODE)).await.starts_with("HTTP/1.1 200 OK"));
    assert_eq!(next_state(&mut c).await["state"], "connected");
}

#[tokio::test]
async fn listener_connections_above_the_limit_are_closed() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (mut c, _os) = waiting(&gw, Tuning::default()).await;
    let mut idle = Vec::new();
    for _ in 0..16 {
        idle.push(tokio::net::TcpStream::connect(("127.0.0.1", gw.login_port)).await.unwrap());
    }
    assert_eq!(local_request(gw.login_port, &format!("GET /{}", IDP_CODE)).await, "");
    drop(idle);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(browser(gw.login_port, &format!("GET /{}", IDP_CODE)).await.starts_with("HTTP/1.1 200 OK"));
    assert_eq!(next_state(&mut c).await["state"], "connected");
}

#[tokio::test]
async fn idp_login_times_out_with_a_clear_reason() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (mut c, os) = waiting(&gw, Tuning { login_timeout: Some(Duration::from_millis(300)), ..Default::default() }).await;
    let state = next_state(&mut c).await;
    assert_eq!(state["state"], "disconnected");
    assert!(state["reason"].as_str().unwrap().contains("Identity provider login timed out after 0.3 s"), "{}", state);
    assert!(state.get("cause").is_none(), "{}", state);
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", gw.login_port)).await.is_err());
    assert!(os.calls().is_empty());
}

#[tokio::test]
async fn disconnect_while_waiting_for_the_idp_closes_the_listener() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (mut c, os) = waiting(&gw, Tuning::default()).await;
    let state = disconnect(&mut c).await;
    assert!(state.get("reason").is_none(), "{}", state);
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", gw.login_port)).await.is_err());
    assert!(os.calls().is_empty());
}

#[tokio::test]
async fn cancel_while_waiting_for_the_idp_closes_the_listener() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (mut c, os) = waiting(&gw, Tuning::default()).await;
    c.send(json!({"v": 2, "cmd": "cancel"})).await;
    assert_eq!(c.recv_skipping_logs().await["ok"], true);
    assert_eq!(next_state(&mut c).await, json!({"v": 2, "type": "event", "event": "state", "state": "disconnected"}));
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", gw.login_port)).await.is_err());
    assert!(os.calls().is_empty());
}

#[tokio::test]
async fn busy_login_port_disconnects_naming_the_port_and_its_usual_holder() {
    let _ports = SAML_PORTS.lock().await;
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let _busy = std::net::TcpListener::bind(("127.0.0.1", gw.login_port)).unwrap();
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let state = next_state_after_connect(&mut c, gw.profile()).await;
    assert_eq!(state["state"], "disconnected");
    let reason = state["reason"].as_str().unwrap();
    assert!(reason.contains(&format!("port {} is already in use", gw.login_port)) && reason.contains("Check Point Endpoint Security"), "{}", reason);
    assert!(state.get("cause").is_none(), "{}", state);
    assert!(os.calls().is_empty());
}

// ---- Keepalive, queda, expiração e troca de rede ----

/// Keepalive curto nos testes; a produção usa o intervalo do `hello_reply`.
const KEEPALIVE: Duration = Duration::from_millis(50);

fn fast() -> Tuning {
    Tuning { keepalive: Some(KEEPALIVE), ..Default::default() }
}

/// Conectada pelo IdP numa sessão de `start_built`.
async fn connected(options: CheckpointOptions, tuning: Tuning, build: impl FnOnce(Session) -> Session) -> (FakeCheckpoint, Client, Arc<FakeOs>, Value, Arc<Session>) {
    let gw = FakeCheckpoint::start(options).await;
    let (path, os, session) = start_built(&gw, tuning, build).await;
    let mut c = client(&path).await;
    let (state, _) = idp_connect(&mut c, &gw, gw.profile()).await;
    (gw, c, os, state, session)
}

/// Queda com esta causa e razão, e nada da rede deixado para trás.
fn assert_dropped(state: &Value, os: &FakeOs, cause: &str, reason: &str) {
    assert_eq!(state["state"], "disconnected", "{}", state);
    assert_eq!(state["cause"], cause, "{}", state);
    assert!(state["reason"].as_str().unwrap().contains(reason), "{}", state);
    assert!(os.applied().is_empty(), "left behind: {:?}", os.applied());
    assert_eq!(os.saved_state(), None);
    assert!(os.calls().contains(&OsCall::Down) && os.calls().contains(&OsCall::RemoveDns), "{:?}", os.calls());
}

async fn wait_for_keepalives(gw: &FakeCheckpoint, n: usize, within: Duration) {
    let started = Instant::now();
    while gw.keepalives() < n {
        assert!(started.elapsed() < within, "only {} keepalives", gw.keepalives());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Sem `expiring` nem `disconnected` pendentes: a resposta do `status` vem antes de qualquer estado.
async fn assert_still_connected(c: &mut Client) {
    c.send(json!({"v": 2, "cmd": "status"})).await;
    let resp = c.recv_skipping_logs().await;
    assert_eq!(resp["type"], "response", "{}", resp);
    assert_eq!(resp["state"], "connected", "{}", resp);
}

#[tokio::test]
async fn keepalive_goes_out_at_the_interval_the_gateway_announces() {
    let _ports = SAML_PORTS.lock().await;
    let options = CheckpointOptions { keepalive: Some(1), ..Default::default() };
    let (gw, mut c, _os, _, _session) = connected(options, Tuning::default(), |s| s).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(gw.keepalives(), 0, "keepalive before the announced second");
    wait_for_keepalives(&gw, 1, Duration::from_secs(2)).await;
    assert_still_connected(&mut c).await;
}

#[tokio::test]
async fn healthy_session_stays_connected_past_three_keepalive_intervals() {
    let _ports = SAML_PORTS.lock().await;
    let (gw, mut c, os, _, _session) = connected(CheckpointOptions::default(), fast(), |s| s).await;
    // O 6º keepalive prova que ela passou de três intervalos, sem contar os que cabem num tempo fixo.
    wait_for_keepalives(&gw, 6, Duration::from_secs(5)).await;
    assert_still_connected(&mut c).await;
    assert!(!os.applied().is_empty());
}

#[tokio::test]
async fn gateway_that_stops_answering_keepalive_drops_three_intervals_after_its_last_answer() {
    let _ports = SAML_PORTS.lock().await;
    let options = CheckpointOptions { keepalive_answers: Some(2), ..Default::default() };
    let (gw, mut c, os, _, _session) = connected(options, fast(), |s| s).await;
    let started = Instant::now();
    let state = c.recv_skipping_logs().await;
    assert_dropped(&state, &os, "tunnel-dropped", "Tunnel dropped: no response from the gateway");
    // Respostas nos ticks 1 e 2, keepalives sem resposta nos ticks 3 e 4, queda no 5. Os ticks
    // contam da abertura do túnel, antes do `connected` que `started` marca.
    assert_eq!(gw.keepalives(), 4);
    assert!(started.elapsed() >= KEEPALIVE * 4 && started.elapsed() < KEEPALIVE * 12, "took {:?}", started.elapsed());
    assert_eq!(gw.logouts(), 0);
}

#[tokio::test]
async fn gateway_closing_the_tunnel_tears_down_at_once() {
    let _ports = SAML_PORTS.lock().await;
    // Keepalive no intervalo de produção (20 s): só o TLS fechado explica a queda dentro do prazo do recv.
    let (gw, mut c, os, _, _session) = connected(CheckpointOptions::default(), Tuning::default(), |s| s).await;
    gw.close_tunnel();
    let state = c.recv_skipping_logs().await;
    assert_dropped(&state, &os, "tunnel-dropped", "Tunnel dropped: connection closed by the gateway");
    assert_eq!(gw.logouts(), 0);
}

#[tokio::test]
async fn gateway_disconnect_frame_tears_down_at_once() {
    let _ports = SAML_PORTS.lock().await;
    let (gw, mut c, os, _, _session) = connected(CheckpointOptions::default(), Tuning::default(), |s| s).await;
    gw.send_disconnect();
    let state = c.recv_skipping_logs().await;
    assert_dropped(&state, &os, "tunnel-dropped", "the gateway ended the session (code 28: Session terminated)");
    assert_eq!(gw.logouts(), 0);
}

#[tokio::test]
async fn write_stuck_on_a_half_open_tunnel_is_a_dropped_tunnel() {
    let _ports = SAML_PORTS.lock().await;
    let (gw, mut c, os, _, _session) = connected(CheckpointOptions::default(), fast(), |s| s).await;
    let iface = os.take_packets();
    gw.stop_reading();
    // Tráfego até o buffer de envio encher e a escrita travar; para quando a sessão cair.
    tokio::spawn(async move { while iface.tx.send(vec![0x45; 1300]).await.is_ok() {} });
    let state = c.recv_skipping_logs().await;
    assert_dropped(&state, &os, "tunnel-dropped", "Tunnel dropped: write timed out");
}

#[tokio::test]
async fn short_auth_timeout_warns_and_then_expires_the_session() {
    let _ports = SAML_PORTS.lock().await;
    let options = CheckpointOptions { auth_timeout: Some(2), ..Default::default() };
    let (gw, mut c, os, connected, _session) = connected(options, Tuning::default(), |s| s).await;
    // Faltando menos que a antecedência do aviso, ele sai logo depois do connected.
    let warning = c.recv_skipping_logs().await;
    assert_eq!(warning["event"], "expiring", "{}", warning);
    assert_eq!(warning["expires_at"], connected["expires_at"]);
    assert!(!os.applied().is_empty(), "torn down before the expiry");
    let state = c.recv_skipping_logs().await;
    assert_dropped(&state, &os, "expired", "Session expired");
    assert_eq!(gw.logouts(), 0);
    // Na expiração o túnel ainda está de pé: a despedida sai, sem `Signout`.
    assert_eq!(gw.farewell().await.unwrap().text("code"), Some(DISCONNECT_CODE));
}

/// Relógio de parede adiantável: `skew` segundos à frente do real.
type Skew = Arc<std::sync::atomic::AtomicI64>;

fn skewed(session: Session, skew: &Skew) -> Session {
    let s = skew.clone();
    session.with_clock(Arc::new(move || chrono::Utc::now() + chrono::Duration::seconds(s.load(std::sync::atomic::Ordering::SeqCst))))
}

#[tokio::test]
async fn wall_clock_jump_after_sleep_warns_and_expires_on_the_next_keepalive_tick() {
    use std::sync::atomic::Ordering::SeqCst;
    let _ports = SAML_PORTS.lock().await;
    let skew = Skew::default();
    let build = |s: Session| skewed(s, &skew).with_clock_check(KEEPALIVE);
    let (gw, mut c, os, connected, _session) = connected(CheckpointOptions::default(), fast(), build).await;

    // Mac dormiu até 10 min antes da expiração: o relógio monotônico não andou.
    skew.store(AUTH_TIMEOUT as i64 - 600, SeqCst);
    let warning = c.recv_skipping_logs().await;
    assert_eq!(warning["event"], "expiring", "{}", warning);
    assert_eq!(warning["expires_at"], connected["expires_at"]);

    skew.store(AUTH_TIMEOUT as i64 + 1, SeqCst);
    let state = c.recv_skipping_logs().await;
    assert_dropped(&state, &os, "expired", "Session expired");
    assert_eq!(gw.logouts(), 0);
}

#[tokio::test]
async fn auth_timeout_counts_from_the_start_of_the_login() {
    use std::sync::atomic::Ordering::SeqCst;
    let _ports = SAML_PORTS.lock().await;
    let skew = Skew::default();
    let gw = FakeCheckpoint::start(CheckpointOptions::default()).await;
    let (path, _os, _session) = start_built(&gw, Tuning::default(), |s| skewed(s, &skew)).await;
    let mut c = client(&path).await;
    assert_eq!(next_state_after_connect(&mut c, gw.profile()).await["state"], "waiting-saml");
    // O login no navegador demorou 10 min.
    skew.store(600, SeqCst);
    assert!(browser(gw.login_port, &format!("GET /{}", IDP_CODE)).await.starts_with("HTTP/1.1 200 OK"));
    let state = next_state(&mut c).await;
    assert_eq!(state["state"], "connected", "{}", state);
    let since = chrono::DateTime::parse_from_rfc3339(state["since"].as_str().unwrap()).unwrap();
    let expires = chrono::DateTime::parse_from_rfc3339(state["expires_at"].as_str().unwrap()).unwrap();
    let ttl = (expires - since).num_seconds();
    assert!(ttl == AUTH_TIMEOUT as i64 - 600 || ttl == AUTH_TIMEOUT as i64 - 601, "{}", ttl);
}

#[tokio::test]
async fn network_change_moves_the_gateway_route_and_sends_a_keepalive_at_once() {
    use crate::testing::fake_os::NEW_VIA;
    let _ports = SAML_PORTS.lock().await;
    // Keepalive no intervalo de produção (20 s): o keepalive que chega é o da troca de rede.
    let (gw, mut c, os, _, session) = connected(CheckpointOptions::default(), Tuning::default(), |s| s).await;
    let before = os.calls().len();
    session.network_changed();
    wait_for_keepalives(&gw, 1, Duration::from_secs(3)).await;
    // O /32 é levado ao default novo sem sair da tabela.
    assert_eq!(os.calls()[before..], [OsCall::MoveGatewayRoute(IpAddr::V4(Ipv4Addr::LOCALHOST))]);
    assert_eq!(os.saved_state().unwrap()["gateway_via"], NEW_VIA.to_string());
    assert_still_connected(&mut c).await;
}

#[tokio::test]
async fn login_answer_without_authn_status_is_not_login_failed() {
    let gw = FakeCheckpoint::start(CheckpointOptions { no_authn_status: true, ..Default::default() }).await;
    let (path, os) = start(&gw, None).await;
    let mut c = client(&path).await;
    let state = next_state_after_connect(&mut c, gw.profile()).await;
    assert_eq!(state["state"], "disconnected", "{}", state);
    assert!(state["reason"].as_str().unwrap().contains("Unexpected gateway answer to the login"), "{}", state);
    assert!(state.get("cause").is_none(), "{}", state);
    assert!(os.calls().is_empty());
}

// ---- O Engine sozinho: reabrir o túnel e refazer o login ----

fn engine(gw: &FakeCheckpoint) -> super::CheckPoint {
    let profile: crate::profile::Profile = serde_json::from_value(gw.password_profile()).unwrap();
    let log: crate::LogFn = Arc::new(|_| {});
    let tls = Arc::new(crate::tls::GatewayTls::new(&profile, &Arc::new(crate::tls::CertTrust::system()), log.clone()).unwrap());
    super::CheckPoint::new(&profile, tls, log, Tuning::default()).unwrap()
}

async fn engine_login(engine: &mut super::CheckPoint) -> Result<(), String> {
    use crate::engine::{Credentials, Engine, LoginError};
    let credentials = Credentials { password: CP_PASSWORD.into(), ..Default::default() };
    engine.login(&credentials, &|_| {}).await.map_err(|(LoginError::Refused(e) | LoginError::Failed(e) | LoginError::NeedsOtp(e) | LoginError::NeedsOption(e, _))| e)
}

async fn open(engine: &super::CheckPoint) -> Result<crate::engine::Tunnel, TunnelError> {
    use crate::engine::Engine;
    engine.open_tunnel(chrono::Utc::now()).await.map(|(_, _, tunnel)| tunnel)
}

/// Túnel aberto e depois fechado pelo gateway, com o Engine logado uma vez por senha sem OTP.
async fn dropped() -> (FakeCheckpoint, super::CheckPoint) {
    let gw = FakeCheckpoint::start(CheckpointOptions { no_otp: true, ..password_options() }).await;
    let mut engine = engine(&gw);
    engine_login(&mut engine).await.unwrap();
    let Ok(mut tunnel) = open(&engine).await else { panic!("first tunnel did not open") };
    gw.close_tunnel();
    tunnel.closed().await;
    (gw, engine)
}

#[tokio::test]
async fn tunnel_reopens_with_the_same_session_key_after_the_gateway_closed_it() {
    let (gw, engine) = dropped().await;
    assert!(open(&engine).await.is_ok(), "tunnel did not reopen");
    assert_eq!(gw.logins(), 1);
}

#[tokio::test]
async fn expired_session_key_is_refused_without_a_new_login() {
    let (gw, engine) = dropped().await;
    gw.expire_session();
    match open(&engine).await {
        Err(TunnelError::Refused(e)) => assert!(e.starts_with("Gateway refused the tunnel (") && e.contains("201"), "{}", e),
        Err(TunnelError::Failed(e)) => panic!("failed instead of refused: {}", e),
        Ok(_) => panic!("expired session key opened the tunnel"),
    }
    assert_eq!(gw.logins(), 1);
}

#[tokio::test]
async fn login_again_on_the_same_engine_reopens_with_the_new_session_key() {
    let (gw, mut engine) = dropped().await;
    gw.expire_session();
    assert!(matches!(open(&engine).await, Err(TunnelError::Refused(_))));
    engine_login(&mut engine).await.unwrap();
    assert!(open(&engine).await.is_ok(), "tunnel did not reopen after the new login");
    assert_eq!(gw.logins(), 2);
}

#[tokio::test]
async fn unreachable_gateway_is_a_tunnel_failure_not_a_refusal() {
    let (gw, mut engine) = dropped().await;
    let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut profile: crate::profile::Profile = serde_json::from_value(gw.password_profile()).unwrap();
    profile.port = closed.local_addr().unwrap().port();
    drop(closed);
    engine.tls = Arc::new(crate::tls::GatewayTls::new(&profile, &Arc::new(crate::tls::CertTrust::system()), engine.log.clone()).unwrap());
    assert!(matches!(open(&engine).await, Err(TunnelError::Failed(e)) if e.starts_with("Cannot reach 127.0.0.1:")));
}

#[tokio::test]
async fn new_login_is_refused_or_needs_an_otp_once_the_gateway_changes() {
    use crate::engine::{Credentials, Engine, LoginError, Waiting};
    let (gw, mut engine) = dropped().await;
    gw.require_otp();
    let asked = std::sync::atomic::AtomicBool::new(false);
    let credentials = Credentials { password: CP_PASSWORD.into(), ..Default::default() };
    // Soltar o `answer` encerra a espera do OTP na hora.
    let r = engine.login(&credentials, &|w| asked.store(matches!(w, Waiting::Otp { .. }), std::sync::atomic::Ordering::SeqCst)).await;
    assert!(asked.into_inner() && matches!(r, Err(LoginError::Failed(_))));
    gw.refuse_password();
    assert_eq!(engine_login(&mut engine).await, Err("Login failed: Wrong user name or password".to_string()));
    assert_eq!(gw.logins(), 1);
}

// ---- Reconexão automática ----

fn resumable(mut cmd: Value) -> Value {
    cmd["auto_reconnect"] = json!(true);
    cmd
}

/// O próximo estado é o `connecting` da reconexão.
async fn assert_resuming(c: &mut Client) {
    let state = next_state(c).await;
    assert_eq!(state, json!({"v": 2, "type": "event", "event": "state", "state": "connecting", "profile_id": PROFILE_ID, "resuming": true}));
}

/// Conectada pelo IdP com `auto_reconnect`.
async fn idp_resumable(options: CheckpointOptions) -> (FakeCheckpoint, Client, Arc<FakeOs>, Value) {
    let gw = FakeCheckpoint::start(options).await;
    let (path, os, _session) = start_built(&gw, Tuning::default(), |s| s.with_reconnect(quick_reconnect())).await;
    let mut c = client(&path).await;
    let (state, _) = idp_connect_with(&mut c, &gw, resumable(connect_cmd(gw.profile()))).await;
    (gw, c, os, state)
}

/// Conectada por senha com `auto_reconnect`, respondendo o OTP que o gateway pede sem `no_otp`;
/// `build` acrescenta à sessão.
async fn password_resumable(no_otp: bool, build: impl FnOnce(Session) -> Session) -> (FakeCheckpoint, Client, Arc<FakeOs>, Value) {
    let gw = FakeCheckpoint::start(CheckpointOptions { no_otp, ..password_options() }).await;
    let (path, os, _session) = start_built(&gw, Tuning::default(), |s| build(s.with_reconnect(quick_reconnect()))).await;
    let mut c = client(&path).await;
    let mut state = next_state_after(&mut c, resumable(password_connect_cmd(gw.password_profile(), CP_PASSWORD))).await;
    if state["state"] == "waiting-otp" {
        assert_eq!(answer(&mut c, EMAIL_OTP).await["ok"], true);
        state = loop {
            let v = next_state(&mut c).await;
            if v["state"] != "connecting" {
                break v;
            }
        };
    }
    assert_eq!(state["state"], "connected", "{}", state);
    (gw, c, os, state)
}

#[tokio::test]
async fn dropped_idp_tunnel_reopens_with_the_same_session_key_without_a_login() {
    let _ports = SAML_PORTS.lock().await;
    let (gw, mut c, os, before) = idp_resumable(CheckpointOptions::default()).await;
    gw.close_tunnel();
    assert_resuming(&mut c).await;
    let after = next_state(&mut c).await;
    assert_eq!(after["state"], "connected", "{}", after);
    assert_eq!(after["expires_at"], before["expires_at"]);
    assert_eq!(gw.logins(), 1);
    // A rede saiu na queda e voltou com o túnel.
    assert_eq!(os.calls().iter().filter(|c| matches!(c, OsCall::Up { .. })).count(), 2);
    assert!(os.calls().contains(&OsCall::Down));
    assert_eq!(disconnect(&mut c).await["state"], "disconnected");
}

#[tokio::test]
async fn refused_session_key_logs_in_again_with_the_password_once() {
    use std::sync::atomic::Ordering::SeqCst;
    let skew = Skew::default();
    let (gw, mut c, _os, before) = password_resumable(true, |s| skewed(s, &skew)).await;
    skew.store(100, SeqCst);
    gw.expire_session();
    gw.close_tunnel();
    assert_resuming(&mut c).await;
    let after = next_state(&mut c).await;
    assert_eq!(after["state"], "connected", "{}", after);
    assert_eq!(gw.logins(), 2);
    let at = |s: &Value| chrono::DateTime::parse_from_rfc3339(s["expires_at"].as_str().unwrap()).unwrap();
    let moved = (at(&after) - at(&before)).num_seconds();
    assert!((99..=101).contains(&moved), "{}", moved);
}

#[tokio::test]
async fn refused_session_key_of_an_idp_profile_ends_expired_without_a_login() {
    let _ports = SAML_PORTS.lock().await;
    let (gw, mut c, os, _) = idp_resumable(CheckpointOptions::default()).await;
    gw.expire_session();
    gw.close_tunnel();
    assert_resuming(&mut c).await;
    // Direto ao `disconnected`, sem `waiting-saml` nem navegador.
    let state = next_state(&mut c).await;
    assert_dropped(&state, &os, "expired", "The session ended at the gateway");
    assert_eq!(gw.logins(), 1);
}

#[tokio::test]
async fn refused_session_key_after_an_emailed_otp_ends_expired_without_a_login() {
    let (gw, mut c, os, _) = password_resumable(false, |s| s).await;
    gw.expire_session();
    gw.close_tunnel();
    assert_resuming(&mut c).await;
    let state = next_state(&mut c).await;
    assert_dropped(&state, &os, "expired", "The session ended at the gateway");
    assert_eq!(gw.logins(), 1);
}

#[tokio::test]
async fn otp_asked_in_the_silent_login_ends_expired_without_waiting() {
    let (gw, mut c, os, _) = password_resumable(true, |s| s).await;
    gw.require_otp();
    gw.expire_session();
    gw.close_tunnel();
    assert_resuming(&mut c).await;
    // Direto ao `disconnected`, sem `waiting-otp`.
    let state = next_state(&mut c).await;
    assert_dropped(&state, &os, "expired", "The gateway asked for an OTP code");
    assert_eq!(gw.logins(), 1);
}

#[tokio::test]
async fn several_options_in_the_silent_login_end_expired_without_asking() {
    let gw = FakeCheckpoint::start(CheckpointOptions { no_otp: true, login_options: Some(vec![(PASSWORD_OPTION, "password")]), ..Default::default() }).await;
    let (path, os, _session) = start_built(&gw, Tuning::default(), |s| s.with_reconnect(quick_reconnect())).await;
    let mut c = client(&path).await;
    let mut profile = gw.password_profile();
    profile["realm"] = Value::Null;
    let state = next_state_after(&mut c, resumable(password_connect_cmd(profile, CP_PASSWORD))).await;
    assert_eq!(state["state"], "connected", "{}", state);
    gw.offer_another_password_option();
    gw.expire_session();
    gw.close_tunnel();
    assert_resuming(&mut c).await;
    let state = next_state(&mut c).await;
    assert_dropped(&state, &os, "expired", "The gateway asked for a login option");
    assert!(state.get("login_options").is_none(), "{}", state);
    assert_eq!(gw.logins(), 1);
}

#[tokio::test]
async fn expiry_of_an_idp_session_ends_expired_as_before() {
    let _ports = SAML_PORTS.lock().await;
    let (gw, mut c, os, _) = idp_resumable(CheckpointOptions { auth_timeout: Some(2), ..Default::default() }).await;
    // O `expiring` não é estado: `next_state` o pula.
    let state = next_state(&mut c).await;
    assert_dropped(&state, &os, "expired", "Session expired");
    assert_eq!(gw.logins(), 1);
}
