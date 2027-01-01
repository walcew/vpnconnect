//! O Engine OpenVPN no seam da sessão: cliente do socket, sessão real, `FakeOs` e gateway OpenVPN falso.

use std::net::{IpAddr, Ipv4Addr};

use serde_json::{json, Value};

use crate::net::Route;
use crate::testing::fake_gateway::PROFILE_ID;
use crate::testing::fake_openvpn::*;
use crate::testing::fake_os::{FakeOs, OsCall};
use crate::testing::{client, disconnect, start_with_os, Client};

fn connect_cmd(profile: Value, password: &str, private_key: &str) -> Value {
    json!({"v": 2, "cmd": "connect", "profile": profile, "password": password, "private_key": private_key})
}

fn route(cidr: &str) -> Route {
    Route::parse_cidr(cidr).unwrap()
}

/// Manda o `connect` e devolve o primeiro estado final, com todos os quadros vistos até ele.
async fn connect(c: &mut Client, cmd: Value) -> (Value, Vec<Value>) {
    c.send(cmd).await;
    let mut frames = Vec::new();
    loop {
        let v = c.recv().await.expect("server closed the connection");
        frames.push(v.clone());
        if v["type"] == "response" {
            assert_eq!(v["ok"], true, "{}", v);
        } else if v["event"] == "state" && v["state"] != "connecting" {
            return (v, frames);
        }
    }
}

/// O texto de cada linha de log dos quadros.
fn lines(frames: &[Value]) -> Vec<&str> {
    frames.iter().filter_map(|f| f["line"].as_str()).collect()
}

#[tokio::test]
async fn password_login_connects_by_tcp_and_applies_the_gateway_network() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { password: true, ..Default::default() }).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let (state, _) = connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;

    assert_eq!(state["state"], "connected", "{}", state);
    assert_eq!(state["profile_id"], PROFILE_ID);
    assert_eq!(state["ip"], "10.8.0.6");
    assert_eq!(state["dns_servers"], json!(["10.1.0.53"]));
    assert_eq!(state["dns_suffixes"], json!(["corp.example"]));
    assert_eq!(state["expires_at"], Value::Null);
    assert_eq!(state["full_tunnel"], false);
    assert_eq!(
        os.calls(),
        [
            OsCall::AddGatewayRoute(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            OsCall::Up { ip: ASSIGNED_IP, peer: ASSIGNED_IP, mtu: 1422 },
            OsCall::AddRoute(route("10.8.0.0/24")),
            OsCall::AddRoute(route("10.1.0.0/16")),
            // A camada de rede dá ao DNS da VPN a rota dele.
            OsCall::AddRoute(route("10.1.0.53")),
            OsCall::SetDns { servers: vec!["10.1.0.53".parse().unwrap()], suffixes: vec!["corp.example".into()], global: false },
        ]
    );
    assert_eq!(disconnect(&mut c).await["reason"], Value::Null);
    gw.closed().await;
    assert!(os.applied().is_empty(), "{:?}", os.applied());
}

/// O Profile que entra só com o certificado.
fn certificate_profile(gw: &FakeOpenVpn) -> Value {
    let mut profile = gw.profile_with("cert", json!([gw.client_cert]));
    profile["auth"] = json!("certificate");
    profile.as_object_mut().unwrap().remove("username");
    profile
}

#[tokio::test]
async fn certificate_login_sends_no_user_or_password_and_identifies_as_vpn_connect() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { client_cert: true, ..Default::default() }).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let (state, _) = connect(&mut c, connect_cmd(certificate_profile(&gw), "", &gw.client_key)).await;
    assert_eq!(state["state"], "connected", "{}", state);

    let login = gw.logins().remove(0);
    assert!(login.certificate);
    assert_eq!((login.username.as_str(), login.password.as_str()), ("", ""));
    assert!(login.options.starts_with("V4,dev-type tun,tun-mtu 1500,proto TCPv4_CLIENT,cipher AES-256-GCM,"), "{}", login.options);
    let platform = if cfg!(windows) { "win" } else { "mac" };
    assert_eq!(
        login.peer_info,
        format!("IV_GUI_VER=VPN Connect {}\nIV_PLAT={}\nIV_PROTO=10\nIV_NCP=2\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\n", env!("CARGO_PKG_VERSION"), platform)
    );
    assert_eq!(disconnect(&mut c).await["reason"], Value::Null);
}

#[tokio::test]
async fn certificate_and_password_go_together_and_no_secret_leaves_the_connect_body() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { client_cert: true, password: true, push: vec![format!("{},auth-token s3cret-token", PUSH)], ..Default::default() }).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let (state, mut frames) = connect(&mut c, connect_cmd(gw.profile_with("cert", json!([gw.client_cert])), PASSWORD, &gw.client_key)).await;
    assert_eq!(state["state"], "connected", "{}", state);
    let login = gw.logins().remove(0);
    assert!(login.certificate);
    assert_eq!((login.username.as_str(), login.password.as_str()), (USERNAME, PASSWORD));

    c.send(json!({"v": 2, "cmd": "disconnect"})).await;
    while frames.last().unwrap()["state"] != "disconnected" {
        frames.push(c.recv().await.expect("server closed the connection"));
    }
    for frame in &frames {
        for secret in [PASSWORD, &gw.client_key, &gw.client_cert, &gw.ca(), "s3cret-token"] {
            assert!(!frame.to_string().contains(secret), "secret leaked: {}", frame);
        }
    }
}
