//! O Engine OpenVPN no seam da sessão: cliente do socket, sessão real, `FakeOs` e gateway OpenVPN falso.

mod interop;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use data_encoding::BASE64;
use rcgen::{BasicConstraints, CertificateParams, CustomExtension, DnType, IsCa};
use serde_json::{json, Value};

use super::link;
use crate::engine::Tuning;
use crate::net::Route;
use crate::profile::{Proto, Remote};
use crate::session::{Event, Reconnect, Session, State};
use crate::testing::fake_gateway::{FakeGateway, GatewayOptions, PROFILE_ID};
use crate::testing::fake_openvpn::*;
use crate::testing::fake_os::{FakeOs, OsCall};
use crate::testing::{allow_all, client, disconnect, quick_reconnect, start_session, start_with_bandwidth_interval, start_with_os, weak_certs, Client};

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

#[tokio::test]
async fn password_login_connects_by_udp_and_packets_flow_both_ways() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { password: true, udp: true, ..Default::default() }).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let (state, _) = connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
    assert_eq!(state["state"], "connected", "{}", state);
    assert_eq!(os.calls()[0], OsCall::AddGatewayRoute(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(gw.logins()[0].options.contains(",proto UDPv4,"), "{}", gw.logins()[0].options);

    let mut iface = os.take_packets();
    iface.tx.send(ip_packet(b"out")).await.unwrap();
    assert_eq!(gw.recv().await, ip_packet(b"out"));
    gw.send_ip(ip_packet(b"back"));
    assert_eq!(inbound(&mut iface).await, ip_packet(b"back"));
    assert_eq!(disconnect(&mut c).await["reason"], Value::Null);
    assert!(os.applied().is_empty(), "{:?}", os.applied());
}

/// As cifras que o cliente anuncia para este Profile, e se ele se diz capaz de trocar as duas AES-GCM.
async fn announced_ciphers(file: Value) -> (String, bool) {
    let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    connect(&mut client(&path).await, connect_cmd(gw.profile_with_all(&file), PASSWORD, "")).await;
    let info = gw.logins().remove(0).peer_info;
    let ciphers = info.lines().find_map(|l| l.strip_prefix("IV_CIPHERS=")).expect("no list of ciphers");
    (ciphers.into(), info.contains("IV_NCP=2\n"))
}

#[tokio::test]
async fn only_the_ciphers_of_the_file_are_announced() {
    for (file, ciphers, both_gcm) in [
        (json!({}), "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305", true),
        // Sem a lista, a única do arquivo entra com as do protocolo.
        (json!({"cipher": "AES-256-CBC"}), "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC", true),
        (json!({"cipher": "AES-256-CBC", "data_ciphers": ["AES-128-GCM", "AES-256-GCM"]}), "AES-256-GCM:AES-128-GCM", true),
        (json!({"data_ciphers": ["CHACHA20-POLY1305", "AES-256-GCM"]}), "AES-256-GCM:CHACHA20-POLY1305", false),
        (json!({"data_ciphers": ["AES-192-GCM", "BF-CBC"]}), "AES-192-GCM", false),
        (json!({"data_ciphers": ["AES-128-CBC", "AES-192-CBC", "AES-256-CBC"]}), "AES-256-CBC:AES-192-CBC:AES-128-CBC", false),
    ] {
        assert_eq!(announced_ciphers(file.clone()).await, (ciphers.to_string(), both_gcm), "{}", file);
    }
}

/// Sem o nome da cifra no `PUSH_REPLY`, como num gateway que não negocia.
const PUSH_NO_CIPHER: &str = "PUSH_REPLY,topology subnet,ifconfig 10.8.0.6 255.255.255.0,peer-id 7";

#[tokio::test]
async fn aes_cbc_carries_packets_with_each_key_size_and_digest() {
    for cipher in ["AES-128-CBC", "AES-192-CBC", "AES-256-CBC"] {
        for digest in ["SHA1", "SHA256", "SHA384", "SHA512"] {
            let pushed = format!("{},cipher {}", PUSH_NO_CIPHER, cipher);
            for (push, field) in [
                (PUSH_NO_CIPHER, "cipher"),
                (PUSH_NO_CIPHER, "data_ciphers_fallback"),
                // O formato antigo do pacote, sem o id do par.
                (PUSH_NO_CIPHER.trim_end_matches(",peer-id 7"), "cipher"),
                (&pushed, "data_ciphers"),
            ] {
                let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push.into()], cipher, digest, ..Default::default() }).await;
                let (path, _session, os) = start_with_os(FakeOs::default()).await;
                let mut profile = gw.profile_with(field, if field == "data_ciphers" { json!([cipher]) } else { json!(cipher) });
                // O SHA-1 é o do arquivo sem `auth`.
                profile["openvpn"]["auth"] = if digest == "SHA1" { Value::Null } else { json!(digest) };
                let (state, _) = connect(&mut client(&path).await, connect_cmd(profile, PASSWORD, "")).await;
                assert_eq!(state["state"], "connected", "{} {}: {}", cipher, digest, state);
                let mut iface = os.take_packets();
                // Um bloco inteiro de tamanhos: o preenchimento vai de 1 a 16 bytes.
                for len in 0..16 {
                    iface.tx.send(ip_packet(&vec![9; len])).await.unwrap();
                    assert_eq!(gw.recv().await, ip_packet(&vec![9; len]));
                    gw.send_ip(ip_packet(&vec![8; len]));
                    assert_eq!(inbound(&mut iface).await, ip_packet(&vec![8; len]));
                }
            }
        }
    }
}

#[tokio::test]
async fn forged_malformed_and_repeated_aes_cbc_packets_are_dropped() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![PUSH_NO_CIPHER.into()], cipher: "AES-256-CBC", ..Default::default() }).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let (state, _) = connect(&mut client(&path).await, connect_cmd(gw.profile_with("cipher", json!("AES-256-CBC")), PASSWORD, "")).await;
    assert_eq!(state["state"], "connected", "{}", state);
    let mut iface = os.take_packets();
    gw.send_bad_cbc();
    gw.send_twice(ip_packet(b"once"));
    gw.send_ip(ip_packet(b"last"));
    assert_eq!(inbound(&mut iface).await, ip_packet(b"once"));
    assert_eq!(inbound(&mut iface).await, ip_packet(b"last"));
}

#[tokio::test]
async fn compression_framing_comes_from_the_gateway_or_else_from_the_file() {
    for (pushed, file, framing) in [
        ("comp-lzo no", Value::Null, "lzo"),
        ("compress", Value::Null, "stub"),
        ("compress stub", Value::Null, "stub"),
        ("compress stub-v2", Value::Null, "stub-v2"),
        // O gateway não diz: vale o do arquivo.
        ("", json!("lzo"), "lzo"),
        ("", json!("stub"), "stub"),
        ("", json!("stub-v2"), "stub-v2"),
        // Ele diz outro: vale o dele.
        ("compress stub-v2", json!("lzo"), "stub-v2"),
        ("comp-lzo no", json!("stub"), "lzo"),
    ] {
        for cipher in ["AES-256-GCM", "AES-128-CBC"] {
            let push = vec![format!("{},cipher {},{}", PUSH_NO_CIPHER, cipher, pushed)];
            let gw = FakeOpenVpn::start(OpenVpnOptions { push, framing, ..Default::default() }).await;
            let (path, _session, os) = start_with_os(FakeOs::default()).await;
            let mut c = client(&path).await;
            let mut profile = gw.profile_with("compress", file.clone());
            profile["openvpn"]["data_ciphers"] = json!([cipher]);
            let (state, _) = connect(&mut c, connect_cmd(profile, PASSWORD, "")).await;
            assert_eq!(state["state"], "connected", "{} {}: {}", pushed, file, state);
            // Na linha de opções, `comp-lzo` quer dizer qualquer enquadramento.
            assert_eq!(gw.logins()[0].options.contains(",comp-lzo,"), !file.is_null());
            let mut iface = os.take_packets();
            for content in [&b""[..], b"first", b"second"] {
                iface.tx.send(ip_packet(content)).await.unwrap();
                assert_eq!(gw.recv().await, ip_packet(content), "{} {}", pushed, file);
                gw.send_ip(ip_packet(content));
                assert_eq!(inbound(&mut iface).await, ip_packet(content), "{} {}", pushed, file);
            }
        }
    }
}

/// Conecta por UDP, com este enquadramento dos dois lados e com a Reconexão automática.
async fn connect_framed(framing: &'static str) -> (FakeOpenVpn, Client, Arc<FakeOs>) {
    let gw = FakeOpenVpn::start(OpenVpnOptions { framing, udp: true, ..Default::default() }).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let mut cmd = connect_cmd(gw.profile_with("compress", if framing.is_empty() { Value::Null } else { json!(framing) }), PASSWORD, "");
    cmd["auto_reconnect"] = json!(true);
    let (state, _) = connect(&mut c, cmd).await;
    assert_eq!(state["state"], "connected", "{}", state);
    (gw, c, os)
}

/// Conectar de novo daria no mesmo: a Sessão termina, mesmo com a Reconexão automática.
#[tokio::test]
async fn compressed_packets_and_another_framing_end_the_session() {
    let compressed = "Tunnel dropped: The gateway compresses packets, which is not supported";
    let other = "Tunnel dropped: The gateway's compression setting does not match the .ovpn file";
    for (framing, content, reason) in [
        // O LZO, o LZ4 e o formato 2, com cada enquadramento.
        ("lzo", &[0x66, 0x45, 1, 2][..], compressed),
        ("lzo", &[0x69, 0x45, 1, 2], compressed),
        ("stub", &[0x69, 0x45, 1, 2], compressed),
        ("stub", &[0x50, 1, 0x45, 1], compressed),
        ("stub-v2", &[0x50, 1, 0x45, 1], compressed),
        ("stub-v2", &[0x66, 0x45, 1, 2], compressed),
        ("", &[0x66, 0x45, 1, 2, 3, 4, 5], compressed),
        ("", &[0x69, 0x45, 1, 2, 3, 4, 5], compressed),
        ("", &[0x50, 2, 0x45, 1], compressed),
        // Sem compressão, mas o gateway também descarta o que não vem com o enquadramento dele.
        ("lzo", &[0xfb, 1, 2, 0x45], other),
        ("lzo", &[0x45, 1, 2, 3], other),
        ("stub", &[0xfa, 0x45, 1, 2], other),
        ("stub", &[0xfb], other),
        ("stub-v2", &[0xfa, 0x45, 1, 2], other),
        ("stub-v2", &[0xfb, 1, 2, 0x45], other),
        ("stub-v2", &[0x50], other),
        ("", &[0xfa, 0x45, 1, 2], other),
        ("", &[0xfb, 1, 2, 0x45], other),
        ("", &[0x50, 0, 0x45, 1], other),
    ] {
        let (gw, mut c, os) = connect_framed(framing).await;
        gw.send_unframed(content.to_vec());
        let state = next_state(&mut c).await;
        assert_eq!((&state["state"], &state["cause"]), (&json!("disconnected"), &json!("tunnel-dropped")), "{} {:?}: {}", framing, content, state);
        assert_eq!(state["reason"], reason, "{} {:?}", framing, content);
        assert!(os.applied().is_empty(), "{:?}", os.applied());
        // Por UDP o gateway está vivo e só sabe da saída pelo aviso.
        assert_eq!(gw.recv().await, EXIT);
    }
}

/// Um IPv6 pode começar com o byte do LZO, e o formato 2 pode trazer a marca dele num pacote sem compressão.
#[tokio::test]
async fn packets_that_only_look_compressed_do_not_end_the_session() {
    let ipv6 = [&[0x66, 0, 0, 0, 0, 2, 59, 64][..], &[0; 34]].concat();
    for (framing, content, reaches) in [("", ipv6.clone(), false), ("stub-v2", ipv6, false), ("stub-v2", [&[0x50, 0][..], &ip_packet(b"marked")].concat(), true)] {
        let (gw, _c, os) = connect_framed(framing).await;
        let mut iface = os.take_packets();
        gw.send_unframed(content);
        gw.send_ip(ip_packet(b"plain"));
        if reaches {
            assert_eq!(inbound(&mut iface).await, ip_packet(b"marked"));
        }
        assert_eq!(inbound(&mut iface).await, ip_packet(b"plain"));
    }
}

#[tokio::test]
async fn real_compression_imposed_by_the_gateway_ends_the_login() {
    for option in ["comp-lzo", "comp-lzo yes", "comp-lzo adaptive", "compress lzo", "compress lz4", "compress lz4-v2"] {
        for file in [Value::Null, json!("stub")] {
            let options = OpenVpnOptions { push: vec![format!("{},{}", PUSH, option)], ..Default::default() };
            let state = failed_login(options, |gw| connect_cmd(gw.profile_with("compress", file), PASSWORD, "")).await;
            let reason = format!("The gateway requires compression ({}), which is not supported", option);
            assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)));
        }
    }
}

/// A camada de rede só leva IPv4, e o sistema põe na frente o IPv6 de um nome que tem os dois.
#[tokio::test]
async fn gateway_name_with_both_addresses_is_reached_by_ipv4() {
    let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    // Na mesma porta, quem aceita a conexão pelo IPv6 nunca responde.
    let _ipv6 = std::net::TcpListener::bind(("::1", gw.port)).unwrap();
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let profile = gw.profile_with("remotes", json!([{"host": "localhost", "port": gw.port, "proto": "tcp"}]));
    let (state, _) = connect(&mut client(&path).await, connect_cmd(profile, PASSWORD, "")).await;
    assert_eq!(state["state"], "connected", "{}", state);
    assert_eq!(os.calls()[0], OsCall::AddGatewayRoute(IpAddr::V4(Ipv4Addr::LOCALHOST)));

    let only_ipv6 = link::resolve(&Remote { host: "::1".into(), port: gw.port, proto: Proto::Tcp }).await.err();
    assert_eq!(only_ipv6.as_deref(), Some("The gateway ::1 has no IPv4 address, and IPv6 is not supported"));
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
    assert_eq!(login.peer_info, format!("IV_GUI_VER=VPN Connect {}\nIV_PROTO=138\nIV_NCP=2\nIV_CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\nIV_LZO_STUB=1\nIV_COMP_STUB=1\nIV_COMP_STUBv2=1\n", env!("CARGO_PKG_VERSION")));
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

/// O `connect` com a chave do canal de controle que o gateway espera.
fn keyed_cmd(gw: &FakeOpenVpn) -> Value {
    let mut cmd = connect_cmd(gw.profile(), PASSWORD, "");
    cmd["control_key"] = json!(gw.control_key());
    cmd
}

/// Conecta a um gateway que exige esta chave, com o canal de controle também para quem chama olhar.
async fn connect_with_key(options: OpenVpnOptions) -> (FakeOpenVpn, Client, Arc<FakeOs>, Vec<Value>) {
    let gw = FakeOpenVpn::start(options).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let (state, frames) = connect(&mut c, keyed_cmd(&gw)).await;
    assert_eq!(state["state"], "connected", "{}", state);
    (gw, c, os, frames)
}

fn with_key(key: GatewayKey) -> OpenVpnOptions {
    OpenVpnOptions { control_key: Some(key), ..Default::default() }
}

#[tokio::test]
async fn tls_auth_connects_with_each_direction_and_digest() {
    for direction in [None, Some(0), Some(1)] {
        for digest in ["SHA1", "SHA256", "SHA384", "SHA512"] {
            let (gw, _c, os, _) = connect_with_key(with_key(GatewayKey { direction, digest, ..GatewayKey::new("tls-auth") })).await;
            os.take_packets().tx.send(ip_packet(b"on")).await.unwrap();
            assert_eq!(gw.recv().await, ip_packet(b"on"));
        }
    }
}

#[tokio::test]
async fn tls_crypt_connects_with_the_group_key_and_with_the_client_key() {
    for key in [GatewayKey::new("tls-crypt"), GatewayKey::new("tls-crypt-v2"), GatewayKey { resend: true, ..GatewayKey::new("tls-crypt-v2") }] {
        // O `auth` do arquivo não vale aqui.
        let (gw, _c, os, _) = connect_with_key(with_key(GatewayKey { digest: "SHA512", ..key })).await;
        os.take_packets().tx.send(ip_packet(b"on")).await.unwrap();
        assert_eq!(gw.recv().await, ip_packet(b"on"));
    }
}

/// O `Trouble` do gateway falso perde, repete e troca a ordem dos pacotes de controle, nos dois sentidos.
#[tokio::test]
async fn login_by_udp_goes_through_lost_repeated_and_reordered_control_packets() {
    let keys = [
        None,
        Some(GatewayKey { direction: Some(0), ..GatewayKey::new("tls-auth") }),
        Some(GatewayKey::new("tls-crypt")),
        Some(GatewayKey::new("tls-crypt-v2")),
        Some(GatewayKey { resend: true, ..GatewayKey::new("tls-crypt-v2") }),
    ];
    let logins: tokio::task::JoinSet<()> = keys.into_iter().map(|control_key| async {
        let gw = FakeOpenVpn::start(OpenVpnOptions { client_cert: true, udp: true, lossy: true, control_key, ..Default::default() }).await;
        let (path, session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let mut profile = certificate_profile(&gw);
        // Mais pacotes do que a janela deixa sair sem confirmação.
        profile["openvpn"]["cert"] = json!(vec![&gw.client_cert; 10]);
        let mut cmd = connect_cmd(profile, "", &gw.client_key);
        cmd["control_key"] = json!(gw.control_key());
        c.send(cmd).await;
        // Com tanta perda, o login pode passar mais tempo calado do que o `recv` do teste espera.
        while !matches!(session.state(), State::Connected { .. }) {
            assert!(!matches!(session.state(), State::Disconnected { reason: Some(_), .. }), "{:?}", session.state());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // O canal de controle continua valendo com o túnel no ar.
        gw.say("NOTICE,later");
        while c.recv().await.expect("server closed the connection")["line"] != "gateway message: NOTICE" {}
        os.take_packets().tx.send(ip_packet(b"on")).await.unwrap();
        assert_eq!(gw.recv().await, ip_packet(b"on"));
    }).collect();
    logins.join_all().await;
}

const CONTROL_KEYS: [&str; 3] = ["tls-auth", "tls-crypt", "tls-crypt-v2"];

#[tokio::test]
async fn forged_and_repeated_control_packets_are_dropped_and_no_key_leaks() {
    for kind in CONTROL_KEYS {
        let (gw, mut c, _os, mut frames) = connect_with_key(OpenVpnOptions { noisy: true, ..with_key(GatewayKey::new(kind)) }).await;
        // Num horário mais novo, um número já visto volta a valer.
        gw.restart_numbers();
        gw.say("NOTICE,later");
        while frames.last().unwrap()["line"] != "gateway message: NOTICE" {
            frames.push(c.recv().await.expect("server closed the connection"));
        }
        c.send(json!({"v": 2, "cmd": "disconnect"})).await;
        while frames.last().unwrap()["state"] != "disconnected" {
            frames.push(c.recv().await.expect("server closed the connection"));
        }
        assert_eq!(frames.last().unwrap()["reason"], Value::Null);
        // Um pedaço da chave já seria demais: 30 bytes em base64.
        let key = gw.control_key().unwrap();
        for frame in &frames {
            assert!(!key.as_bytes().chunks(40).any(|part| frame.to_string().contains(std::str::from_utf8(part).unwrap())), "key leaked: {}", frame);
        }
    }
}

/// Só um pacote autêntico e novo prova que o gateway continua lá.
#[tokio::test]
async fn forged_and_repeated_control_packets_do_not_keep_the_session_up() {
    for kind in CONTROL_KEYS {
        let push = vec![PUSH.replace("ping 10,ping-restart 120", "ping 1,ping-restart 2")];
        let (gw, mut c, _os, _) = connect_with_key(OpenVpnOptions { push, ..with_key(GatewayKey::new(kind)) }).await;
        let stale = async {
            loop {
                gw.send_stale();
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        };
        let state = tokio::select! {
            state = next_state(&mut c) => state,
            () = stale => unreachable!(),
            () = tokio::time::sleep(Duration::from_secs(4)) => panic!("the session is still up"),
        };
        assert_eq!(state["reason"], "Tunnel dropped: No response from the gateway");
    }
}

#[tokio::test]
async fn wrong_control_key_ends_with_a_reason_that_mentions_it() {
    const AUTH: &str = "the tls-auth key, its key-direction or the auth digest in the .ovpn file may be wrong";
    const CRYPT: &str = "the tls-crypt key in the .ovpn file may be wrong";
    const CRYPT_V2: &str = "the tls-crypt-v2 key in the .ovpn file may be wrong";
    let tls_auth = GatewayKey { direction: Some(0), ..GatewayKey::new("tls-auth") };
    let other_key: fn(&mut Value) = |cmd| {
        let mut key = BASE64.decode(cmd["control_key"].as_str().unwrap().as_bytes()).unwrap();
        key[..256].iter_mut().for_each(|b| *b ^= 1);
        cmd["control_key"] = json!(BASE64.encode(&key));
    };
    let direction: fn(&mut Value) = |cmd| cmd["profile"]["openvpn"]["control_key"]["direction"] = json!(0);
    let no_direction: fn(&mut Value) = |cmd| cmd["profile"]["openvpn"]["control_key"]["direction"] = Value::Null;
    // O gateway aceita o que o cliente manda, mas responde com a outra metade da chave.
    let deaf = GatewayKey { direction: Some(1), ..GatewayKey::new("tls-auth") };
    for (key, change, hint) in [
        (tls_auth.clone(), other_key, AUTH),
        (tls_auth.clone(), direction, AUTH),
        (tls_auth.clone(), no_direction, AUTH),
        (deaf, no_direction, AUTH),
        (tls_auth, |cmd| cmd["profile"]["openvpn"]["auth"] = json!("SHA256"), AUTH),
        (GatewayKey::new("tls-crypt"), other_key, CRYPT),
        (GatewayKey::new("tls-crypt-v2"), other_key, CRYPT_V2),
    ] {
        // Por TCP, o openvpn fecha a conexão quando a chave não confere; outro gateway pode só se calar.
        for (mute, end) in [(None, "Connection closed by the gateway"), (Some(Mute::Reset), "The gateway did not answer in time")] {
            // O gateway que aceitou o cliente não fecha: é o prazo que termina.
            let end = if key.direction == Some(1) { "The gateway did not answer in time" } else { end };
            let gw = FakeOpenVpn::start(OpenVpnOptions { mute, ..with_key(key.clone()) }).await;
            let mut cmd = keyed_cmd(&gw);
            change(&mut cmd);
            let (path, _session) = start_session(allow_all(), Session::new(Arc::new(FakeOs::default())).with_tuning(short_login())).await;
            let (state, _) = connect(&mut client(&path).await, cmd).await;
            assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(format!("{}: {}", end, hint))), "{}", key.kind);
        }
    }

    // Depois que o gateway responde, a chave está certa: o motivo não a cita.
    let gw = FakeOpenVpn::start(OpenVpnOptions { mute: Some(Mute::Tls), ..with_key(GatewayKey::new("tls-crypt")) }).await;
    let (path, _session) = start_session(allow_all(), Session::new(Arc::new(FakeOs::default())).with_tuning(short_login())).await;
    let (state, _) = connect(&mut client(&path).await, keyed_cmd(&gw)).await;
    assert_eq!(state["reason"], "The gateway did not answer in time");
}

/// Um prazo de login que não atrasa o teste.
fn short_login() -> Tuning {
    Tuning { login_timeout: Some(Duration::from_millis(300)), ..Default::default() }
}

/// Conecta a um gateway com estas opções e devolve o estado `disconnected` em que o login termina.
async fn failed_login(options: OpenVpnOptions, cmd: impl FnOnce(&FakeOpenVpn) -> Value) -> Value {
    let gw = FakeOpenVpn::start(options).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let (state, _) = connect(&mut c, cmd(&gw)).await;
    assert_eq!(state["state"], "disconnected", "{}", state);
    assert!(os.calls().is_empty(), "{:?}", os.calls());
    state
}

#[tokio::test]
async fn refused_login_ends_with_login_failed_and_the_gateway_reason() {
    let wrong = |gw: &FakeOpenVpn| connect_cmd(gw.profile(), "wrong", "");
    for refuse_at_once in [false, true] {
        let state = failed_login(OpenVpnOptions { password: true, refuse_at_once, ..Default::default() }, wrong).await;
        assert_eq!((&state["cause"], &state["reason"]), (&json!("login-failed"), &json!("The gateway refused the login")));
    }

    let locked = OpenVpnOptions { push: vec!["AUTH_FAILED,Account\u{1b} locked".into()], ..Default::default() };
    let state = failed_login(locked, |gw| connect_cmd(gw.profile(), PASSWORD, "")).await;
    assert_eq!((&state["cause"], &state["reason"]), (&json!("login-failed"), &json!("The gateway refused the login: Account locked")));
}

#[tokio::test]
async fn other_login_failures_are_not_a_refused_login() {
    let cmd = |gw: &FakeOpenVpn| connect_cmd(gw.profile(), PASSWORD, "");
    let code = |message: &str| OpenVpnOptions { push: vec![message.into()], ..Default::default() };
    for (options, reason) in [
        (OpenVpnOptions { hang_up: true, ..Default::default() }, "Connection closed by the gateway: the gateway may have refused the login"),
        (code("PUSH_REPLY,ping 10"), "The gateway assigned no tunnel address"),
    ] {
        let state = failed_login(options, cmd).await;
        assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)));
    }

    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let state = failed_login(OpenVpnOptions::default(), |gw| connect_cmd(gw.profile_with("remotes", json!([{"host": "127.0.0.1", "port": closed, "proto": "tcp"}])), PASSWORD, "")).await;
    assert_eq!(state["cause"], Value::Null);
    assert!(state["reason"].as_str().unwrap().starts_with(&format!("Cannot reach 127.0.0.1:{}", closed)), "{}", state);
}

fn unknown_critical_extension(params: &mut CertificateParams) {
    let mut extension = CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 32473, 1], vec![5, 0]);
    extension.set_criticality(true);
    params.custom_extensions.push(extension);
}

#[tokio::test]
async fn gateway_certificate_must_come_from_the_file_authority_and_be_for_a_server() {
    const NOT_A_SERVER: &str = "The gateway's certificate is not a server certificate";
    for (certificate, reason) in [
        (GatewayCert::OtherAuthority, "The gateway's certificate was not issued by the certificate authority in the .ovpn file"),
        (GatewayCert::Client, NOT_A_SERVER),
        (GatewayCert::NoUsage, NOT_A_SERVER),
        // Da autoridade certa, mas recusado por outro motivo.
        (GatewayCert::Changed(|p| p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained)), "The gateway's certificate is one of a certificate authority (CA:TRUE), not of a gateway"),
        (GatewayCert::Changed(unknown_critical_extension), "The gateway's certificate is not accepted: UnsupportedCriticalExtension"),
    ] {
        // Nas duas versões do TLS que o Engine aceita.
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let state = failed_login(OpenVpnOptions { certificate, tls: vec![version], ..Default::default() }, |gw| connect_cmd(gw.profile(), PASSWORD, "")).await;
            assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)));
            assert_eq!(state["cert_digest"], Value::Null);
        }
    }
    // Sem o `remote-cert-tls` do arquivo, o certificado que não diz o uso passa.
    let gw = FakeOpenVpn::start(OpenVpnOptions { certificate: GatewayCert::NoUsage, ..Default::default() }).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    let (state, _) = connect(&mut client(&path).await, connect_cmd(gw.profile_with("remote_cert_tls", json!(false)), PASSWORD, "")).await;
    assert_eq!(state["state"], "connected", "{}", state);
}

#[tokio::test]
async fn verify_x509_name_is_checked_against_the_subject_or_the_common_name() {
    for (name, matches, accepted) in [
        ("vpn.example", "name", true),
        ("vpn.", "name-prefix", true),
        ("C=BR, O=Example, CN=vpn.example", "subject", true),
        ("vpn", "name", false),
        ("gw.", "name-prefix", false),
        ("CN=vpn.example", "subject", false),
    ] {
        let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
        let (path, _session, _os) = start_with_os(FakeOs::default()).await;
        let profile = gw.profile_with("verify_x509_name", json!({"name": name, "matches": matches}));
        let (state, _) = connect(&mut client(&path).await, connect_cmd(profile, PASSWORD, "")).await;
        if accepted {
            assert_eq!(state["state"], "connected", "{} {}: {}", matches, name, state);
        } else {
            assert_eq!(state["reason"], "The gateway's certificate is for \"C=BR, O=Example, CN=vpn.example\", not for the name in the .ovpn file");
        }
    }
}

/// O texto é o que o `openssl x509 -subject -nameopt sep_comma_plus_space,sname,utf8,esc_ctrl` dá para estes atributos.
#[tokio::test]
async fn the_subject_to_verify_uses_the_short_names_of_openssl() {
    const SUBJECT: &str = "C=BR, O=Example, CN=vpn.example, serialNumber=123, GN=Ana, SN=Souza, title=x, UID=abc, DC=corp, street=Rua 1, emailAddress=a@corp.example";
    let more = |params: &mut CertificateParams| {
        let attributes: [(&[u64], &str); 8] = [
            (&[2, 5, 4, 5], "123"),
            (&[2, 5, 4, 42], "Ana"),
            (&[2, 5, 4, 4], "Souza"),
            (&[2, 5, 4, 12], "x"),
            (&[0, 9, 2342, 19200300, 100, 1, 1], "abc"),
            (&[0, 9, 2342, 19200300, 100, 1, 25], "corp"),
            (&[2, 5, 4, 9], "Rua 1"),
            (&[1, 2, 840, 113549, 1, 9, 1], "a@corp.example"),
        ];
        attributes.into_iter().for_each(|(oid, value)| params.distinguished_name.push(DnType::from_oid(oid), value));
    };
    let gw = FakeOpenVpn::start(OpenVpnOptions { certificate: GatewayCert::Changed(more), ..Default::default() }).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    let profile = gw.profile_with("verify_x509_name", json!({"name": SUBJECT, "matches": "subject"}));
    let (state, _) = connect(&mut client(&path).await, connect_cmd(profile, PASSWORD, "")).await;
    assert_eq!(state["state"], "connected", "{}", state);
}

#[tokio::test]
async fn weak_tls_and_weak_certificates_end_with_a_clear_reason() {
    /// ServerHello do TLS 1.0, sem extensões, e o alerta de versão.
    const TLS_1_0_HELLO: &[u8] = &[
        0x16, 0x03, 0x01, 0x00, 0x2a, 0x02, 0x00, 0x00, 0x26, 0x03, 0x01, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
        27, 28, 29, 30, 31, 32, 0x00, 0x00, 0x2f, 0x00,
    ];
    const VERSION_ALERT: &[u8] = &[0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x46];
    const NO_CIPHER_ALERT: &[u8] = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    for (answer, reason) in [
        (TLS_1_0_HELLO, "The gateway only offers a TLS version older than 1.2, which is not safe"),
        (VERSION_ALERT, "The gateway only offers a TLS version older than 1.2, which is not safe"),
        (NO_CIPHER_ALERT, "The gateway accepts none of the TLS ciphers this app considers safe"),
    ] {
        let state = failed_login(OpenVpnOptions { raw_tls: Some(answer), ..Default::default() }, |gw| connect_cmd(gw.profile(), PASSWORD, "")).await;
        assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)));
    }
    for (certificate, ca, reason) in [
        (weak_certs::RSA_1024, weak_certs::CA, "The gateway's certificate has an RSA key of 1024 bits; at least 2048 are required"),
        (weak_certs::SHA1, weak_certs::CA, "The gateway's certificate has a signature with SHA-1, which is not safe; the gateway needs a new one"),
        (weak_certs::BY_CA_1024, weak_certs::CA_1024, "The certificate authority in the .ovpn file has an RSA key of 1024 bits; at least 2048 are required"),
        // Autoassinados, são também a autoridade do arquivo.
        (weak_certs::SELF_SIGNED_SHA1, weak_certs::SELF_SIGNED_SHA1, "The gateway's certificate has a signature with SHA-1, which is not safe; the gateway needs a new one"),
        (weak_certs::SELF_SIGNED_SHA224, weak_certs::SELF_SIGNED_SHA224, "The gateway's certificate is signed with an algorithm that is not supported"),
        (weak_certs::SELF_SIGNED_V1, weak_certs::SELF_SIGNED_V1, "The gateway's certificate is X.509 version 1, which is not supported; the gateway needs one of version 3"),
    ] {
        let options = OpenVpnOptions { certificate: GatewayCert::Ready(certificate), ..Default::default() };
        let state = failed_login(options, |gw| connect_cmd(gw.profile_with("ca", json!([ca])), PASSWORD, "")).await;
        assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)));
    }
}

/// Conecta a um gateway que manda esta configuração, com este Profile. Devolve o estado, os quadros e o SO.
async fn connected_with(push: &[&str], profile: impl FnOnce(&FakeOpenVpn) -> Value) -> (Value, Vec<Value>, Vec<OsCall>) {
    let gw = FakeOpenVpn::start(OpenVpnOptions { push: push.iter().map(|p| p.to_string()).collect(), ..Default::default() }).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let (state, frames) = connect(&mut client(&path).await, connect_cmd(profile(&gw), PASSWORD, "")).await;
    assert_eq!(state["state"], "connected", "{}", state);
    (state, frames, os.calls())
}

/// As rotas pelo túnel, na ordem, sem as que a camada de rede dá a cada servidor DNS.
fn routes(calls: &[OsCall]) -> Vec<Route> {
    calls.iter().filter_map(|c| if let OsCall::AddRoute(r) = c { Some(*r) } else { None }).filter(|r| r.mask != Ipv4Addr::BROADCAST).collect()
}

fn tunnel(calls: &[OsCall]) -> (String, String, u16) {
    calls.iter().find_map(|c| if let OsCall::Up { ip, peer, mtu } = c { Some((ip.to_string(), peer.to_string(), *mtu)) } else { None }).expect("no interface")
}

const TUNNEL_NET: &str = "10.8.0.0/24";

#[tokio::test]
async fn configuration_in_several_parts_is_joined() {
    let parts = [
        "PUSH_REPLY,route 10.1.0.0 255.255.0.0,dhcp-option DNS 10.1.0.53,push-continuation 2",
        "PUSH_REPLY,route 10.2.0.0 255.255.0.0,route 192.0.2.7,dhcp-option DNS 10.1.0.54,dhcp-option DOMAIN corp.example,push-continuation 2",
        "PUSH_REPLY,dhcp-option DOMAIN-SEARCH lab.example,topology subnet,ifconfig 10.8.0.6 255.255.255.0,push-continuation 1",
    ];
    // Sem `cipher`, vale a do arquivo.
    let (state, _, calls) = connected_with(&parts, |gw| gw.profile_with("data_ciphers_fallback", json!("AES-128-GCM"))).await;
    assert_eq!(routes(&calls), [route(TUNNEL_NET), route("10.1.0.0/16"), route("10.2.0.0/16")]);
    assert!(calls.contains(&OsCall::AddRoute(route("192.0.2.7"))), "{:?}", calls);
    assert_eq!(state["dns_servers"], json!(["10.1.0.53", "10.1.0.54"]));
    assert_eq!(state["dns_suffixes"], json!(["corp.example", "lab.example"]));
}

/// Um gateway que não negocia a cifra compara a linha de opções com a dele e avisa no log se ela difere.
#[tokio::test]
async fn options_announce_the_fallback_cipher_of_the_file() {
    for (fallback, announced) in [("aes-128-gcm", "cipher AES-128-GCM,auth [null-digest],keysize 128,"), ("BF-CBC", "cipher AES-256-GCM,auth [null-digest],keysize 256,"),
        // Em CBC, o `auth` é o HMAC dos pacotes.
        ("AES-192-CBC", "cipher AES-192-CBC,auth SHA1,keysize 192,")] {
        let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
        let (path, _session, _os) = start_with_os(FakeOs::default()).await;
        let (state, _) = connect(&mut client(&path).await, connect_cmd(gw.profile_with("cipher", json!(fallback)), PASSWORD, "")).await;
        assert_eq!(state["state"], "connected", "{}", state);
        let options = gw.logins().remove(0).options;
        assert!(options.contains(announced), "{}", options);
    }
}

#[tokio::test]
async fn file_routes_and_dns_add_to_the_gateway_ones_and_replace_them_with_route_nopull() {
    let push = format!("{},redirect-gateway def1", PUSH);
    let file = |gw: &FakeOpenVpn, nopull: bool| {
        let mut profile = gw.profile_with("route_nopull", json!(nopull));
        profile["openvpn"]["routes"] = json!(["172.20.0.0/16", "10.1.0.0/16"]);
        profile["openvpn"]["dns_servers"] = json!(["172.20.0.53"]);
        profile["openvpn"]["dns_domains"] = json!(["intra.example"]);
        profile
    };
    let (state, _, calls) = connected_with(&[PUSH], |gw| file(gw, false)).await;
    assert_eq!(routes(&calls), [route(TUNNEL_NET), route("10.1.0.0/16"), route("172.20.0.0/16")]);
    assert_eq!(state["dns_servers"], json!(["10.1.0.53", "172.20.0.53"]));
    assert_eq!(state["dns_suffixes"], json!(["corp.example", "intra.example"]));

    let (state, frames, calls) = connected_with(&[&push], |gw| file(gw, true)).await;
    assert_eq!(routes(&calls), [route(TUNNEL_NET), route("172.20.0.0/16"), route("10.1.0.0/16")]);
    assert_eq!(state["full_tunnel"], false);
    assert_eq!(state["dns_servers"], json!(["172.20.0.53"]));
    assert_eq!(state["dns_suffixes"], json!(["intra.example"]));
    let ignored = "ignoring from the gateway routes and DNS, because the .ovpn file has route-nopull: \
                   route 10.1.0.0 255.255.0.0; dhcp-option DNS 10.1.0.53; dhcp-option DOMAIN corp.example; redirect-gateway def1";
    assert!(lines(&frames).contains(&ignored), "{:?}", lines(&frames));
}

#[tokio::test]
async fn full_tunnel_comes_from_the_gateway_or_from_the_file() {
    let halves = [route("0.0.0.0/1"), route("128.0.0.0/1")];
    let redirect = format!("{},redirect-gateway def1 bypass-dhcp", PUSH);
    let default_route = format!("{},route 0.0.0.0 0.0.0.0 vpn_gateway", PUSH);
    for (push, field, value) in [
        (redirect.as_str(), "redirect_gateway", json!(false)),
        (default_route.as_str(), "redirect_gateway", json!(false)),
        (PUSH, "redirect_gateway", json!(true)),
        (PUSH, "routes", json!(["0.0.0.0/0"])),
    ] {
        let (state, _, calls) = connected_with(&[push], |gw| gw.profile_with(field, value)).await;
        assert_eq!((&state["full_tunnel"], &state["dns_servers"]), (&json!(true), &json!(["10.1.0.53"])), "{}", push);
        assert_eq!(routes(&calls), halves, "{}", push);
    }
    // Só o IPv6 desviado não é Full tunnel.
    let (state, _, _) = connected_with(&[&format!("{},redirect-gateway ipv6 !ipv4", PUSH)], FakeOpenVpn::profile).await;
    assert_eq!(state["full_tunnel"], false);
}

#[tokio::test]
async fn profile_networks_and_domains_replace_what_the_gateway_and_the_file_say() {
    let push = format!("{},redirect-gateway def1", PUSH);
    let (state, _, calls) = connected_with(&[&push], |gw| {
        let mut profile = gw.profile_with("routes", json!(["172.20.0.0/16"]));
        profile["tunnel_routes"] = json!(["192.0.2.0/24"]);
        profile["dns_match_domains"] = json!(["only.example"]);
        profile
    })
    .await;
    assert_eq!(routes(&calls), [route("192.0.2.0/24")]);
    assert_eq!((&state["full_tunnel"], &state["dns_suffixes"]), (&json!(false), &json!(["only.example"])));
}

#[tokio::test]
async fn subnet_net30_and_point_to_point_topologies_set_the_tunnel_addresses() {
    let base = "PUSH_REPLY,route 10.1.0.0 255.255.0.0,cipher AES-256-GCM";
    for (options, peer, network) in [
        ("topology subnet,ifconfig 10.8.0.6 255.255.255.0", "10.8.0.6", Some(TUNNEL_NET)),
        // A topologia pode estar só no arquivo.
        ("ifconfig 10.8.0.6 255.255.255.0", "10.8.0.6", Some(TUNNEL_NET)),
        ("topology net30,ifconfig 10.8.0.6 10.8.0.5", "10.8.0.5", None),
        ("topology p2p,ifconfig 10.8.0.6 10.8.0.1", "10.8.0.1", None),
    ] {
        let (state, _, calls) = connected_with(&[&format!("{},{}", base, options)], FakeOpenVpn::profile).await;
        assert_eq!(state["ip"], "10.8.0.6");
        assert_eq!(tunnel(&calls), ("10.8.0.6".into(), peer.into(), 1422), "{}", options);
        let expected: Vec<Route> = network.into_iter().chain(["10.1.0.0/16"]).map(route).collect();
        assert_eq!(routes(&calls), expected, "{}", options);
        // O par ponto a ponto também é alcançado pelo túnel.
        assert_eq!(calls.contains(&OsCall::AddRoute(route(peer))), network.is_none(), "{}", options);
    }
}

#[tokio::test]
async fn routes_outside_the_vpn_and_ipv6_are_ignored_with_a_log_line() {
    let push = format!(
        "{},route 10.2.0.0 255.255.0.0 vpn_gateway,route 10.3.0.0 255.255.0.0 10.8.0.1 5,route 10.4.0.0 255.255.0.0 10.8.0.9,\
         route 198.51.100.0 255.255.255.0 net_gateway,route 203.0.113.0 255.255.255.0 192.168.0.1,route host.example,route 10.5.0.0 255.0.255.0,\
         route-ipv6 2001:db8::/32,ifconfig-ipv6 2001:db8::6/64 2001:db8::1,dhcp-option DNS 2001:db8::53,sndbuf 393216",
        PUSH
    );
    let (state, frames, calls) = connected_with(&[&push], FakeOpenVpn::profile).await;
    assert_eq!(routes(&calls), [TUNNEL_NET, "10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16", "10.4.0.0/16"].map(route));
    assert_eq!(state["dns_servers"], json!(["10.1.0.53"]));
    for line in [
        "ignoring from the gateway routes that do not go through the VPN: route 198.51.100.0 255.255.255.0 net_gateway; \
         route 203.0.113.0 255.255.255.0 192.168.0.1; route host.example; route 10.5.0.0 255.0.255.0",
        "ignoring from the gateway IPv6, which is not supported: route-ipv6 2001:db8::/32; ifconfig-ipv6 2001:db8::6/64 2001:db8::1",
        "ignoring from the gateway DNS servers that are not IPv4 addresses: dhcp-option DNS 2001:db8::53",
        "ignoring from the gateway options with no use here: sndbuf",
    ] {
        assert!(lines(&frames).contains(&line), "{:?}", lines(&frames));
    }
}

#[tokio::test]
async fn thousands_of_routes_are_accepted_and_the_log_line_of_the_ignored_ones_is_cut() {
    const COUNT: usize = 4096;
    let all: Vec<String> = (0..COUNT).map(|n| format!("route 10.{}.{}.0 255.255.255.0", 100 + n / 256, n % 256)).collect();
    let mut parts: Vec<String> = all.chunks(400).map(|routes| format!("PUSH_REPLY,{},push-continuation 2", routes.join(","))).collect();
    parts.push("PUSH_REPLY,topology subnet,ifconfig 10.8.0.6 255.255.255.0,cipher AES-256-GCM,push-continuation 1".into());
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    let (_, _, calls) = connected_with(&parts, FakeOpenVpn::profile).await;
    // Com a rede do túnel.
    assert_eq!(routes(&calls).len(), COUNT + 1);

    let (_, frames, _) = connected_with(&parts, |gw| gw.profile_with("route_nopull", json!(true))).await;
    let line = format!("ignoring from the gateway routes and DNS, because the .ovpn file has route-nopull: {}; and {} more", all[..20].join("; "), COUNT - 20);
    assert!(lines(&frames).contains(&line.as_str()), "{:?}", lines(&frames));
}

#[tokio::test]
async fn interface_mtu_is_the_smaller_of_the_configured_one_and_what_fits_the_physical_network() {
    let pushed = format!("{},tun-mtu 1300", PUSH);
    for (push, file, mtu) in [(PUSH, 1380, 1380), (PUSH, 9000, 1422), (PUSH, 100, 576), (pushed.as_str(), 1380, 1300)] {
        let (_, _, calls) = connected_with(&[push], |gw| gw.profile_with("tun_mtu", json!(file))).await;
        assert_eq!(tunnel(&calls).2, mtu, "{} {}", push, file);
    }
}

/// O gateway falso recusa um datagrama maior que os 1464 bytes que uma rede de 1492, a do PPPoE, leva sem fragmentar.
#[tokio::test]
async fn interface_mtu_fills_the_physical_network_with_each_cipher_and_framing() {
    for (cipher, digest, framing, udp_mtu, tcp_mtu) in [
        ("AES-256-GCM", "SHA512", "", 1440, 1422),
        ("CHACHA20-POLY1305", "SHA1", "stub-v2", 1440, 1422),
        ("AES-192-GCM", "SHA1", "lzo", 1439, 1421),
        // Em CBC, 4 do cabeçalho, 16 do vetor inicial e o HMAC. Do resto valem os blocos inteiros, menos os 4 do número
        // e 1 de preenchimento: 1464 - 40 = 1424, e 1424 - 5 = 1419.
        ("AES-256-CBC", "SHA1", "", 1419, 1387),
        ("AES-128-CBC", "SHA256", "", 1403, 1387),
        ("AES-192-CBC", "SHA384", "stub-v2", 1387, 1371),
        ("AES-256-CBC", "SHA512", "stub", 1370, 1354),
    ] {
        for (udp, file, mtu) in [(true, Value::Null, udp_mtu), (false, Value::Null, tcp_mtu), (true, json!(1300), 1300)] {
            let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![PUSH_NO_CIPHER.into()], udp, cipher, digest, framing, ..Default::default() }).await;
            let (path, _session, os) = start_with_os(FakeOs::default()).await;
            let mut profile = gw.profile_with("tun_mtu", file);
            profile["openvpn"]["cipher"] = json!(cipher);
            profile["openvpn"]["auth"] = json!(digest);
            profile["openvpn"]["compress"] = if framing.is_empty() { Value::Null } else { json!(framing) };
            let (state, _) = connect(&mut client(&path).await, connect_cmd(profile, PASSWORD, "")).await;
            assert_eq!(state["state"], "connected", "{}", state);
            assert_eq!(tunnel(&os.calls()).2, mtu, "{} {} {}", cipher, digest, framing);
            let largest = ip_packet(&vec![7; usize::from(mtu) - 20]);
            let mut iface = os.take_packets();
            for _ in 0..50 {
                iface.tx.send(largest.clone()).await.unwrap();
                assert_eq!(gw.recv().await, largest);
                gw.send_ip(largest.clone());
                assert_eq!(inbound(&mut iface).await, largest);
            }
        }
    }
}

/// Um pacote IPv4 de mentira, com este conteúdo.
fn ip_packet(content: &[u8]) -> Vec<u8> {
    [&[0x45; 20][..], content].concat()
}

/// Próximo pacote que chega à interface.
async fn inbound(iface: &mut crate::net::Packets) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(5), iface.rx.recv()).await.expect("timeout waiting for a packet").unwrap()
}

#[tokio::test]
async fn packets_flow_both_ways_with_keys_from_the_prf_and_from_the_tls_exporter() {
    let base = "PUSH_REPLY,topology subnet,ifconfig 10.8.0.6 255.255.255.0";
    for options in [
        "peer-id 7,cipher AES-256-GCM",
        "peer-id 7,cipher AES-128-GCM",
        // Sem o id do par, o formato antigo do pacote.
        "cipher AES-256-GCM",
        "peer-id 7,cipher AES-192-GCM",
        "peer-id 7,cipher CHACHA20-POLY1305",
        "cipher CHACHA20-POLY1305",
        "peer-id 7,cipher AES-256-GCM,key-derivation tls-ekm",
        "peer-id 7,cipher AES-128-GCM,protocol-flags tls-ekm",
    ] {
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![format!("{},{}", base, options)], tls: vec![version], ..Default::default() }).await;
            let (path, _session, os) = start_with_os(FakeOs::default()).await;
            let ciphers = json!(["AES-256-GCM", "AES-192-GCM", "AES-128-GCM", "CHACHA20-POLY1305"]);
            let (state, _) = connect(&mut client(&path).await, connect_cmd(gw.profile_with("data_ciphers", ciphers), PASSWORD, "")).await;
            assert_eq!(state["state"], "connected", "{}: {}", options, state);
            let mut iface = os.take_packets();
            for content in [&b"first"[..], b"second"] {
                iface.tx.send(ip_packet(content)).await.unwrap();
                assert_eq!(gw.recv().await, ip_packet(content), "{}", options);
                gw.send_ip(ip_packet(content));
                assert_eq!(inbound(&mut iface).await, ip_packet(content), "{}", options);
            }
        }
    }
}

#[tokio::test]
async fn repeated_packets_are_dropped_and_bandwidth_counts_only_ip_traffic() {
    let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let (path, _session, os) = start_with_bandwidth_interval(Duration::from_millis(50)).await;
    let mut c = client(&path).await;
    let (state, _) = connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
    assert_eq!(state["state"], "connected", "{}", state);
    let mut iface = os.take_packets();

    iface.tx.send(ip_packet(&[1; 80])).await.unwrap();
    assert_eq!(gw.recv().await.len(), 100);
    gw.send_twice(ip_packet(b"once"));
    // A sondagem do gateway não é tráfego e não chega à interface.
    gw.send_ip(PING.to_vec());
    gw.send_ip(ip_packet(b"last"));
    assert_eq!(inbound(&mut iface).await, ip_packet(b"once"));
    assert_eq!(inbound(&mut iface).await, ip_packet(b"last"));
    loop {
        let v = c.recv().await.expect("server closed the connection");
        if v["event"] == "bandwidth" {
            let (rx, tx) = (v["rx_bytes"].as_u64().unwrap(), v["tx_bytes"].as_u64().unwrap());
            assert!(rx <= 48 && tx <= 100, "{} {}", rx, tx);
            if (rx, tx) == (48, 100) {
                break;
            }
        }
    }
}

/// Próximo estado.
async fn next_state(c: &mut Client) -> Value {
    loop {
        let v = c.recv().await.expect("server closed the connection");
        if v["event"] == "state" {
            return v;
        }
    }
}

#[tokio::test]
async fn silent_gateway_drops_the_session_at_the_ping_restart_deadline() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![PUSH.replace("ping 10,ping-restart 120", "ping 1,ping-restart 3")], ..Default::default() }).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let (state, _) = connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
    assert_eq!(state["state"], "connected", "{}", state);

    // Sem nada a mandar, sai uma sondagem por intervalo; ouvir o gateway adia o prazo.
    assert_eq!(gw.recv().await, PING);
    assert_eq!(gw.recv().await, PING);
    gw.send_ip(PING.to_vec());
    let heard = Instant::now();
    let state = next_state(&mut c).await;
    let silence = heard.elapsed();
    assert!((Duration::from_millis(2900)..Duration::from_millis(4000)).contains(&silence), "{:?}", silence);
    assert_eq!((&state["state"], &state["cause"]), (&json!("disconnected"), &json!("tunnel-dropped")));
    assert_eq!(state["reason"], "Tunnel dropped: No response from the gateway");
    assert!(os.applied().is_empty(), "{:?}", os.applied());
    gw.closed().await;
}

/// Sem `ping-restart` do gateway nem do arquivo, vale o padrão do protocolo, e só o 0 o desliga.
#[tokio::test]
async fn silent_gateway_without_ping_restart_drops_the_session_at_the_protocol_default() {
    let push = PUSH.replace("ping 10,ping-restart 120,", "");
    for (push, file, drops) in [(push.clone(), Value::Null, true), (push.clone(), json!(0), false), (format!("{},ping-restart 0", push), json!(60), false)] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push], ..Default::default() }).await;
        let (path, session, _os) = start_with_os(FakeOs::default()).await;
        let (state, _) = connect(&mut client(&path).await, connect_cmd(gw.profile_with("ping_restart", file), PASSWORD, "")).await;
        assert_eq!(state["state"], "connected", "{}", state);

        // Com o relógio do tokio parado, ele salta de um prazo ao seguinte.
        tokio::time::pause();
        let start = tokio::time::Instant::now();
        while matches!(session.state(), State::Connected { .. }) && start.elapsed() < Duration::from_secs(600) {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let elapsed = start.elapsed().as_secs();
        tokio::time::resume();
        assert_eq!((118..=122).contains(&elapsed), drops, "{} s", elapsed);
    }
}

#[tokio::test]
async fn closed_connection_drops_the_session_with_the_reason() {
    let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let (state, _) = connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
    assert_eq!(state["state"], "connected", "{}", state);
    gw.hang_up();
    let state = next_state(&mut c).await;
    assert_eq!((&state["cause"], &state["reason"]), (&json!("tunnel-dropped"), &json!("Tunnel dropped: Connection closed by the gateway")));
    assert!(os.applied().is_empty(), "{:?}", os.applied());
}

/// Um pacote para cada lado, com a resposta esperada.
async fn exchange(gw: &FakeOpenVpn, iface: &mut crate::net::Packets, content: &[u8]) {
    iface.tx.send(ip_packet(content)).await.unwrap();
    assert_eq!(gw.recv().await, ip_packet(content));
    gw.send_ip(ip_packet(content));
    assert_eq!(inbound(iface).await, ip_packet(content));
}

/// Espera o gateway falso receber este login, contado do começo, e a Sessão usar a chave que veio dele.
async fn renewed(gw: &FakeOpenVpn, iface: &mut crate::net::Packets, logins: usize) {
    for _ in 0..500 {
        if gw.logins().len() >= logins {
            return exchange(gw, iface, b"renewed").await;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the keys were not renewed");
}

#[tokio::test]
async fn keys_the_gateway_renews_enter_without_losing_a_packet() {
    let exporter = format!("{},protocol-flags tls-ekm", PUSH);
    for (udp, push) in [(false, PUSH), (true, PUSH), (false, exporter.as_str()), (true, exporter.as_str())] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { udp, push: vec![push.into()], password: true, ..Default::default() }).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
        let mut iface = os.take_packets();
        // O id vai até 7 e volta ao 1: o 0 é só da primeira chave.
        for round in 1..=9 {
            gw.renew_keys();
            // O túnel não para enquanto a troca corre.
            for n in 0..20u8 {
                exchange(&gw, &mut iface, &[round, n]).await;
            }
            renewed(&gw, &mut iface, usize::from(round) + 1).await;
            exchange(&gw, &mut iface, b"after").await;
            assert_eq!(gw.data_keys().last(), Some(&((round - 1) % 7 + 1)), "{} {}", udp, push);
        }
        assert!(gw.logins().iter().all(|login| login.password == PASSWORD));
        assert_eq!(disconnect(&mut c).await["reason"], Value::Null);
    }
}

/// Quantos segundos depois de conectar chega o segundo login, o das chaves novas; None se em 2 h não chega.
async fn first_renewal(push: &str, file: Value) -> Option<u64> {
    let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push.replace("ping-restart 120", "ping-restart 0")], ..Default::default() }).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    let (state, _) = connect(&mut client(&path).await, connect_cmd(gw.profile_with("reneg_sec", file), PASSWORD, "")).await;
    assert_eq!(state["state"], "connected", "{}", state);
    // Com o relógio do tokio parado, ele salta de um prazo ao seguinte.
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    while gw.logins().len() < 2 && start.elapsed() < Duration::from_secs(7200) {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let elapsed = start.elapsed().as_secs();
    tokio::time::resume();
    (gw.logins().len() == 2).then_some(elapsed)
}

#[tokio::test]
async fn the_engine_renews_the_keys_at_the_deadline_of_the_gateway_or_else_of_the_file() {
    let pushed = format!("{},reneg-sec 300", PUSH);
    let off = format!("{},reneg-sec 0", PUSH);
    for (push, file, expected) in [
        (PUSH, json!(120), Some(120)),
        (&pushed, json!(120), Some(300)),
        // O padrão do protocolo.
        (PUSH, Value::Null, Some(3600)),
        (PUSH, json!(0), None),
        (&off, json!(120), None),
    ] {
        let at = first_renewal(push, file.clone()).await;
        assert_eq!(at.is_some(), expected.is_some(), "{} {}: {:?}", push, file, at);
        if let (Some(at), Some(expected)) = (at, expected) {
            // Com a máquina carregada, o relógio parado salta alguns segundos enquanto os pacotes da renovação não chegam.
            assert!((expected..=expected + 30).contains(&at), "{} s instead of {}", at, expected);
        }
    }
}

/// Uma Sessão no ar com este ajuste do Engine: o cliente do canal, a interface e a camada de SO.
async fn up_with(cmd: Value, tuning: Tuning) -> (Client, crate::net::Packets, Arc<FakeOs>) {
    let os = Arc::new(FakeOs::default());
    let session = Session::new(os.clone()).with_tuning(tuning).with_reconnect(quick_reconnect());
    let (path, _) = start_session(allow_all(), session).await;
    let mut c = client(&path).await;
    let (state, _) = connect(&mut c, cmd).await;
    assert_eq!(state["state"], "connected", "{}", state);
    let iface = os.take_packets();
    (c, iface, os)
}

/// O reset do gateway falso nunca confirma o do cliente: para este, os dois pediram ao mesmo tempo.
#[tokio::test]
async fn keys_the_engine_renews_enter_without_losing_a_packet_even_if_both_sides_ask() {
    for udp in [false, true] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { udp, password: true, ..Default::default() }).await;
        // A cada 20 pacotes, sem esperar o fim dos números.
        let (_c, mut iface, _os) = up_with(connect_cmd(gw.profile(), PASSWORD, ""), Tuning { max_packets: Some(20), ..Default::default() }).await;
        let mut used = Vec::new();
        // Quantos pacotes saem enquanto uma troca corre depende da máquina. O teto só não deixa o teste sem fim.
        for n in 0..2000u32 {
            used = gw.data_keys();
            let key = used.last().copied().unwrap_or_default();
            if key == 7 {
                break;
            }
            if key % 2 == 1 && used.iter().rev().take_while(|k| **k == key).count() == 20 {
                // Na hora em que o Engine também pede: os dois pedidos podem se cruzar.
                gw.renew_keys();
            }
            // O gateway falso confere que nenhum número se repete nem falta.
            exchange(&gw, &mut iface, &n.to_be_bytes()).await;
        }
        used.dedup();
        assert_eq!(used, [0, 1, 2, 3, 4, 5, 6, 7]);
    }
}

/// Na renovação pela conta de pacotes, a chave anterior já passou dela. Ela segue mandando enquanto o gateway não usa a
/// nova, que ele pode ainda não aceitar. No fim da folga, outra renovação começa, e com ela a nova passa a mandar.
#[tokio::test]
async fn old_key_goes_on_past_the_packet_count_while_the_gateway_has_not_taken_the_new_one() {
    for udp in [false, true] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { udp, ..Default::default() }).await;
        let (mut c, iface, _os) = up_with(connect_cmd(gw.profile(), PASSWORD, ""), Tuning { max_packets: Some(20), ..Default::default() }).await;
        for n in 0..100u8 {
            if n == 20 {
                // Este aviso vai com a chave nova: quando ele aparece no log, o cliente já a tem.
                while gw.logins().len() < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                gw.say("NOTE");
                while c.recv().await.unwrap()["line"] != "gateway message: NOTE" {}
            }
            if n == 80 {
                // O pedido da outra renovação sai por um prazo, e o tempo aqui anda mais devagar que os pacotes.
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            iface.tx.send(ip_packet(&[n])).await.unwrap();
            assert_eq!(gw.recv().await, ip_packet(&[n]));
        }
        assert_eq!(gw.data_keys(), [[0; 80].as_slice(), &[1; 20]].concat());
    }
}

#[tokio::test]
async fn old_key_is_used_until_the_gateway_takes_the_new_one_and_forgotten_after_the_transition() {
    let push = format!("{},reneg-sec 0", PUSH.replace("ping-restart 120", "ping-restart 0"));
    let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push], ..Default::default() }).await;
    let (_c, mut iface, _os) = up_with(connect_cmd(gw.profile(), PASSWORD, ""), Tuning::default()).await;
    gw.renew_keys();
    while gw.logins().len() < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // O gateway ainda pode estar decidindo o login: até ele usar a chave nova, a anterior é a que ele aceita.
    for n in 0..5u8 {
        gw.send_ip_with_the_old_key(ip_packet(&[n]));
        assert_eq!(inbound(&mut iface).await, ip_packet(&[n]));
        iface.tx.send(ip_packet(&[n])).await.unwrap();
        assert_eq!(gw.recv().await, ip_packet(&[n]));
    }
    assert_eq!(gw.data_keys(), [0; 5]);
    gw.send_ip(ip_packet(b"new"));
    assert_eq!(inbound(&mut iface).await, ip_packet(b"new"));
    iface.tx.send(ip_packet(b"new")).await.unwrap();
    assert_eq!(gw.recv().await, ip_packet(b"new"));
    assert_eq!(gw.data_keys(), [0, 0, 0, 0, 0, 1]);
    // Um atrasado ainda é lido.
    gw.send_ip_with_the_old_key(ip_packet(b"late"));
    assert_eq!(inbound(&mut iface).await, ip_packet(b"late"));

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(3601)).await;
    tokio::time::resume();
    // A sondagem mostra que o Engine já acordou, e com ele o fim da transição.
    assert_eq!(gw.recv().await, PING);
    gw.send_ip_with_the_old_key(ip_packet(b"too late"));
    gw.send_ip(ip_packet(b"on"));
    assert_eq!(inbound(&mut iface).await, ip_packet(b"on"));
}

#[tokio::test]
async fn renewal_goes_through_the_key_of_the_control_channel_and_a_bad_network() {
    let v2 = GatewayKey { resend: true, ..GatewayKey::new("tls-crypt-v2") };
    for (key, udp, lossy) in [
        (None, true, true),
        (Some(GatewayKey::new("tls-auth")), false, false),
        (Some(GatewayKey::new("tls-crypt")), false, false),
        (Some(v2.clone()), false, false),
        (Some(v2), true, true),
    ] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { udp, lossy, noisy: key.is_some(), control_key: key, ..Default::default() }).await;
        let (_c, mut iface, _os) = up_with(keyed_cmd(&gw), Tuning::default()).await;
        gw.renew_keys();
        // O gateway só passa à chave nova quando o cliente confirma que a recebeu.
        while gw.data_keys().last() != Some(&1) {
            exchange(&gw, &mut iface, b"going on").await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// O que as renovações anunciam não contradiz a cifra que a primeira negociação escolheu.
#[tokio::test]
async fn renewal_keeps_the_cipher_in_use() {
    for (cipher, line) in [("AES-128-GCM", ",cipher AES-128-GCM,auth [null-digest],keysize 128,"), ("AES-256-CBC", ",cipher AES-256-CBC,auth SHA256,keysize 256,")] {
        let push = PUSH.replace("cipher AES-256-GCM", &format!("cipher {}", cipher));
        let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push], digest: "SHA256", ..Default::default() }).await;
        let profile = gw.profile_with_all(&json!({"auth": "SHA256", "data_ciphers": ["AES-256-GCM", "AES-128-GCM", "AES-256-CBC"]}));
        let (_c, mut iface, _os) = up_with(connect_cmd(profile, PASSWORD, ""), Tuning::default()).await;
        gw.renew_keys();
        renewed(&gw, &mut iface, 2).await;
        let login = gw.logins().remove(1);
        assert!(login.options.contains(line), "{}", login.options);
        assert!(login.peer_info.contains(&format!("IV_CIPHERS={}\n", cipher)) && !login.peer_info.contains("IV_NCP"), "{}", login.peer_info);
    }
}

#[tokio::test]
async fn token_of_the_gateway_goes_instead_of_the_password_and_never_leaves_the_engine() {
    // `YW5hLnRva2Vu` é `ana.token`.
    let push = format!("{},auth-token t0ken-one,auth-token-user YW5hLnRva2Vu", PUSH);
    let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push], ..Default::default() }).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let (_, mut frames) = connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
    let mut iface = os.take_packets();
    gw.renew_keys();
    renewed(&gw, &mut iface, 2).await;
    // O gateway o troca com a Sessão no ar.
    gw.say("PUSH_REPLY,auth-token t0ken-two");
    while lines(&frames).last() != Some(&"gateway message: PUSH_REPLY") {
        frames.push(c.recv().await.unwrap());
    }
    gw.renew_keys();
    renewed(&gw, &mut iface, 3).await;
    let logins: Vec<_> = gw.logins().into_iter().map(|login| (login.username, login.password)).collect();
    let login = |user: &str, password: &str| (user.to_string(), password.to_string());
    assert_eq!(logins, [login(USERNAME, PASSWORD), login("ana.token", "t0ken-one"), login("ana.token", "t0ken-two")]);
    frames.push(disconnect(&mut c).await);
    let seen = json!(frames).to_string();
    for secret in ["t0ken", "YW5hLnRva2Vu", PASSWORD] {
        assert!(!seen.contains(secret), "{} in {}", secret, seen);
    }
}

#[tokio::test]
async fn one_time_code_is_not_repeated_when_the_keys_are_renewed() {
    // Sem token, vai só a senha; com ele, o token.
    for (push, second) in [(PUSH.to_string(), PASSWORD), (format!("{},auth-token t0ken", PUSH), "t0ken")] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push], ..Default::default() }).await;
        let (_c, mut iface, _os) = up_with(static_cmd(&gw, Some("482913")), Tuning::default()).await;
        gw.renew_keys();
        renewed(&gw, &mut iface, 2).await;
        assert_eq!(gw.logins()[1].password, second);
    }
    // O CRV1 tem também outro usuário.
    let gw = FakeOpenVpn::start(OpenVpnOptions { answers: vec![Answer::Say(CRV1)], ..Default::default() }).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
    assert_eq!(answer(&mut c, "482913").await.0["state"], "connected");
    gw.renew_keys();
    renewed(&gw, &mut os.take_packets(), 3).await;
    assert_eq!((gw.logins()[2].username.as_str(), gw.logins()[2].password.as_str()), (USERNAME, PASSWORD));
}

#[tokio::test]
async fn login_refused_at_the_renewal_ends_the_session_with_the_reason_and_is_not_repeated() {
    let again = "; connect again";
    let token = format!("{},auth-token t0ken", PUSH);
    for (push, answer, otp, reason) in [
        (PUSH, "AUTH_FAILED", None, format!("The gateway refused the login{}", again)),
        // Com o token recusado, o login seguinte pede outro código.
        (&token, "AUTH_FAILED,SESSION: token expired", Some("482913"), format!("The gateway refused the login: SESSION: token expired{} with a new code", again)),
        (PUSH, "AUTH_FAILED", Some("482913"), format!("The gateway refused the login{} with a new code", again)),
        (PUSH, CRV1, None, format!("The gateway asked for a code{}", again)),
        (PUSH, "AUTH_PENDING", None, format!("The gateway requires another login step, such as signing in through the browser, which is not supported{}", again)),
    ] {
        for udp in [false, true] {
            let gw = FakeOpenVpn::start(OpenVpnOptions { udp, push: vec![push.into()], answers: vec![Answer::Accept, Answer::Say(answer)], ..Default::default() }).await;
            let mut cmd = if otp.is_some() { static_cmd(&gw, otp) } else { connect_cmd(gw.profile(), PASSWORD, "") };
            cmd["auto_reconnect"] = json!(true);
            let (mut c, _iface, os) = up_with(cmd, Tuning::default()).await;
            gw.renew_keys();
            let state = next_state(&mut c).await;
            assert_eq!((&state["state"], &state["cause"]), (&json!("disconnected"), &json!("expired")), "{}", state);
            assert_eq!(state["reason"], format!("Could not renew the keys: {}", reason));
            assert!(os.applied().is_empty(), "{:?}", os.applied());
            assert_eq!(gw.logins().len(), 2);
        }
    }
}

/// O certificado de cada TLS novo é conferido como o do primeiro. Nada foi recusado pelo gateway, e a senha só sai depois
/// dessa conferência: a Reconexão automática pode agir.
#[tokio::test]
async fn bad_certificate_at_the_renewal_drops_the_tunnel_before_the_password_goes_out() {
    for udp in [false, true] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { udp, renews_with_other_authority: true, ..Default::default() }).await;
        let (mut c, _iface, _os) = up_with(connect_cmd(gw.profile(), PASSWORD, ""), Tuning::default()).await;
        gw.renew_keys();
        let state = next_state(&mut c).await;
        let reason = "Tunnel dropped: Could not renew the keys: The gateway's certificate was not issued by the certificate authority in the .ovpn file";
        assert_eq!((&state["cause"], &state["reason"]), (&json!("tunnel-dropped"), &json!(reason)));
        assert_eq!(gw.logins().len(), 1);

        let gw = FakeOpenVpn::start(OpenVpnOptions { udp, renews_with_other_authority: true, ..Default::default() }).await;
        let mut cmd = connect_cmd(gw.profile(), PASSWORD, "");
        cmd["auto_reconnect"] = json!(true);
        let (mut c, _iface, _os) = up_with(cmd, Tuning::default()).await;
        gw.renew_keys();
        let state = next_state(&mut c).await;
        assert_eq!((&state["state"], &state["resuming"]), (&json!("connecting"), &json!(true)), "{}", state);
    }
}

/// Com uma renovação pedida, o gateway segue com a chave anterior até o Engine contar que ele já devia estar com a nova: o
/// prazo do `short_login` é de 300 ms, e o da suspeita, de uma vez e meia ele.
async fn keep_the_old_key(gw: &FakeOpenVpn, iface: &mut crate::net::Packets) {
    for n in 0..9u8 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        gw.send_ip_with_the_old_key(ip_packet(&[n]));
        assert_eq!(inbound(iface).await, ip_packet(&[n]));
        iface.tx.send(ip_packet(&[n])).await.unwrap();
        assert_eq!(gw.recv().await, ip_packet(&[n]));
    }
}

/// O openvpn 2.4 não diz que recusou: segue com a chave anterior e um dia fecha a conexão.
#[tokio::test]
async fn gateway_that_never_uses_the_new_key_may_have_refused_the_login() {
    for (password, otp, notice, cause, reason) in [
        (PASSWORD, None, None, "expired", "Tunnel dropped: Connection closed by the gateway: it may have refused the login when the keys were renewed; connect again"),
        (PASSWORD, Some("482913"), None, "expired", "Tunnel dropped: Connection closed by the gateway: it may have refused the login when the keys were renewed; connect again with a new code"),
        // O motivo que ele dá para sair não diz nada do login da renovação.
        (PASSWORD, None, Some("RESTART"), "expired", "Tunnel dropped: The gateway asked to reconnect: it may have refused the login when the keys were renewed; connect again"),
        (PASSWORD, None, Some("EXIT"), "expired", "Tunnel dropped: The gateway left the session: it may have refused the login when the keys were renewed; connect again"),
        // Só com o certificado não há senha que ele recuse.
        ("", None, None, "tunnel-dropped", "Tunnel dropped: Connection closed by the gateway"),
    ] {
        let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
        let mut cmd = match otp {
            Some(_) => static_cmd(&gw, otp),
            None if password.is_empty() => connect_cmd(certificate_profile(&gw), "", &gw.client_key),
            None => connect_cmd(gw.profile(), password, ""),
        };
        cmd["auto_reconnect"] = json!(!password.is_empty());
        let (mut c, mut iface, _os) = up_with(cmd, short_login()).await;
        gw.renew_keys();
        keep_the_old_key(&gw, &mut iface).await;
        assert_eq!(gw.data_keys(), [0; 9]);
        match notice {
            Some(notice) => gw.say(notice),
            None => gw.hang_up(),
        }
        let state = next_state(&mut c).await;
        assert_eq!((&state["state"], &state["cause"], &state["reason"]), (&json!("disconnected"), &json!(cause), &json!(reason)));
        assert_eq!(gw.logins().len(), 2);
    }
}

/// O 2.4 segue com a chave anterior e só fecha a conexão ao começar outra renovação: a senha da primeira é suspeita.
#[tokio::test]
async fn another_renewal_does_not_clear_the_doubt_about_the_last_login() {
    let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let (mut c, _iface, _os) = up_with(resumable(connect_cmd(gw.profile(), PASSWORD, "")), Tuning::default()).await;
    gw.renew_keys();
    while gw.logins().len() < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    gw.renew_keys();
    gw.hang_up();
    let reason = "Tunnel dropped: Connection closed by the gateway: it may have refused the login when the keys were renewed; connect again";
    assert_gives_up(&mut c, "expired", reason).await;
    assert!(gw.logins().len() <= 3, "the password went again");
}

/// Por TCP, a recusa da renovação também pode ser só a conexão fechada, antes ou depois da mensagem de chaves do gateway:
/// até ele usar a chave nova, não há como saber, e a senha não vai de novo.
#[tokio::test]
async fn connection_closed_during_the_renewal_may_be_a_refused_login() {
    let token = format!("{},auth-token t0ken", PUSH);
    let reason = "Tunnel dropped: Connection closed by the gateway: it may have refused the login when the keys were renewed; connect again";
    let new_code = format!("{} with a new code", reason);
    for (second, password, push, otp, sent, end) in [
        (Answer::HangUp, PASSWORD, PUSH, None, &[PASSWORD][..], Some(reason)),
        (Answer::Accept, PASSWORD, PUSH, None, &[PASSWORD], Some(reason)),
        // O token recusado não é a senha, que vai no lugar dele se o login não levou um código.
        (Answer::HangUp, PASSWORD, &token, None, &["t0ken", PASSWORD], None),
        (Answer::HangUp, PASSWORD, &token, Some("482913"), &["t0ken"], Some(&new_code)),
        // Com as chaves trocadas, o mais provável é que o gateway só tenha saído, e o token ainda serve.
        (Answer::Accept, PASSWORD, &token, Some("482913"), &["t0ken", "t0ken"], None),
        // Só com o certificado não há senha que ele recuse.
        (Answer::HangUp, "", PUSH, None, &["", ""], None),
    ] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push.into()], answers: vec![Answer::Accept, second], ..Default::default() }).await;
        let cmd = match otp {
            Some(_) => static_cmd(&gw, otp),
            None if password.is_empty() => connect_cmd(certificate_profile(&gw), "", &gw.client_key),
            None => connect_cmd(gw.profile(), password, ""),
        };
        let (mut c, _iface, os) = up_with(resumable(cmd), Tuning::default()).await;
        gw.renew_keys();
        if let Answer::Accept = second {
            while gw.logins().len() < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            gw.hang_up();
        }
        match end {
            Some(reason) => {
                assert_gives_up(&mut c, "expired", reason).await;
                assert!(os.applied().is_empty(), "{:?}", os.applied());
            }
            None => drop(assert_back(&mut c).await),
        }
        assert_eq!(gw.logins()[1..].iter().map(|login| &login.password[..]).collect::<Vec<_>>(), sent);
    }
}

#[tokio::test]
async fn renewal_the_gateway_ignores_is_tried_again_while_the_tunnel_goes_on() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { deaf_renewals: 2, ..Default::default() }).await;
    // Antes da conexão: o prazo da renovação conta do fim do login, e a máquina pode demorar a chegar aqui depois dele.
    let start = Instant::now();
    let (_c, mut iface, _os) = up_with(connect_cmd(gw.profile_with("reneg_sec", json!(1)), PASSWORD, ""), short_login()).await;
    while gw.logins().len() < 2 {
        exchange(&gw, &mut iface, b"going on").await;
        assert!(start.elapsed() < Duration::from_secs(8), "the renewal was not tried again");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // O primeiro pedido sai em 2 s, e cada um dos dois ignorados espera 300 ms.
    assert!(start.elapsed() > Duration::from_millis(2500), "{:?}", start.elapsed());
    renewed(&gw, &mut iface, 2).await;
}

/// O gateway ignora o pedido do Engine e, com essa tentativa aberta, pede ele mesmo: por TCP, só um pedido repetido chega.
#[tokio::test]
async fn request_the_gateway_ignored_goes_again_when_the_gateway_asks() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { deaf_renewals: 1, ..Default::default() }).await;
    let (_c, mut iface, _os) = up_with(connect_cmd(gw.profile_with("reneg_sec", json!(1)), PASSWORD, ""), Tuning::default()).await;
    // O pedido do Engine sai em 2 s, e a tentativa dele vale por 60 s.
    tokio::time::sleep(Duration::from_secs(3)).await;
    gw.renew_keys();
    renewed(&gw, &mut iface, 2).await;
}

#[tokio::test]
async fn keys_that_are_never_renewed_drop_the_session_when_they_expire() {
    let push = PUSH.replace("ping-restart 120", "ping-restart 0");
    let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push], deaf_renewals: usize::MAX, ..Default::default() }).await;
    let (path, session, _os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    connect(&mut c, connect_cmd(gw.profile_with("reneg_sec", json!(60)), PASSWORD, "")).await;
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    while matches!(session.state(), State::Connected { .. }) && start.elapsed() < Duration::from_secs(7200) {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let elapsed = start.elapsed().as_secs();
    tokio::time::resume();
    // A transição de 1 h conta do primeiro pedido.
    assert!((3660..3670).contains(&elapsed), "{} s", elapsed);
    let state = next_state(&mut c).await;
    assert_eq!((&state["cause"], &state["reason"]), (&json!("tunnel-dropped"), &json!("Tunnel dropped: Could not renew the keys: The gateway did not answer in time")));
}

/// O silêncio depois da senha pode ser a recusa dela: outra tentativa a repetiria. O login da Reconexão automática pode,
/// porque o gateway o responde.
#[tokio::test]
async fn renewal_without_an_answer_after_the_password_drops_the_session() {
    for auto_reconnect in [false, true] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { answers: vec![Answer::Accept, Answer::Silence], ..Default::default() }).await;
        let mut cmd = connect_cmd(gw.profile(), PASSWORD, "");
        cmd["auto_reconnect"] = json!(auto_reconnect);
        let (mut c, _iface, _os) = up_with(cmd, short_login()).await;
        gw.renew_keys();
        let state = next_state(&mut c).await;
        if auto_reconnect {
            assert_eq!((&state["state"], &state["resuming"]), (&json!("connecting"), &json!(true)), "{}", state);
            assert_eq!(next_state(&mut c).await["state"], "connected");
            assert_eq!(gw.logins().len(), 3);
        } else {
            let reason = "Tunnel dropped: Could not renew the keys: The gateway did not answer in time: it may have refused the login";
            assert_eq!((&state["cause"], &state["reason"]), (&json!("tunnel-dropped"), &json!(reason)));
            assert_eq!(gw.logins().len(), 2);
        }
    }
}

#[tokio::test]
async fn control_messages_during_the_session_are_acknowledged_and_only_their_kind_is_logged() {
    let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
    gw.say("PUSH_REPLY,auth-token s3cret-token");
    loop {
        let v = c.recv().await.expect("server closed the connection");
        assert!(!v.to_string().contains("s3cret-token"), "secret leaked: {}", v);
        if v["line"] == "gateway message: PUSH_REPLY" {
            break;
        }
    }
    // O túnel continua.
    os.take_packets().tx.send(ip_packet(b"on")).await.unwrap();
    assert_eq!(gw.recv().await, ip_packet(b"on"));
}

#[tokio::test]
async fn disconnect_and_cancel_undo_everything_at_each_step_of_a_mute_gateway() {
    for mute in [Mute::Reset, Mute::Tls, Mute::Keys, Mute::Push] {
        for cmd in ["disconnect", "cancel"] {
            let gw = FakeOpenVpn::start(OpenVpnOptions { mute: Some(mute), ..Default::default() }).await;
            let (path, _session, os) = start_with_os(FakeOs::default()).await;
            let mut c = client(&path).await;
            c.send(connect_cmd(gw.profile(), PASSWORD, "")).await;
            assert_eq!(next_state(&mut c).await["state"], "connecting");
            gw.opened().await;
            if matches!(mute, Mute::Keys | Mute::Push) {
                while gw.logins().is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
            c.send(json!({"v": 2, "cmd": cmd})).await;
            let asked = Instant::now();
            let state = next_state(&mut c).await;
            assert_eq!((&state["state"], &state["reason"]), (&json!("disconnected"), &Value::Null), "{}", state);
            assert!(asked.elapsed() < Duration::from_secs(2), "{:?}", asked.elapsed());
            gw.closed().await;
            assert!(os.calls().is_empty(), "{:?}", os.calls());
        }
    }
}

#[tokio::test]
async fn disconnect_with_a_mute_gateway_undoes_the_network() {
    let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
    // O gateway falso não responde a sondagem nem a despedida.
    let asked = Instant::now();
    assert_eq!(disconnect(&mut c).await["reason"], Value::Null);
    assert!(asked.elapsed() < Duration::from_secs(1), "{:?}", asked.elapsed());
    gw.closed().await;
    assert!(os.applied().is_empty(), "{:?}", os.applied());
}

/// Por UDP não há conexão a fechar, e só o aviso diz ao gateway que o cliente saiu.
#[tokio::test]
async fn disconnect_by_udp_tells_the_gateway_in_the_way_it_understands() {
    let by_control = format!("{},protocol-flags cc-exit tls-ekm", PUSH);
    for (push, file, notices) in [
        (by_control.clone(), Value::Null, vec![b"EXIT\0".to_vec()]),
        (PUSH.into(), Value::Null, vec![EXIT.to_vec()]),
        (PUSH.into(), json!(3), vec![EXIT.to_vec(); 3]),
        (format!("{},explicit-exit-notify 2", PUSH), json!(3), vec![EXIT.to_vec(); 2]),
        (by_control, json!(0), vec![]),
        (PUSH.into(), json!(0), vec![]),
    ] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { udp: true, push: vec![push.clone()], ..Default::default() }).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        let (state, _) = connect(&mut c, connect_cmd(gw.profile_with("explicit_exit_notify", file), PASSWORD, "")).await;
        assert_eq!(state["state"], "connected", "{}", state);
        let asked = Instant::now();
        assert_eq!(disconnect(&mut c).await["reason"], Value::Null);
        assert!(asked.elapsed() < Duration::from_millis(500), "{:?}", asked.elapsed());
        assert!(os.applied().is_empty(), "{:?}", os.applied());
        for notice in &notices {
            assert_eq!(&gw.recv().await, notice, "{}", push);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(gw.received(), 0, "{}", push);
    }
}

/// O openvpn só lê o canal de controle da chave mais nova: no meio de uma renovação, o aviso espera por ela.
#[tokio::test]
async fn disconnect_by_udp_in_the_middle_of_a_renewal_still_tells_the_gateway() {
    let push = format!("{},protocol-flags cc-exit tls-ekm", PUSH);
    let gw = FakeOpenVpn::start(OpenVpnOptions { udp: true, push: vec![push], ..Default::default() }).await;
    let (mut c, _iface, _os) = up_with(connect_cmd(gw.profile(), PASSWORD, ""), Tuning::default()).await;
    gw.renew_keys();
    // O gateway falso lê a ordem antes do que o cliente mandar.
    tokio::task::yield_now().await;
    disconnect(&mut c).await;
    assert_eq!(gw.recv().await, b"EXIT\0");
}

/// O aviso pelo canal de controle espera a confirmação, mas só até o prazo da sessão.
#[tokio::test]
async fn disconnect_by_udp_from_a_gateway_that_is_gone_ends_at_the_deadline() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { udp: true, push: vec![format!("{},protocol-flags cc-exit", PUSH)], ..Default::default() }).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
    gw.close_port().await;
    let asked = Instant::now();
    assert_eq!(disconnect(&mut c).await["reason"], Value::Null);
    assert!((Duration::from_millis(900)..Duration::from_secs(2)).contains(&asked.elapsed()), "{:?}", asked.elapsed());
    assert!(os.applied().is_empty(), "{:?}", os.applied());
}

/// O mesmo quando quem desiste é o Engine, que tem o prazo dele.
#[tokio::test]
async fn session_ended_by_the_engine_does_not_wait_for_a_gateway_that_is_gone() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { udp: true, push: vec![format!("{},protocol-flags cc-exit", PUSH)], ..Default::default() }).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
    gw.send_unframed(vec![0x66, 0x45, 1, 2, 3, 4, 5]);
    // Por UDP, o gateway falso só passa a não responder.
    gw.hang_up();
    let asked = Instant::now();
    assert_eq!(next_state(&mut c).await["reason"], "Tunnel dropped: The gateway compresses packets, which is not supported");
    assert!((Duration::from_millis(800)..Duration::from_secs(2)).contains(&asked.elapsed()), "{:?}", asked.elapsed());
    assert!(os.applied().is_empty(), "{:?}", os.applied());
}

#[tokio::test]
async fn mute_gateway_ends_the_login_at_the_deadline() {
    for mute in [Mute::Reset, Mute::Push] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { mute: Some(mute), ..Default::default() }).await;
        let (path, _session) = start_session(allow_all(), Session::new(Arc::new(FakeOs::default())).with_tuning(short_login())).await;
        let (state, _) = connect(&mut client(&path).await, connect_cmd(gw.profile(), PASSWORD, "")).await;
        assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!("The gateway did not answer in time")));
    }
}

/// Uma porta de loopback em que ninguém escuta.
fn closed_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// O `connect` de um Profile com estes gateways, na ordem.
fn several_cmd(gateways: &[&FakeOpenVpn], password: &str) -> Value {
    let remotes: Vec<Value> = gateways.iter().map(|gw| gw.profile()["openvpn"]["remotes"][0].clone()).collect();
    let mut profile = gateways[0].profile_with("remotes", json!(remotes));
    profile["openvpn"]["ca"] = json!(gateways.iter().map(|gw| gw.ca()).collect::<Vec<_>>());
    connect_cmd(profile, password, "")
}

/// Conecta com o prazo de cada gateway encurtado, e devolve o estado final, as linhas do log e o SO.
async fn connect_soon(cmd: Value) -> (Value, Vec<Value>, Arc<FakeOs>) {
    let os = Arc::new(FakeOs::default());
    let (path, _session) = start_session(allow_all(), Session::new(os.clone()).with_tuning(Tuning { login_timeout: Some(Duration::from_secs(1)), ..Default::default() })).await;
    let (state, frames) = connect(&mut client(&path).await, cmd).await;
    (state, frames, os)
}

#[tokio::test]
async fn gateways_that_do_not_answer_give_way_to_the_next_one_by_udp_or_tcp() {
    for udp in [true, false] {
        let mute = FakeOpenVpn::start(OpenVpnOptions { mute: Some(Mute::Reset), udp: !udp, ..Default::default() }).await;
        let good = FakeOpenVpn::start(OpenVpnOptions { udp, ..Default::default() }).await;
        let mut cmd = several_cmd(&[&mute, &good], PASSWORD);
        // Nem o sistema alcança este, e o endereço dele não pode acabar na rota.
        let closed = closed_port();
        cmd["profile"]["openvpn"]["remotes"].as_array_mut().unwrap().insert(0, json!({"host": "0.0.0.0", "port": closed, "proto": "udp"}));
        let (state, frames, os) = connect_soon(cmd).await;
        assert_eq!(state["state"], "connected", "{}", state);
        assert_eq!(os.calls()[0], OsCall::AddGatewayRoute(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let (this, other) = if udp { ("udp", "tcp") } else { ("tcp", "udp") };
        let tried: Vec<_> = lines(&frames).into_iter().filter(|l| l.starts_with("trying the gateway")).map(String::from).collect();
        assert_eq!(
            tried,
            [format!("trying the gateway 0.0.0.0:{}/udp", closed), format!("trying the gateway 127.0.0.1:{}/{}", mute.port, other), format!("trying the gateway 127.0.0.1:{}/{}", good.port, this)]
        );
        assert_eq!(good.logins().len(), 1);
    }
}

#[tokio::test]
async fn login_without_any_gateway_answering_ends_with_a_reason_that_names_them() {
    let udp = FakeOpenVpn::start(OpenVpnOptions { mute: Some(Mute::Reset), udp: true, ..Default::default() }).await;
    let tcp = FakeOpenVpn::start(OpenVpnOptions { mute: Some(Mute::Tls), ..Default::default() }).await;
    let (state, _, os) = connect_soon(several_cmd(&[&udp, &tcp], PASSWORD)).await;
    let reason = format!(
        "Could not connect to any gateway. 127.0.0.1:{}/udp: The gateway did not answer in time; 127.0.0.1:{}/tcp: The gateway did not answer in time",
        udp.port, tcp.port
    );
    assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)));
    assert!(os.calls().is_empty(), "{:?}", os.calls());

    // Nenhum fica de fora, por mais que sejam.
    let closed: Vec<u16> = (0..25).map(|_| closed_port()).collect();
    let remotes: Vec<_> = closed.iter().map(|port| json!({"host": "127.0.0.1", "port": port, "proto": "udp"})).collect();
    let (state, _, _) = connect_soon(connect_cmd(udp.profile_with("remotes", json!(remotes)), PASSWORD, "")).await;
    for port in closed {
        assert!(state["reason"].as_str().unwrap().contains(&format!("127.0.0.1:{}/udp: ", port)), "{}", state);
    }

    // Por UDP, uma porta fechada responde na hora, e a culpa não é da chave.
    let gw = FakeOpenVpn::start(OpenVpnOptions { udp: true, ..with_key(GatewayKey::new("tls-crypt")) }).await;
    gw.close_port().await;
    let (state, _, _) = connect_soon(keyed_cmd(&gw)).await;
    let reason = state["reason"].as_str().unwrap();
    assert!(reason.starts_with(&format!("Cannot reach 127.0.0.1:{}: ", gw.port)) && !reason.contains("tls-crypt"), "{}", reason);

    // Por UDP, o openvpn que recusa o certificado do cliente se cala no meio do TLS.
    for tls in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { udp: true, client_cert: true, tls: vec![tls], ..Default::default() }).await;
        let (cert, key) = Authority::new().issue(USERNAME, None);
        let mut profile = certificate_profile(&gw);
        profile["openvpn"]["cert"] = json!([BASE64.encode(&cert)]);
        let (state, _, _) = connect_soon(connect_cmd(profile, "", &BASE64.encode(key.secret_der()))).await;
        assert_eq!(state["reason"], "The gateway did not answer in time: it may have refused the certificate in the .ovpn file");
    }

    // Calado desde o começo, pode ser a chave.
    let gw = FakeOpenVpn::start(OpenVpnOptions { udp: true, ..with_key(GatewayKey::new("tls-crypt")) }).await;
    let mut cmd = keyed_cmd(&gw);
    cmd["control_key"] = json!(BASE64.encode(&[7; 256]));
    let (state, _, _) = connect_soon(cmd).await;
    assert_eq!(state["reason"], "The gateway did not answer in time: the tls-crypt key in the .ovpn file may be wrong");
}

/// Senha recusada não vai ao gateway seguinte, para não bloquear a conta, nem um certificado que não serve.
#[tokio::test]
async fn refused_login_or_certificate_does_not_go_on_to_the_next_gateway() {
    let refusing = |options| OpenVpnOptions { password: true, udp: true, ..options };
    for (options, cause, reason) in [
        (refusing(OpenVpnOptions::default()), json!("login-failed"), "The gateway refused the login"),
        (refusing(OpenVpnOptions { refuse_at_once: true, ..Default::default() }), json!("login-failed"), "The gateway refused the login"),
        (
            OpenVpnOptions { certificate: GatewayCert::Client, udp: true, ..Default::default() },
            Value::Null,
            "The gateway's certificate is not a server certificate",
        ),
        // O cliente não manda o certificado que este exige.
        (OpenVpnOptions { client_cert: true, ..Default::default() }, Value::Null, "The gateway refused the TLS session (CertificateRequired)"),
        (OpenVpnOptions { push: vec!["PUSH_REPLY,ping 10".into()], udp: true, ..Default::default() }, Value::Null, "The gateway assigned no tunnel address"),
    ] {
        let first = FakeOpenVpn::start(options).await;
        let reserve = FakeOpenVpn::start(OpenVpnOptions::default()).await;
        let (path, _session, _os) = start_with_os(FakeOs::default()).await;
        let (state, _) = connect(&mut client(&path).await, several_cmd(&[&first, &reserve], "wrong")).await;
        assert_eq!((&state["cause"], &state["reason"]), (&cause, &json!(reason)));
        assert!(!reserve.was_opened(), "{}", reason);
    }
}

/// Por TCP, o gateway que recusa a senha pode fechar a conexão enquanto o cliente ainda escreve. A recusa não pode
/// virar uma falha de rede, que levaria a senha ao gateway seguinte. É uma corrida: daí as repetições.
#[tokio::test]
async fn password_does_not_go_on_to_the_next_gateway_when_the_refusing_one_closes_the_connection() {
    let reserve = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    for refuse_at_once in [true, false] {
        let first = FakeOpenVpn::start(OpenVpnOptions { password: true, refuse_at_once, slam: true, ..Default::default() }).await;
        for _ in 0..30 {
            let (state, _, _) = connect_soon(several_cmd(&[&first, &reserve], "wrong")).await;
            let reason = state["reason"].as_str().unwrap();
            // O sistema que derruba a conexão pode descartar a recusa que o cliente ainda não leu.
            let lost = state["cause"].is_null() && reason.ends_with(": the gateway may have refused the login");
            assert!(lost || (&state["cause"], reason) == (&json!("login-failed"), "The gateway refused the login"), "{}", state);
            assert!(!reserve.was_opened());
        }
    }
}

/// Sem uma palavra do gateway, a conexão fechada depois da senha pode ser a recusa dela; sem senha, é falha de rede.
#[tokio::test]
async fn connection_closed_after_the_login_ends_it_only_if_a_password_went_out() {
    let first = FakeOpenVpn::start(OpenVpnOptions { hang_up: true, client_cert: true, ..Default::default() }).await;
    let reserve = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let mut cmd = several_cmd(&[&first, &reserve], PASSWORD);
    cmd["profile"]["openvpn"]["cert"] = json!([first.client_cert]);
    cmd["private_key"] = json!(first.client_key);
    let (state, _, _) = connect_soon(cmd.clone()).await;
    assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!("Connection closed by the gateway: the gateway may have refused the login")));
    assert!(!reserve.was_opened());

    cmd["profile"]["auth"] = json!("certificate");
    let (state, _, _) = connect_soon(cmd).await;
    assert_eq!(state["state"], "connected", "{}", state);
    assert!(reserve.was_opened());
}

#[tokio::test]
async fn cancel_works_while_the_reserve_gateway_is_being_tried() {
    let mute = FakeOpenVpn::start(OpenVpnOptions { mute: Some(Mute::Keys), udp: true, ..Default::default() }).await;
    let (path, _session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let mut cmd = several_cmd(&[&mute], PASSWORD);
    cmd["profile"]["openvpn"]["remotes"].as_array_mut().unwrap().insert(0, json!({"host": "0.0.0.0", "port": closed_port(), "proto": "udp"}));
    c.send(cmd).await;
    mute.opened().await;
    c.send(json!({"v": 2, "cmd": "cancel"})).await;
    assert_eq!(next_state(&mut c).await["state"], "connecting");
    let asked = Instant::now();
    let state = next_state(&mut c).await;
    assert_eq!((&state["state"], &state["reason"]), (&json!("disconnected"), &Value::Null), "{}", state);
    assert!(asked.elapsed() < Duration::from_secs(1), "{:?}", asked.elapsed());
    assert!(os.calls().is_empty(), "{:?}", os.calls());
}

/// Com 12 gateways, a chance de o sorteio repetir a ordem do arquivo é de uma em 479 milhões.
#[tokio::test]
async fn remote_random_tries_every_gateway_in_another_order() {
    let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let sockets: Vec<_> = (0..12).map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap()).collect();
    let ports: Vec<u16> = sockets.iter().map(|s| s.local_addr().unwrap().port()).collect();
    drop(sockets);
    let remotes: Vec<_> = ports.iter().map(|port| json!({"host": "127.0.0.1", "port": port, "proto": "udp"})).collect();
    for random in [false, true] {
        let mut profile = gw.profile_with("remotes", json!(remotes));
        profile["openvpn"]["remote_random"] = json!(random);
        let (_, frames, _) = connect_soon(connect_cmd(profile, PASSWORD, "")).await;
        let port = |line: &str| line.strip_prefix("trying the gateway 127.0.0.1:")?.strip_suffix("/udp")?.parse::<u16>().ok();
        let mut tried: Vec<u16> = lines(&frames).into_iter().filter_map(port).collect();
        assert_eq!(tried == ports, !random, "{:?}", tried);
        let mut all = ports.clone();
        tried.sort();
        all.sort();
        assert_eq!(tried, all);
    }
}

/// Por UDP, o aviso do sistema de que não há ninguém na porta é passageiro: quem derruba a Sessão é o silêncio.
#[tokio::test]
async fn session_by_udp_survives_a_closed_port_that_opens_again() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { udp: true, ..Default::default() }).await;
    let (path, session, os) = start_with_os(FakeOs::default()).await;
    let (state, _) = connect(&mut client(&path).await, connect_cmd(gw.profile(), PASSWORD, "")).await;
    assert_eq!(state["state"], "connected", "{}", state);
    let iface = os.take_packets();
    gw.close_port().await;
    for _ in 0..10 {
        iface.tx.send(ip_packet(b"lost")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(matches!(session.state(), State::Connected { .. }), "{:?}", session.state());
    gw.reopen_port().await;
    iface.tx.send(ip_packet(b"on")).await.unwrap();
    assert_eq!(gw.recv().await, ip_packet(b"on"));
}

/// Manda um `connect` que o Helper recusa na hora, sem mudar de estado, e devolve o motivo.
async fn refused_connect(c: &mut Client, cmd: Value) -> String {
    c.send(cmd).await;
    let v = c.recv_skipping_logs().await;
    assert_eq!((&v["type"], &v["ok"]), (&json!("response"), &json!(false)), "{}", v);
    v["error"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn connect_is_refused_while_a_session_of_another_engine_is_up() {
    let fortinet = FakeGateway::start(GatewayOptions::default()).await;
    let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let (path, session, os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let (state, _) = connect(&mut c, json!({"v": 2, "cmd": "connect", "profile": fortinet.profile(), "password": crate::testing::fake_gateway::PASSWORD})).await;
    assert_eq!(state["state"], "connected", "{}", state);
    let applied = os.applied();
    let mut events = session.subscribe();
    // O Profile mostra outro gateway, o do UDP.
    let mut profile = gw.profile();
    profile["port"] = json!(9);
    assert_eq!(refused_connect(&mut c, connect_cmd(profile, PASSWORD, "")).await, "A session is already active");
    // O log é da Sessão no ar: a recusa não escreve nele.
    while let Ok(event) = events.try_recv() {
        assert!(!matches!(event, Event::Log { .. }), "{:?}", event);
    }
    assert_eq!(os.applied(), applied);
    assert_eq!(disconnect(&mut c).await["reason"], Value::Null);

    // E o contrário.
    connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
    assert_eq!(refused_connect(&mut c, json!({"v": 2, "cmd": "connect", "profile": fortinet.profile(), "password": "x"})).await, "A session is already active");
}

#[tokio::test]
async fn what_the_engine_does_not_do_yet_is_refused_before_any_connection() {
    let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    for (field, value, reason) in [
        ("remotes", json!([]), "The Profile has no gateway"),
        ("remotes", json!([{"host": "127.0.0.1", "port": gw.port, "proto": "tcp"}, {"host": "bad host", "port": 1, "proto": "udp"}]), "Invalid host: bad host"),
        ("data_ciphers", json!(["BF-CBC", "CAMELLIA-256-GCM"]), "None of the Profile's ciphers is supported: BF-CBC, CAMELLIA-256-GCM"),
        ("auth", json!("MD5"), "The digest MD5 is not supported"),
        ("ca", json!([]), "The Profile has no certificate authority to check the gateway with"),
        // O importador já confere estes; um Profile editado à mão não passou por ele.
        ("routes", json!(["0.0.0.0/0", "10.0.0.0/33"]), "Invalid tunnel route: 10.0.0.0/33"),
        ("dns_domains", json!(["corp.example", "bad domain"]), "Invalid DNS domain: bad domain"),
        ("tls_version_min", json!("1.4"), "Unknown TLS version: 1.4"),
    ] {
        assert_eq!(refused_connect(&mut c, connect_cmd(gw.profile_with(field, value), PASSWORD, "")).await, reason);
    }
    let mut no_user = gw.profile();
    no_user["username"] = json!(" ");
    assert_eq!(refused_connect(&mut c, connect_cmd(no_user, PASSWORD, "")).await, "An OpenVPN password Profile needs a user name");
    let mut no_block = gw.profile();
    no_block.as_object_mut().unwrap().remove("openvpn");
    assert_eq!(refused_connect(&mut c, connect_cmd(no_block, PASSWORD, "")).await, "The Profile has no OpenVPN settings");
}

#[tokio::test]
async fn bad_certificates_and_keys_are_refused_without_showing_them() {
    let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let other = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let weak = {
        let mut profile = certificate_profile(&gw);
        profile["openvpn"]["cert"] = json!([weak_certs::RSA_1024]);
        profile
    };
    for (profile, key, reason) in [
        (certificate_profile(&gw), "", "The Profile's certificate needs its private key"),
        (certificate_profile(&gw), "bm90IGEga2V5", "Invalid private key"),
        (certificate_profile(&gw), other.client_key.as_str(), "The private key is not the one of the Profile's certificate"),
        (weak, gw.client_key.as_str(), "The Profile's certificate has an RSA key of 1024 bits; at least 2048 are required"),
        (gw.profile_with("ca", json!(["%%"])), "", "Invalid certificate in the Profile"),
    ] {
        assert_eq!(refused_connect(&mut c, connect_cmd(profile, PASSWORD, key)).await, reason);
    }
    for (kind, direction, digest, key, reason) in [
        ("tls-auth", None, None, None, "The Profile needs its tls-auth key"),
        ("tls-crypt", None, None, Some("bm90IGEga2V5".into()), "Invalid tls-crypt key"),
        ("tls-crypt", None, None, Some("%%".into()), "Invalid tls-crypt key"),
        // A chave do outro tipo: falta a parte embrulhada, ou sobra.
        ("tls-crypt-v2", None, None, Some(BASE64.encode(&static_key())), "Invalid tls-crypt-v2 key"),
        ("tls-crypt", None, None, Some(BASE64.encode(&client_key_v2())), "Invalid tls-crypt key"),
        ("tls-auth", Some(2), None, Some(BASE64.encode(&static_key())), "Invalid key direction: 2"),
        ("tls-auth", None, Some("MD5"), Some(BASE64.encode(&static_key())), "The digest MD5 is not supported"),
        ("secret", None, None, Some(BASE64.encode(&static_key())), "Unknown control channel key: secret"),
    ] {
        let mut profile = gw.profile_with("control_key", json!({"kind": kind, "direction": direction}));
        profile["openvpn"]["auth"] = json!(digest);
        let mut cmd = connect_cmd(profile, PASSWORD, "");
        cmd["control_key"] = json!(key);
        assert_eq!(refused_connect(&mut c, cmd).await, reason);
    }
    // Só o OpenVPN entra só com o certificado.
    for (engine, reason) in [("fortinet", "The Fortinet Engine has no certificate login"), ("checkpoint", "The Check Point Engine has no certificate login")] {
        let mut profile = certificate_profile(&gw);
        profile["engine"] = json!(engine);
        assert_eq!(refused_connect(&mut c, connect_cmd(profile, "", "")).await, reason);
    }
}

#[tokio::test]
async fn gateway_cipher_outside_the_file_ends_the_login() {
    let options = OpenVpnOptions { push: vec![PUSH.replace("AES-256-GCM", "AES-128-GCM")], ..Default::default() };
    let state = failed_login(options, |gw| connect_cmd(gw.profile_with("data_ciphers", json!(["AES-256-GCM"])), PASSWORD, "")).await;
    assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!("The gateway picked the cipher AES-128-GCM, which is not one of the Profile's")));
    // Sem negociação e com uma cifra que o Engine não fala, o motivo diz qual.
    let options = OpenVpnOptions { push: vec![PUSH.replace(",cipher AES-256-GCM", "")], ..Default::default() };
    let state = failed_login(options, |gw| connect_cmd(gw.profile_with("cipher", json!("BF-CBC")), PASSWORD, "")).await;
    assert_eq!(state["reason"], "The cipher BF-CBC is not supported");
}

#[tokio::test]
async fn gateway_that_accepts_none_of_the_ciphers_is_not_a_refused_login() {
    for (line_cipher, own) in [("AES-256-CBC", "; the gateway's own is AES-256-CBC"), ("AES-256-GCM", ""), ("", "")] {
        let push = vec!["AUTH_FAILED,Data channel cipher negotiation failed (no shared cipher)".into()];
        let state = failed_login(OpenVpnOptions { push, line_cipher, ..Default::default() }, |gw| {
            connect_cmd(gw.profile_with("data_ciphers", json!(["AES-128-GCM", "AES-256-GCM"])), PASSWORD, "")
        }).await;
        let reason = format!("The gateway accepts none of the Profile's ciphers (AES-256-GCM, AES-128-GCM){}", own);
        assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)));
    }
}

/// Sem negociação, a cifra do gateway é a da linha de opções dele.
#[tokio::test]
async fn cipher_of_a_gateway_that_does_not_negotiate_is_checked_before_the_tunnel() {
    for (line_cipher, file, reason) in [
        ("BF-CBC", json!({}), "The gateway picked the cipher BF-CBC, which is weak or not supported"),
        ("BF-CBC", json!({"cipher": "BF-CBC"}), "The gateway picked the cipher BF-CBC, which is weak or not supported"),
        ("AES-256-CBC", json!({"cipher": "AES-256-GCM"}), "The gateway picked the cipher AES-256-CBC, which is not one of the Profile's"),
    ] {
        let options = OpenVpnOptions { push: vec![PUSH_NO_CIPHER.into()], line_cipher, ..Default::default() };
        let state = failed_login(options, |gw| connect_cmd(gw.profile_with_all(&file), PASSWORD, "")).await;
        assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)), "{}", file);
    }
}

#[tokio::test]
async fn packets_go_with_the_cipher_the_gateway_uses() {
    let pushed = |cipher| format!("{},cipher {}", PUSH_NO_CIPHER, cipher);
    let silent = || PUSH_NO_CIPHER.to_string();
    for (push, cipher, line_cipher, file) in [
        // A de reserva, fora do `data-ciphers`.
        (pushed("AES-128-CBC"), "AES-128-CBC", "", json!({"data_ciphers": ["AES-256-GCM"], "cipher": "AES-128-CBC"})),
        // A que o gateway manda vale mais que a da linha dele.
        (pushed("AES-256-GCM"), "AES-256-GCM", "BF-CBC", json!({})),
        // Ele não manda nenhuma a quem tem o `IV_NCP=2`: é a da linha dele.
        (silent(), "AES-128-CBC", "aes-128-cbc", json!({"data_ciphers": ["AES-256-GCM", "AES-128-GCM", "AES-128-CBC"]})),
        // Sem o `IV_NCP=2` nem reserva no arquivo: a da nossa linha.
        (silent(), "AES-256-CBC", "AES-256-CBC", json!({"data_ciphers": ["AES-256-CBC"]})),
        (silent(), "AES-256-GCM", "", json!({"data_ciphers": ["AES-256-GCM"]})),
        (silent(), "AES-256-GCM", "BF-CBC", json!({"data_ciphers": ["AES-256-GCM"]})),
        // A lista padrão do 2.4 tem a AES-256-GCM, e ele passa a ela.
        (silent(), "AES-256-GCM", "AES-256-CBC", json!({"data_ciphers": ["AES-256-GCM", "AES-256-CBC"]})),
        // Ela não tem a AES-256-CBC, a primeira deste arquivo, e ele fica com a dele.
        (silent(), "AES-128-CBC", "AES-128-CBC", json!({"data_ciphers": ["AES-256-CBC", "AES-128-CBC"]})),
        // O mesmo com uma de reserva, que é a da nossa linha: o administrador trocou a do gateway e o arquivo lista a nova.
        (silent(), "AES-256-GCM", "AES-256-GCM", json!({"data_ciphers": ["AES-256-GCM"], "cipher": "AES-256-CBC"})),
        (silent(), "AES-128-GCM", "AES-128-GCM", json!({"data_ciphers": ["AES-128-GCM"], "cipher": "AES-128-CBC"})),
        // E a de reserva que está na lista padrão do 2.4: ele passa a ela.
        (silent(), "AES-128-GCM", "AES-256-CBC", json!({"data_ciphers": ["AES-256-CBC"], "cipher": "AES-128-GCM"})),
    ] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push], cipher, line_cipher, ..Default::default() }).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let (state, _) = connect(&mut client(&path).await, connect_cmd(gw.profile_with_all(&file), PASSWORD, "")).await;
        assert_eq!(state["state"], "connected", "{}: {}", file, state);
        os.take_packets().tx.send(ip_packet(b"on")).await.unwrap();
        assert_eq!(gw.recv().await, ip_packet(b"on"));
    }
}

/// Um gateway que não mandou a cifra e diz outra na linha dele pode estar com ela. Uma queda sem nenhum pacote dele
/// também pode ser só da rede; a segunda seguida encerra a Sessão, também só com certificado.
#[tokio::test]
async fn only_the_second_drop_in_a_row_without_an_answer_blames_the_cipher() {
    let pushed = format!("{},cipher AES-192-GCM", PUSH_NO_CIPHER);
    let fallback = ("AES-192-GCM", "AES-256-CBC", json!({"data_ciphers": ["AES-192-GCM"], "cipher": "AES-192-GCM"}));
    // Sem reserva, a outra é a da nossa linha.
    let no_fallback = ("AES-128-CBC", "AES-128-CBC", json!({"data_ciphers": ["AES-256-CBC", "AES-128-CBC"]}));
    // Com as duas AES-GCM, a cifra da linha do gateway é certa.
    let sure = ("AES-128-CBC", "AES-128-CBC", json!({"data_ciphers": ["AES-256-GCM", "AES-128-GCM", "AES-128-CBC"]}));
    // Em cada conexão, se o cliente manda e se o gateway responde.
    let cases = [
        (PUSH_NO_CIPHER, &fallback, &[(true, false), (true, false)][..], true),
        (PUSH_NO_CIPHER, &no_fallback, &[(true, false), (true, false)], true),
        (PUSH_NO_CIPHER, &fallback, &[(true, false), (true, true), (true, false)], false),
        // Sem nada mandado, a cifra não tem como ter derrubado a conexão.
        (PUSH_NO_CIPHER, &fallback, &[(false, false), (false, false)], false),
        // Estes disseram a cifra que usam.
        (&pushed, &fallback, &[(true, false), (true, false)], false),
        (PUSH_NO_CIPHER, &sure, &[(true, false), (true, false)], false),
    ];
    for (certificate, (push, (cipher, line_cipher, file), drops, blamed)) in cases.into_iter().flat_map(|case| [(false, case), (true, case)]) {
        let doubt = format!(": it may use the cipher AES-256-CBC instead of {}", cipher);
        let options = OpenVpnOptions { push: vec![push.into()], cipher, line_cipher, ..Default::default() };
        let gw = FakeOpenVpn::start(options).await;
        let os = Arc::new(FakeOs::default());
        let (path, _session) = start_session(allow_all(), Session::new(os.clone()).with_reconnect(quick_reconnect())).await;
        let mut c = client(&path).await;
        let mut profile = if certificate { certificate_profile(&gw) } else { gw.profile() };
        profile["openvpn"].as_object_mut().unwrap().extend(file.as_object().unwrap().clone());
        let (mut state, _) = connect(&mut c, resumable(connect_cmd(profile, PASSWORD, &gw.client_key))).await;
        for (i, (sends, answers)) in drops.iter().enumerate() {
            assert_eq!(state["state"], "connected", "{:?}: {}", drops, state);
            let mut iface = os.take_packets();
            if *sends {
                iface.tx.send(ip_packet(b"on")).await.unwrap();
                assert_eq!(gw.recv().await, ip_packet(b"on"));
            }
            if *answers {
                gw.send_ip(ip_packet(b"back"));
                assert_eq!(inbound(&mut iface).await, ip_packet(b"back"));
            }
            gw.hang_up();
            state = next_state(&mut c).await;
            if blamed && i == drops.len() - 1 {
                assert_eq!((&state["state"], &state["cause"]), (&json!("disconnected"), &json!("tunnel-dropped")), "{}", state);
                assert_eq!(state["reason"], format!("Tunnel dropped: Connection closed by the gateway{}", doubt));
                break;
            }
            assert_eq!((&state["state"], &state["resuming"]), (&json!("connecting"), &json!(true)), "{:?}: {}", drops, state);
            let reason = loop {
                let v = c.recv().await.expect("server closed the connection");
                if let Some(reason) = v["line"].as_str().and_then(|l| l.strip_prefix("reconnecting: ")) {
                    break reason.to_string();
                }
            };
            let unsure = push == PUSH_NO_CIPHER && file != &sure.2;
            assert_eq!(reason.contains("it may use the cipher"), unsure && *sends && !*answers, "{}", reason);
            assert!(!unsure || !*sends || *answers || reason.ends_with(&doubt), "{}", reason);
            state = next_state(&mut c).await;
        }
        assert_eq!(gw.logins().len(), drops.len() + usize::from(!blamed));
    }
}

#[tokio::test]
async fn long_certificate_chain_goes_through_the_control_window() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { client_cert: true, ..Default::default() }).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    let mut profile = certificate_profile(&gw);
    // Mais pacotes do que a janela deixa sair sem confirmação; o certificado do cliente é o primeiro.
    profile["openvpn"]["cert"] = json!(vec![&gw.client_cert; 20]);
    let (state, _) = connect(&mut client(&path).await, connect_cmd(profile, "", &gw.client_key)).await;
    assert_eq!(state["state"], "connected", "{}", state);
}

#[tokio::test]
async fn auto_reconnect_logs_in_again_with_the_password_when_the_connection_drops() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { password: true, ..Default::default() }).await;
    let os = Arc::new(FakeOs::default());
    let (path, _session) = start_session(allow_all(), Session::new(os.clone()).with_reconnect(quick_reconnect())).await;
    let mut c = client(&path).await;
    let mut cmd = connect_cmd(gw.profile(), PASSWORD, "");
    cmd["auto_reconnect"] = json!(true);
    connect(&mut c, cmd).await;
    gw.hang_up();
    let state = next_state(&mut c).await;
    assert_eq!((&state["state"], &state["resuming"]), (&json!("connecting"), &json!(true)), "{}", state);
    assert_eq!(next_state(&mut c).await["state"], "connected");
    assert_eq!(gw.logins().len(), 2);
    assert_eq!(disconnect(&mut c).await["reason"], Value::Null);
    assert!(os.applied().is_empty(), "{:?}", os.applied());
}

/// O gateway que consulta outro servidor ainda não decidiu o login no primeiro pedido, e não responde a ele.
#[tokio::test]
async fn login_the_gateway_takes_a_moment_to_accept_connects_soon_after() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { answers: vec![Answer::AcceptLate], ..Default::default() }).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let login = connect(&mut c, connect_cmd(gw.profile(), PASSWORD, ""));
    let (state, _) = tokio::time::timeout(Duration::from_secs(4), login).await.expect("the request was not repeated in time");
    assert_eq!(state["state"], "connected", "{}", state);
}

/// O corpo do `connect` de um Profile com `static-challenge`.
fn static_cmd(gw: &FakeOpenVpn, code: Option<&str>) -> Value {
    let mut cmd = connect_cmd(gw.profile_with("static_challenge", json!({"text": "Code", "echo": true})), PASSWORD, "");
    cmd["otp"] = json!(code);
    cmd
}

#[tokio::test]
async fn code_of_the_static_challenge_goes_with_the_password() {
    let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let (state, frames) = connect(&mut c, static_cmd(&gw, Some(" 482913 "))).await;
    assert_eq!(state["state"], "connected", "{}", state);
    // As duas partes vieram do `base64` do sistema.
    assert_eq!((gw.logins()[0].username.as_str(), gw.logins()[0].password.as_str()), (USERNAME, "SCRV1:VDBrZW4gZG8gdMO6bmVsIQ==:NDgyOTEz"));
    let seen = json!(frames).to_string();
    for secret in ["482913", "NDgyOTEz", PASSWORD, "VDBrZW4"] {
        assert!(!seen.contains(secret), "{} in {}", secret, seen);
    }
}

#[tokio::test]
async fn static_challenge_without_a_code_ends_the_login_before_any_connection() {
    let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    for code in [None, Some("  ")] {
        let (state, _, _) = connect_soon(static_cmd(&gw, code)).await;
        assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!("This gateway asks for a code along with the password, and none was given")));
    }
    assert!(!gw.was_opened());

    // Só com o certificado não há senha que o código acompanhe.
    let mut cmd = static_cmd(&gw, None);
    cmd["profile"]["auth"] = json!("certificate");
    cmd["profile"]["openvpn"]["cert"] = json!([gw.client_cert]);
    cmd["private_key"] = json!(gw.client_key);
    assert_eq!(connect_soon(cmd).await.0["state"], "connected");
}

/// O pedido de um código; `YW5hLmNvZGU=` é `ana.code`, o usuário com que se responde.
const CRV1: &str = "AUTH_FAILED,CRV1:R,E:St4te/Id+1:YW5hLmNvZGU=:Enter the code: 6 digits";
const WAITING: (&str, &str) = ("waiting-otp", "Enter the code: 6 digits");

/// Responde ao `waiting-otp` e devolve o próximo estado que não é `connecting`, com todos os quadros até ele.
async fn answer(c: &mut Client, code: &str) -> (Value, Vec<Value>) {
    connect(c, json!({"v": 2, "cmd": "otp", "otp": code})).await
}

/// O estado e o texto do pedido.
fn asked(state: &Value) -> (&str, &str) {
    (state["state"].as_str().unwrap(), state["prompt"].as_str().unwrap_or_default())
}

#[tokio::test]
async fn code_asked_for_during_the_login_goes_to_the_same_gateway_in_a_new_connection() {
    for udp in [false, true] {
        // O pedido chega pelo segundo gateway do arquivo: é a ele, e não ao primeiro, que a resposta vai.
        let first = FakeOpenVpn::start(OpenVpnOptions { mute: Some(Mute::Reset), udp, ..Default::default() }).await;
        let second = FakeOpenVpn::start(OpenVpnOptions { answers: vec![Answer::Say(CRV1)], udp, ..Default::default() }).await;
        let reserve = FakeOpenVpn::start(OpenVpnOptions { udp, ..Default::default() }).await;
        let session = Session::new(Arc::new(FakeOs::default())).with_tuning(Tuning { login_timeout: Some(Duration::from_secs(2)), ..Default::default() });
        let (path, _session) = start_session(allow_all(), session).await;
        let mut c = client(&path).await;
        let (state, mut frames) = connect(&mut c, several_cmd(&[&first, &second, &reserve], PASSWORD)).await;
        assert_eq!(asked(&state), WAITING);
        assert_eq!(state["hidden"], Value::Null);
        let (state, more) = answer(&mut c, "482913").await;
        assert_eq!(state["state"], "connected", "{}", state);
        let logins: Vec<_> = second.logins().into_iter().map(|l| (l.username, l.password)).collect();
        assert_eq!(logins, [(USERNAME.into(), PASSWORD.into()), ("ana.code".to_string(), "CRV1::St4te/Id+1::482913".to_string())]);
        assert!(!reserve.was_opened() && first.logins().is_empty());
        frames.extend(more);
        let seen = json!(frames).to_string();
        for secret in ["482913", "St4te", "ana.code", "YW5hLmNvZGU", PASSWORD] {
            assert!(!seen.contains(secret), "{} in {}", secret, seen);
        }
    }
}

#[tokio::test]
async fn each_further_code_is_another_step_up_to_a_limit() {
    let hidden = "AUTH_FAILED,CRV1:R:other:YW5h:\u{1b}[31mPIN\r\n";
    let gw = FakeOpenVpn::start(OpenVpnOptions { answers: vec![Answer::Say(CRV1), Answer::Say(hidden)], ..Default::default() }).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
    let (state, _) = answer(&mut c, "111111").await;
    // Sem o `E`, o que se digita não aparece; o texto do gateway vai sem caracteres de controle.
    assert_eq!((asked(&state), &state["hidden"]), (("waiting-otp", "[31mPIN"), &json!(true)));
    assert_eq!(answer(&mut c, "222222").await.0["state"], "connected");
    let passwords: Vec<_> = gw.logins().into_iter().map(|l| l.password).collect();
    assert_eq!(passwords, [PASSWORD, "CRV1::St4te/Id+1::111111", "CRV1::other::222222"]);

    let gw = FakeOpenVpn::start(OpenVpnOptions { answers: vec![Answer::Say(CRV1); 20], ..Default::default() }).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    let (mut state, _) = connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
    for _ in 0..5 {
        assert_eq!(asked(&state), WAITING);
        state = answer(&mut c, "000000").await.0;
    }
    assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!("The gateway kept asking for another code")));
}

#[tokio::test]
async fn wrong_code_ends_with_login_failed() {
    for reply in ["AUTH_FAILED", "AUTH_FAILED,Wrong code"] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { answers: vec![Answer::Say(CRV1), Answer::Say(reply)], ..Default::default() }).await;
        let (path, _session, _os) = start_with_os(FakeOs::default()).await;
        let mut c = client(&path).await;
        connect(&mut c, connect_cmd(gw.profile(), PASSWORD, "")).await;
        let (state, _) = answer(&mut c, "000000").await;
        assert_eq!((&state["state"], &state["cause"]), (&json!("disconnected"), &json!("login-failed")), "{}", state);
        assert_eq!(gw.logins().len(), 2);
    }
    let state = failed_login(OpenVpnOptions { answers: vec![Answer::Say("AUTH_FAILED")], ..Default::default() }, |gw| static_cmd(gw, Some("000000"))).await;
    assert_eq!(state["cause"], "login-failed", "{}", state);
}

#[tokio::test]
async fn cancel_and_the_deadline_end_the_wait_for_the_code() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { answers: vec![Answer::Say(CRV1); 2], ..Default::default() }).await;
    let reserve = FakeOpenVpn::start(OpenVpnOptions::default()).await;
    let (path, _session, _os) = start_with_os(FakeOs::default()).await;
    let mut c = client(&path).await;
    connect(&mut c, several_cmd(&[&gw, &reserve], PASSWORD)).await;
    let (state, _) = connect(&mut c, json!({"v": 2, "cmd": "cancel"})).await;
    assert_eq!((&state["state"], &state["reason"]), (&json!("disconnected"), &Value::Null), "{}", state);

    let (path, _session) = start_session(allow_all(), Session::new(Arc::new(FakeOs::default())).with_tuning(short_login())).await;
    let mut c = client(&path).await;
    assert_eq!(asked(&connect(&mut c, several_cmd(&[&gw, &reserve], PASSWORD)).await.0), WAITING);
    assert_eq!(next_state(&mut c).await["reason"], "No OTP was entered within 0.3 s");
    assert!(!reserve.was_opened());
}

/// Um código de uso único vai a um gateway só, mesmo que ele se cale ou suma depois.
#[tokio::test]
async fn code_never_goes_on_to_the_next_gateway() {
    let silent = "The gateway did not answer in time: connect again with a new code";
    let hung_up = "Connection closed by the gateway: the gateway may have refused the login";
    for (options, reason) in [
        (OpenVpnOptions { mute: Some(Mute::Keys), ..Default::default() }, silent),
        (OpenVpnOptions { mute: Some(Mute::Push), udp: true, ..Default::default() }, silent),
        (OpenVpnOptions { hang_up: true, ..Default::default() }, hung_up),
    ] {
        let first = FakeOpenVpn::start(options).await;
        let reserve = FakeOpenVpn::start(OpenVpnOptions::default()).await;
        let mut cmd = several_cmd(&[&first, &reserve], PASSWORD);
        cmd["profile"]["openvpn"]["static_challenge"] = json!({"text": "Code", "echo": true});
        cmd["otp"] = json!("482913");
        let (state, _, _) = connect_soon(cmd).await;
        assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)));
        assert!(!reserve.was_opened());
    }

    // O que pediu o código se cala com a resposta, ou nem a recebe.
    for closes in [false, true] {
        let first = FakeOpenVpn::start(OpenVpnOptions { answers: vec![Answer::Say(CRV1), Answer::Silence], udp: true, ..Default::default() }).await;
        let reserve = FakeOpenVpn::start(OpenVpnOptions::default()).await;
        let session = Session::new(Arc::new(FakeOs::default())).with_tuning(Tuning { login_timeout: Some(Duration::from_secs(1)), ..Default::default() });
        let (path, _session) = start_session(allow_all(), session).await;
        let mut c = client(&path).await;
        assert_eq!(asked(&connect(&mut c, several_cmd(&[&first, &reserve], PASSWORD)).await.0), WAITING);
        if closes {
            first.close_port().await;
        }
        let (state, _) = answer(&mut c, "482913").await;
        let reason = state["reason"].as_str().unwrap();
        assert!(if closes { reason.ends_with(": the code could not be sent") } else { reason == silent }, "{}", state);
        assert!(!reserve.was_opened());
    }
}

#[tokio::test]
async fn challenge_that_cannot_be_answered_ends_the_login_without_showing_it() {
    let malformed = "The gateway asked for a code in a way that could not be understood";
    for (message, cause, reason) in [
        ("AUTH_FAILED,CRV1:", Value::Null, malformed),
        ("AUTH_FAILED,CRV1:R,E:St4te", Value::Null, malformed),
        ("AUTH_FAILED,CRV1:R,E::YW5h:Code", Value::Null, malformed),
        ("AUTH_FAILED,CRV1:R,E:St4te:n\u{e3}o:Code", Value::Null, malformed),
        ("AUTH_FAILED,CRV1:R,E:St\n4te:YW5h:Code", Value::Null, malformed),
        // Fora do formato exato, o texto também traria o `state_id`.
        ("AUTH_FAILED, CRV1:R,E:St4te:YW5h:Code", Value::Null, malformed),
        ("AUTH_FAILED:CRV1:R,E:St4te:YW5h:Code", Value::Null, malformed),
        ("AUTH_FAILED,crv1:R,E:St4te:YW5h:Code", Value::Null, malformed),
        ("AUTH_FAILED,CR\u{7}V1:R,E:St4te:YW5h:Code", Value::Null, malformed),
        // Quem só cita o nome do mecanismo está recusando.
        ("AUTH_FAILED,Invalid CRV1 response", json!("login-failed"), "The gateway refused the login: Invalid CRV1 response"),
        // Sem o `R` não há o que responder: é um aviso.
        ("AUTH_FAILED,CRV1:E:St4te:YW5h:Your password expires today", json!("login-failed"), "The gateway refused the login: Your password expires today"),
    ] {
        let state = failed_login(OpenVpnOptions { answers: vec![Answer::Say(message)], ..Default::default() }, |gw| connect_cmd(gw.profile(), PASSWORD, "")).await;
        assert_eq!((&state["cause"], &state["reason"]), (&cause, &json!(reason)), "{:?}", message);
    }

    // Um texto sem fim é cortado, e um pedido sem texto ganha um.
    let long: &str = format!("AUTH_FAILED,CRV1:R,E:St4te:YW5h:{}", "x".repeat(5000)).leak();
    for (message, prompt) in [(long, "x".repeat(200)), ("AUTH_FAILED,CRV1:R,E:St4te:YW5h:", "Enter the one-time code the gateway sent you".into())] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { answers: vec![Answer::Say(message)], ..Default::default() }).await;
        let (path, _session, _os) = start_with_os(FakeOs::default()).await;
        let (state, _) = connect(&mut client(&path).await, connect_cmd(gw.profile(), PASSWORD, "")).await;
        assert_eq!(asked(&state), ("waiting-otp", &*prompt));
    }
}

#[tokio::test]
async fn gateway_that_requires_the_browser_ends_the_login_at_once() {
    for message in [
        "AUTH_PENDING",
        "AUTH_PENDING,timeout 60",
        "INFO_PRE,WEB_AUTH::https://idp.example/?s=St4te",
        "INFO_PRE,OPEN_URL:https://idp.example/?s=St4te",
        "INFO_PRE,CR_TEXT:R,E:Enter the code",
    ] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { answers: vec![Answer::Say(message)], ..Default::default() }).await;
        let (path, _session, _os) = start_with_os(FakeOs::default()).await;
        let (state, frames) = connect(&mut client(&path).await, connect_cmd(gw.profile(), PASSWORD, "")).await;
        let reason = "The gateway requires another login step, such as signing in through the browser, which is not supported";
        assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)));
        assert!(!json!(frames).to_string().contains("St4te"));
        // O Engine não se diz capaz de nenhum desses passos.
        let info = &gw.logins()[0].peer_info;
        assert!(info.contains("IV_PROTO=138\n") && !info.contains("IV_SSO"), "{}", info);
    }
}

#[tokio::test]
async fn auto_reconnect_never_repeats_a_login_that_needs_a_code_or_the_browser() {
    let code = "The gateway asked for an OTP code to log in again; connect again";
    for (answers, otp, logins, reason) in [
        // Com um código no login, não há outro.
        (vec![Answer::Say(CRV1)], None, 2, "The session ended at the gateway; connect again to log in"),
        (vec![], Some("482913"), 1, "The session ended at the gateway; connect again to log in"),
        // Sem ele, a nova tentativa para no pedido, e é a única.
        (vec![Answer::Accept, Answer::Say(CRV1)], None, 2, code),
        (vec![Answer::Accept, Answer::Say("AUTH_FAILED,CRV1:?")], None, 2, code),
        (vec![Answer::Accept, Answer::Say("AUTH_PENDING")], None, 2, "The gateway asked for a step that is not supported to log in again; connect again"),
    ] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { answers, ..Default::default() }).await;
        let (path, _session) = start_session(allow_all(), Session::new(Arc::new(FakeOs::default())).with_reconnect(quick_reconnect())).await;
        let mut c = client(&path).await;
        let mut cmd = if otp.is_some() { static_cmd(&gw, otp) } else { connect_cmd(gw.profile(), PASSWORD, "") };
        cmd["auto_reconnect"] = json!(true);
        let (mut state, _) = connect(&mut c, cmd).await;
        if asked(&state) == WAITING {
            state = answer(&mut c, "482913").await.0;
        }
        assert_eq!(state["state"], "connected", "{}", state);
        gw.hang_up();
        while state["state"] != "disconnected" {
            state = next_state(&mut c).await;
            assert_ne!(state["state"], "waiting-otp");
        }
        assert_eq!((&state["cause"], &state["reason"]), (&json!("expired"), &json!(reason)));
        assert_eq!(gw.logins().len(), logins);
    }
}

/// O corpo do `connect` com a Reconexão automática.
fn resumable(mut cmd: Value) -> Value {
    cmd["auto_reconnect"] = json!(true);
    cmd
}

/// Espera a Sessão cair e voltar.
async fn assert_back(c: &mut Client) -> Value {
    let state = next_state(c).await;
    assert_eq!((&state["state"], &state["resuming"]), (&json!("connecting"), &json!(true)), "{}", state);
    let state = next_state(c).await;
    assert_eq!(state["state"], "connected", "{}", state);
    state
}

/// Espera a Sessão cair e terminar sem voltar, com esta `cause` e este motivo.
async fn assert_gives_up(c: &mut Client, cause: &str, reason: &str) {
    let mut state = next_state(c).await;
    if state["resuming"] == true {
        state = next_state(c).await;
    }
    assert_eq!((&state["state"], &state["cause"], &state["reason"]), (&json!("disconnected"), &json!(cause), &json!(reason)));
}

const SESSION_ENDED: &str = "The session ended at the gateway; connect again to log in";

/// Usuário e senha de cada login que o gateway recebeu.
fn credentials(gw: &FakeOpenVpn) -> Vec<(String, String)> {
    gw.logins().into_iter().map(|login| (login.username, login.password)).collect()
}

/// Com senha, mesmo que o login tenha levado um código, o token do gateway abre outra conexão. Ele vale de novo na queda
/// seguinte, e a configuração da Sessão é a da conexão nova.
#[tokio::test]
async fn tunnel_reopens_with_the_token_of_the_gateway() {
    let push = format!("{},auth-token t0ken,auth-token-user YW5hLnRva2Vu", PUSH);
    for otp in [None, Some("482913")] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push.clone()], ..Default::default() }).await;
        let cmd = if otp.is_some() { static_cmd(&gw, otp) } else { connect_cmd(gw.profile(), PASSWORD, "") };
        let (mut c, _iface, os) = up_with(resumable(cmd), Tuning::default()).await;
        for _ in 0..2 {
            gw.hang_up();
            assert_back(&mut c).await;
            exchange(&gw, &mut os.take_packets(), b"back").await;
        }
        let token = ("ana.token".to_string(), "t0ken".to_string());
        assert_eq!(credentials(&gw)[1..], [token.clone(), token]);
        assert_eq!(disconnect(&mut c).await["reason"], Value::Null);
        assert!(os.applied().is_empty(), "{:?}", os.applied());
    }
}

#[tokio::test]
async fn tunnel_reopens_with_the_certificate_alone() {
    let gw = FakeOpenVpn::start(OpenVpnOptions { client_cert: true, ..Default::default() }).await;
    let (mut c, _iface, os) = up_with(resumable(connect_cmd(certificate_profile(&gw), "", &gw.client_key)), Tuning::default()).await;
    for _ in 0..4 {
        gw.hang_up();
        assert_back(&mut c).await;
        exchange(&gw, &mut os.take_packets(), b"back").await;
    }
    assert!(gw.logins().iter().all(|login| login.certificate && login.password.is_empty()));
}

/// Sem a senha não há teto de logins: o túnel que volta e logo cai espera cada vez mais antes da nova tentativa. A espera
/// nunca toma o fim da janela inteiro: com o gateway no ar, a Sessão volta.
#[tokio::test]
async fn tunnel_that_comes_back_without_the_password_and_drops_waits_longer_each_time() {
    let ms = Duration::from_millis;
    let growing = Reconnect { first_wait: ms(200), max_wait: ms(400), ..quick_reconnect() };
    let short_window = Reconnect { window: ms(3000), first_wait: ms(60_000), max_wait: ms(60_000), ..quick_reconnect() };
    for (reconnect, waits) in [(growing, [0, 200, 400, 400]), (short_window, [0, 500, 200, 50])] {
        let gw = FakeOpenVpn::start(OpenVpnOptions::default()).await;
        let (path, _session) = start_session(allow_all(), Session::new(Arc::new(FakeOs::default())).with_reconnect(reconnect)).await;
        let mut c = client(&path).await;
        connect(&mut c, resumable(connect_cmd(certificate_profile(&gw), "", &gw.client_key))).await;
        for wait in waits {
            let dropped = Instant::now();
            gw.hang_up();
            assert_back(&mut c).await;
            assert!(dropped.elapsed() >= ms(wait), "{:?} of {} ms", dropped.elapsed(), wait);
        }
    }
}

/// A espera é do túnel que voltou sem a senha: o que volta com ela já tem o teto de logins, e a queda seguinte é atendida na hora.
#[tokio::test]
async fn tunnel_that_comes_back_with_the_password_does_not_wait() {
    let ms = Duration::from_millis;
    let push = format!("{},auth-token t0ken", PUSH);
    let answers = vec![Answer::Accept, Answer::Accept, Answer::Say("AUTH_FAILED,SESSION: token expired")];
    let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push], answers, ..Default::default() }).await;
    let reconnect = Reconnect { first_wait: ms(1500), max_wait: ms(1500), ..quick_reconnect() };
    let (path, _session) = start_session(allow_all(), Session::new(Arc::new(FakeOs::default())).with_reconnect(reconnect)).await;
    let mut c = client(&path).await;
    connect(&mut c, resumable(connect_cmd(gw.profile(), PASSWORD, ""))).await;
    for waits in [false, true, false] {
        let dropped = Instant::now();
        gw.hang_up();
        assert_back(&mut c).await;
        assert_eq!(dropped.elapsed() >= ms(1500), waits, "{:?}", dropped.elapsed());
    }
    assert_eq!(credentials(&gw).into_iter().map(|(_, password)| password).collect::<Vec<_>>(), [PASSWORD, "t0ken", "t0ken", PASSWORD, "t0ken"]);
}

/// Token recusado não é senha recusada: o login em silêncio a leva uma vez. Se o login pediu um código, a Sessão termina.
#[tokio::test]
async fn refused_token_gives_way_to_the_password_unless_the_login_took_a_code() {
    let token = format!("{},auth-token t0ken", PUSH);
    for refusal in [Answer::Say("AUTH_FAILED,SESSION: token expired"), Answer::Say(CRV1), Answer::HangUp] {
        let options = || OpenVpnOptions { push: vec![token.clone()], answers: vec![Answer::Accept, refusal], ..Default::default() };
        let gw = FakeOpenVpn::start(options()).await;
        let (mut c, _iface, _os) = up_with(resumable(connect_cmd(gw.profile(), PASSWORD, "")), Tuning::default()).await;
        gw.hang_up();
        assert_back(&mut c).await;
        let passwords: Vec<_> = credentials(&gw).into_iter().map(|(_, password)| password).collect();
        assert_eq!(passwords, [PASSWORD, "t0ken", PASSWORD]);

        let gw = FakeOpenVpn::start(options()).await;
        let (mut c, _iface, os) = up_with(resumable(static_cmd(&gw, Some("482913"))), Tuning::default()).await;
        gw.hang_up();
        assert_gives_up(&mut c, "expired", SESSION_ENDED).await;
        assert_eq!(gw.logins().len(), 2);
        assert!(os.applied().is_empty(), "{:?}", os.applied());
    }
}

/// Nas duas formas de recusar o token numa renovação: com uma mensagem e, como o 2.4, sem nunca usar a chave nova. Sem a
/// Reconexão automática, a Sessão termina com o motivo.
#[tokio::test]
async fn token_refused_at_the_renewal_logs_in_again_with_the_password() {
    let push = format!("{},auth-token t0ken", PUSH);
    let refused = "Could not renew the keys: The gateway refused the login: SESSION: token expired; connect again";
    let unused = "Tunnel dropped: Connection closed by the gateway: it may have refused the login when the keys were renewed; connect again";
    for (says, auto_reconnect) in [(true, true), (true, false), (false, true), (false, false)] {
        let answers = if says { vec![Answer::Accept, Answer::Say("AUTH_FAILED,SESSION: token expired")] } else { Vec::new() };
        let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push.clone()], answers, ..Default::default() }).await;
        let mut cmd = connect_cmd(gw.profile(), PASSWORD, "");
        cmd["auto_reconnect"] = json!(auto_reconnect);
        let (mut c, mut iface, _os) = up_with(cmd, short_login()).await;
        gw.renew_keys();
        if !says {
            keep_the_old_key(&gw, &mut iface).await;
            gw.hang_up();
        }
        if auto_reconnect {
            assert_back(&mut c).await;
            // O token recusado não vai outra vez.
            let passwords: Vec<_> = credentials(&gw).into_iter().map(|(_, password)| password).collect();
            assert_eq!(passwords, [PASSWORD, "t0ken", PASSWORD]);
        } else {
            assert_gives_up(&mut c, "expired", if says { refused } else { unused }).await;
        }
    }
}

/// Na volta, a senha recusada encerra a reconexão na hora. A conexão que o gateway fecha depois de a senha sair pode ser a
/// mesma recusa.
#[tokio::test]
async fn password_that_was_or_may_have_been_refused_is_not_repeated() {
    let maybe = "The gateway may have refused the saved password; connect again";
    for (answer, reason) in [
        (Answer::Say("AUTH_FAILED"), "The gateway refused the saved password; connect again"),
        (Answer::HangUp, maybe),
    ] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { answers: vec![Answer::Accept, answer], ..Default::default() }).await;
        let (mut c, _iface, os) = up_with(resumable(connect_cmd(gw.profile(), PASSWORD, "")), Tuning::default()).await;
        gw.hang_up();
        assert_gives_up(&mut c, "expired", reason).await;
        assert_eq!(gw.logins().len(), 2);
        assert!(os.applied().is_empty(), "{:?}", os.applied());
    }
}

/// Depois que a senha sai, a volta que falha também conta nos três logins da janela: cada um pode ser um aviso no celular
/// da pessoa ou uma recusa que o gateway não disse.
#[tokio::test]
async fn silent_logins_that_fail_after_the_password_went_out_stop_at_three() {
    let unusable = "PUSH_REPLY,ifconfig 10.8.0.6 255.255.255.0,topology subnet,peer-id 7,cipher BF-CBC";
    for (answer, reason) in [
        (Answer::Say("RESTART"), "The gateway asked to reconnect: the gateway may have refused the login"),
        (Answer::Say(unusable), "The gateway picked the cipher BF-CBC, which is weak or not supported"),
        (Answer::Silence, "The gateway did not answer in time"),
    ] {
        let answers = [vec![Answer::Accept], vec![answer; 9]].concat();
        let gw = FakeOpenVpn::start(OpenVpnOptions { answers, ..Default::default() }).await;
        let tuning = if let Answer::Silence = answer { short_login() } else { Tuning::default() };
        let (mut c, _iface, os) = up_with(resumable(connect_cmd(gw.profile(), PASSWORD, "")), tuning).await;
        gw.hang_up();
        assert_gives_up(&mut c, "tunnel-dropped", &format!("Could not reconnect after 3 automatic logins: {}", reason)).await;
        assert_eq!(gw.logins().len(), 4);
        assert!(os.applied().is_empty(), "{:?}", os.applied());
    }
}

/// A falha de rede não é recusa: sem ninguém na porta, a reconexão insiste, e o token e a senha valem quando o gateway volta.
/// Um gateway que se cala depois da senha também conta como rede.
#[tokio::test]
async fn gateway_that_is_out_for_a_while_gets_the_session_back() {
    let token = format!("{},auth-token t0ken", PUSH);
    let quick_ping = |push: &str| push.replace("ping 10,ping-restart 120", "ping 1,ping-restart 2");
    for (push, second) in [(PUSH, PASSWORD), (&token, "t0ken")] {
        let gw = FakeOpenVpn::start(OpenVpnOptions { udp: true, push: vec![quick_ping(push)], ..Default::default() }).await;
        let (mut c, _iface, _os) = up_with(resumable(connect_cmd(gw.profile(), PASSWORD, "")), Tuning::default()).await;
        gw.close_port().await;
        assert_eq!(next_state(&mut c).await["resuming"], true);
        let mut failed = 0;
        while failed < 3 {
            failed += usize::from(c.recv().await.unwrap()["line"].as_str().is_some_and(|l| l.starts_with("reconnect attempt failed: Cannot reach")));
        }
        gw.reopen_port().await;
        assert_eq!(next_state(&mut c).await["state"], "connected");
        assert_eq!(gw.logins()[1].password, second);
    }
    let gw = FakeOpenVpn::start(OpenVpnOptions { answers: vec![Answer::Accept, Answer::Silence], ..Default::default() }).await;
    let (mut c, _iface, _os) = up_with(resumable(connect_cmd(gw.profile(), PASSWORD, "")), short_login()).await;
    gw.hang_up();
    assert_back(&mut c).await;
    assert_eq!(gw.logins().len(), 3);
}

/// A volta segue a ordem do arquivo, com o token ou só com o certificado, e passa ao seguinte se o primeiro não responde.
/// A configuração é a do gateway que respondeu.
#[tokio::test]
async fn reconnection_goes_through_the_gateways_of_the_file() {
    let first = FakeOpenVpn::start(OpenVpnOptions { udp: true, push: vec![format!("{},auth-token t0ken", PUSH.replace("ping 10,ping-restart 120", "ping 1,ping-restart 2"))], ..Default::default() }).await;
    let second = FakeOpenVpn::start(OpenVpnOptions { push: vec![PUSH.replace("10.8.0.6", "10.8.0.9").replace("10.1.0.0", "10.2.0.0")], ..Default::default() }).await;
    let (mut c, _iface, os) = up_with(resumable(several_cmd(&[&first, &second], PASSWORD)), Tuning::default()).await;
    assert!(!second.was_opened());
    first.close_port().await;
    assert_eq!(assert_back(&mut c).await["ip"], "10.8.0.9");
    assert_eq!(second.logins()[0].password, "t0ken");
    let applied = os.applied();
    assert!(applied.contains(&OsCall::AddRoute(route("10.2.0.0/16"))) && !applied.contains(&OsCall::AddRoute(route("10.1.0.0/16"))), "{:?}", applied);
}

/// O token só vale, em geral, no gateway que o deu: a volta começa por ele, e não pelo primeiro do arquivo.
#[tokio::test]
async fn token_goes_first_to_the_gateway_that_gave_it() {
    for remote_random in [false, true] {
        let first = FakeOpenVpn::start(OpenVpnOptions { udp: true, password: true, ..Default::default() }).await;
        let second = FakeOpenVpn::start(OpenVpnOptions { push: vec![format!("{},auth-token t0ken", PUSH)], ..Default::default() }).await;
        let mut cmd = resumable(several_cmd(&[&first, &second], PASSWORD));
        cmd["profile"]["openvpn"]["static_challenge"] = json!({"text": "Code", "echo": true});
        cmd["profile"]["openvpn"]["remote_random"] = json!(remote_random);
        cmd["otp"] = json!("482913");
        first.close_port().await;
        let (mut c, _iface, _os) = up_with(cmd, Tuning::default()).await;
        first.reopen_port().await;
        for _ in 0..4 {
            second.hang_up();
            assert_back(&mut c).await;
        }
        assert!(first.logins().is_empty() && second.logins()[1..].iter().all(|login| login.password == "t0ken"));
    }
}

/// O mesmo vale entre os endereços de um nome só: a volta começa pelo que deu o token, e não pelo primeiro que o sistema diz.
#[tokio::test]
async fn token_goes_first_to_the_address_that_gave_it() {
    let first = FakeOpenVpn::start(OpenVpnOptions { udp: true, password: true, ..Default::default() }).await;
    let second = FakeOpenVpn::start(OpenVpnOptions { udp: true, push: vec![format!("{},auth-token t0ken", PUSH)], ..Default::default() }).await;
    let mut cmd = resumable(static_cmd(&second, Some("482913")));
    cmd["profile"]["openvpn"]["ca"] = json!([first.ca(), second.ca()]);
    first.close_port().await;
    let addresses: &[SocketAddr] = Box::leak(Box::new([&first, &second].map(|gw| (Ipv4Addr::LOCALHOST, gw.port).into())));
    let (mut c, _iface, _os) = up_with(cmd, Tuning { addresses: Some(addresses), ..Default::default() }).await;
    first.reopen_port().await;
    for _ in 0..2 {
        second.say("RESTART");
        assert_back(&mut c).await;
        second.send_ip(EXIT.to_vec());
        assert_back(&mut c).await;
    }
    assert!(first.logins().is_empty(), "{:?}", first.logins());
    assert!(second.logins()[1..].iter().all(|login| login.password == "t0ken"));
}

/// O gateway diz por que sai, pelo canal de controle ou, com o túnel por UDP, pelo de dados. O texto é dele, e chega limpo.
#[tokio::test]
async fn notice_of_the_gateway_to_restart_or_leave_is_a_drop_with_its_reason() {
    for (udp, notice, reason) in [
        (false, Some("RESTART"), "Tunnel dropped: The gateway asked to reconnect"),
        (true, Some("RESTART,[N]"), "Tunnel dropped: The gateway asked to reconnect"),
        (true, Some("RESTART,[P,N],back \u{7}soon"), "Tunnel dropped: The gateway asked to reconnect: back soon"),
        (true, Some("EXIT"), "Tunnel dropped: The gateway left the session"),
        (true, None, "Tunnel dropped: The gateway left the session"),
    ] {
        for auto_reconnect in [false, true] {
            let gw = FakeOpenVpn::start(OpenVpnOptions { udp, ..Default::default() }).await;
            let mut cmd = connect_cmd(gw.profile(), PASSWORD, "");
            cmd["auto_reconnect"] = json!(auto_reconnect);
            let (mut c, _iface, os) = up_with(cmd, Tuning::default()).await;
            match notice {
                Some(notice) => gw.say(notice),
                None => gw.send_ip(EXIT.to_vec()),
            }
            if auto_reconnect {
                assert_back(&mut c).await;
            } else {
                assert_gives_up(&mut c, "tunnel-dropped", reason).await;
                assert!(os.applied().is_empty(), "{:?}", os.applied());
            }
        }
    }
}

/// O `HALT` é do gateway que não quer a volta: nem a Reconexão automática insiste.
#[tokio::test]
async fn gateway_that_sends_the_client_away_ends_the_session() {
    for (notice, reason) in [
        ("HALT", "Tunnel dropped: The gateway ended the session and does not want this client back"),
        ("HALT,blocked by the administrator", "Tunnel dropped: The gateway ended the session and does not want this client back: blocked by the administrator"),
    ] {
        for udp in [false, true] {
            let gw = FakeOpenVpn::start(OpenVpnOptions { udp, ..Default::default() }).await;
            let (mut c, _iface, _os) = up_with(resumable(connect_cmd(gw.profile(), PASSWORD, "")), Tuning::default()).await;
            gw.say(notice);
            let state = next_state(&mut c).await;
            assert_eq!((&state["state"], &state["cause"], &state["reason"]), (&json!("disconnected"), &json!("tunnel-dropped"), &json!(reason)));
            assert_eq!(gw.logins().len(), 1);
            // Quem encerrou foi ele: não há a quem avisar da saída.
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(gw.received(), 0);
        }
    }
    // Na volta, em resposta ao token ou à senha, vale o mesmo: depois do token, a senha não vai.
    let token = format!("{},auth-token t0ken", PUSH);
    for push in [PUSH, &token] {
        let answers = vec![Answer::Accept, Answer::Say("HALT,blocked by the administrator")];
        let gw = FakeOpenVpn::start(OpenVpnOptions { push: vec![push.into()], answers, ..Default::default() }).await;
        let (mut c, _iface, _os) = up_with(resumable(connect_cmd(gw.profile(), PASSWORD, "")), Tuning::default()).await;
        gw.hang_up();
        let reason = "Could not reconnect: The gateway ended the session and does not want this client back: blocked by the administrator";
        assert_gives_up(&mut c, "tunnel-dropped", reason).await;
        assert_eq!(gw.logins().len(), 2);
    }
}

/// O `RESTART` diz por onde começar: com `[N]`, pelo gateway seguinte; sem ele, pelo mesmo. Uma queda comum volta à ordem
/// do arquivo, salvo com um token, que vai ao gateway que o deu.
#[tokio::test]
async fn restart_says_which_gateway_comes_first() {
    for code in [None, Some("482913")] {
        let token = if code.is_some() { ",auth-token t0ken" } else { "" };
        let options = |ip: &str| OpenVpnOptions { push: vec![PUSH.replace("10.8.0.6", ip) + token], ..Default::default() };
        let (first, second) = (FakeOpenVpn::start(options("10.8.0.1")).await, FakeOpenVpn::start(options("10.8.0.2")).await);
        let usual = if code.is_some() { "10.8.0.2" } else { "10.8.0.1" };
        let mut cmd = resumable(several_cmd(&[&first, &second], PASSWORD));
        if let Some(code) = code {
            cmd["profile"]["openvpn"]["static_challenge"] = json!({"text": "Code", "echo": true});
            cmd["otp"] = json!(code);
        }
        let (mut c, _iface, _os) = up_with(cmd, Tuning::default()).await;
        for (gateway, notice, back) in [(&first, Some("RESTART,[N]"), "10.8.0.2"), (&second, Some("RESTART"), "10.8.0.2"), (&second, None, usual)] {
            match notice {
                Some(notice) => gateway.say(notice),
                None => gateway.hang_up(),
            }
            assert_eq!(assert_back(&mut c).await["ip"], back, "{:?}", notice);
        }
    }
}

/// Uma Sessão no ar, com a Reconexão automática, e a sessão do Helper, que recebe o aviso de que a rede mudou. Com
/// `roams`, é como se o endereço local também mudasse.
async fn up_for_a_network_change(options: OpenVpnOptions, roams: bool) -> (FakeOpenVpn, Client, crate::net::Packets, Arc<Session>) {
    let gw = FakeOpenVpn::start(options).await;
    let os = Arc::new(FakeOs::default());
    let session = Session::new(os.clone()).with_tuning(Tuning { roams, ..Default::default() }).with_reconnect(quick_reconnect());
    let (path, session) = start_session(allow_all(), session).await;
    let mut c = client(&path).await;
    let (state, _) = connect(&mut c, resumable(keyed_cmd(&gw))).await;
    assert_eq!(state["state"], "connected", "{}", state);
    (gw, c, os.take_packets(), session)
}

/// Uma configuração com este `ping`, e um `ping-restart` que nenhum teste espera.
fn pushed_ping(ping: &str) -> String {
    PUSH.replace("ping 10,ping-restart 120", &format!("{}ping-restart 120", ping))
}

/// O segundo que a sessão espera para agrupar os avisos, dois intervalos de `ping` e uma folga.
const PAST_THE_DEADLINE: Duration = Duration::from_millis(3500);

/// Por UDP, o gateway reconhece o cliente pelo id do par e aceita o endereço novo, também com a proteção do canal de controle.
#[tokio::test]
async fn session_goes_on_from_a_new_address_if_the_gateway_takes_it() {
    for control_key in [None, Some(GatewayKey::new("tls-crypt"))] {
        let options = OpenVpnOptions { udp: true, floats: true, control_key, push: vec![pushed_ping("ping 1,")], ..Default::default() };
        let (gw, _c, mut iface, session) = up_for_a_network_change(options, true).await;
        for _ in 0..2 {
            session.network_changed();
            tokio::time::sleep(PAST_THE_DEADLINE).await;
            assert!(matches!(session.state(), State::Connected { .. }), "{:?}", session.state());
            while gw.received() > 0 {
                assert_eq!(gw.recv().await, PING);
            }
            exchange(&gw, &mut iface, b"moved").await;
        }
        assert_eq!(gw.logins().len(), 1);
    }
}

/// Se o endereço é o mesmo, a Sessão boa continua, ainda que o gateway nunca sonde: ele confirma o que o Engine pergunta.
#[tokio::test]
async fn network_change_with_the_same_address_keeps_a_good_session() {
    for (udp, push) in [(true, pushed_ping("ping 1,")), (true, pushed_ping("ping 1,").replace(",peer-id 7", "")), (false, pushed_ping("ping 1,"))] {
        // Sem o `floats`, um endereço novo derrubaria o túnel.
        let (gw, _c, mut iface, session) = up_for_a_network_change(OpenVpnOptions { udp, push: vec![push], ..Default::default() }, false).await;
        session.network_changed();
        tokio::time::sleep(PAST_THE_DEADLINE).await;
        assert!(matches!(session.state(), State::Connected { .. }), "{:?}", session.state());
        while gw.received() > 0 {
            assert_eq!(gw.recv().await, PING);
        }
        exchange(&gw, &mut iface, b"still here").await;
        assert_eq!(gw.logins().len(), 1);
    }
}

/// Quando o gateway não responde, a queda sai em dois intervalos de `ping`, e não nos 120 s do `ping-restart`.
#[tokio::test]
async fn network_change_without_an_answer_reconnects_in_two_ping_intervals() {
    let push = pushed_ping("ping 1,");
    for (udp, push, roams) in [
        // Ele não aceita o endereço novo.
        (true, push.clone(), true),
        // Sem o id do par, e por TCP, não há endereço novo que sirva.
        (true, push.replace(",peer-id 7", ""), true),
        (false, push.clone(), true),
        // O mesmo endereço, depois de um repouso em que o gateway desistiu do cliente.
        (true, push, false),
    ] {
        let silent = !(roams && udp && push.contains("peer-id"));
        let (gw, mut c, _iface, session) = up_for_a_network_change(OpenVpnOptions { udp, push: vec![push], ..Default::default() }, roams).await;
        if silent {
            gw.go_silent();
        }
        let changed = Instant::now();
        session.network_changed();
        assert_eq!(next_state(&mut c).await["resuming"], true);
        assert!((Duration::from_millis(2900)..Duration::from_millis(4500)).contains(&changed.elapsed()), "{:?}", changed.elapsed());
        assert_eq!(next_state(&mut c).await["state"], "connected");
        assert_eq!(gw.logins().len(), 2);
    }
}

/// Com a conexão TCP parada no meio de uma escrita, a troca de rede também encurta a espera.
#[tokio::test]
async fn network_change_during_a_stuck_write_does_not_wait_for_the_ping_restart() {
    let (gw, mut c, iface, session) = up_for_a_network_change(OpenVpnOptions { push: vec![pushed_ping("ping 1,")], ..Default::default() }, false).await;
    gw.go_silent();
    // Enche a fila do sistema até nada mais passar.
    while tokio::time::timeout(Duration::from_millis(500), iface.tx.send(ip_packet(&[7; 1300]))).await.is_ok() {}
    let changed = Instant::now();
    session.network_changed();
    assert_eq!(next_state(&mut c).await["resuming"], true);
    assert!(changed.elapsed() < Duration::from_millis(4500), "{:?}", changed.elapsed());
}

/// Sem `ping` do gateway nem do arquivo, o intervalo é o de 10 s, o costume do protocolo.
#[tokio::test]
async fn network_change_without_a_ping_interval_waits_for_twenty_seconds() {
    let (gw, _c, _iface, session) = up_for_a_network_change(OpenVpnOptions { udp: true, push: vec![pushed_ping("")], ..Default::default() }, false).await;
    gw.go_silent();
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Com o relógio do tokio parado, ele salta de um prazo ao seguinte.
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    session.network_changed();
    while matches!(session.state(), State::Connected { .. }) && start.elapsed() < Duration::from_secs(110) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!((21..23).contains(&start.elapsed().as_secs()), "{:?}", start.elapsed());
    tokio::time::resume();
}
