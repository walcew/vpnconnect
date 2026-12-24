//! Testes de rede real do Windows: sobem a Sessão com o `SystemOs` diante dos gateways falsos. Pedem
//! administrador e a `wintun.dll` em `target/debug`, e por isso só rodam com `--ignored` (AGENTS.md).
//! Mexem na rede da máquina: rodam um por vez e desfazem o que fizeram.

use std::process::{Child, Command, Stdio};
use std::sync::Once;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, MutexGuard};
use windows_sys::Win32::NetworkManagement::IpHelper::{ConvertInterfaceAliasToLuid, DeleteUnicastIpAddressEntry, GetUnicastIpAddressTable, SetIpForwardEntry2};

use super::*;
use crate::net::FULL_TUNNEL;
use crate::server::{self, system as pipe};
use crate::session::Session;
use crate::testing::fake_checkpoint::{self, CheckpointOptions, FakeCheckpoint, CP_PASSWORD};
use crate::testing::fake_gateway::{self, FakeGateway, GatewayOptions, PASSWORD};
use crate::testing::{allow_all, client, disconnect, start_session, Client};

/// Endereço do gateway falso, posto na loopback: o /32 de um 127.0.0.1 não teria como sair pela default.
const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
/// As Redes pela VPN dos testes, de documentação: nada real passa por elas.
const NETWORKS: [&str; 2] = ["198.51.100.0/24", "203.0.113.0/24"];
const INSIDE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);
/// Diz ao executável de teste que ele é o Helper do `helper_process`.
const HELPER_ENV: &str = "VPNCONNECT_TEST_HELPER";

static NETWORK: Mutex<()> = Mutex::const_new(());

/// A vez deste teste na rede da máquina, com o `GATEWAY` de pé na loopback.
struct Machine {
    address: MIB_UNICASTIPADDRESS_ROW,
    loopback: MIB_IPINTERFACE_ROW,
    _turn: MutexGuard<'static, ()>,
}

impl Machine {
    async fn take() -> Self {
        let turn = NETWORK.lock().await;
        copy_wintun();
        // A primeira criação instala o driver, o que passa do prazo com que os testes esperam o Helper.
        block_in_place(|| Adapter::create(ADAPTER_NAME, ADAPTER_NAME, &ADAPTER_GUID).map(drop)).unwrap();
        let localhost = routes().unwrap().into_iter().find(|r| is_route(r, host(Ipv4Addr::LOCALHOST))).unwrap();
        let mut loopback = interface(luid_of(&localhost)).unwrap();
        loopback.SitePrefixLength = 0;
        let mut address = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe {
            InitializeUnicastIpAddressEntry(&mut address);
            address.InterfaceLuid = loopback.InterfaceLuid;
            address.Address = sockaddr(GATEWAY);
            address.OnLinkPrefixLength = 32;
            address.DadState = IpDadStatePreferred;
            check(CreateUnicastIpAddressEntry(&address)).unwrap();
        }
        let machine = Self { address, loopback, _turn: turn };
        // O /32 do Helper sai pela interface física, e ali não há gateway: a rota local ganha dele, para a
        // conexão com o gateway falso continuar nesta máquina.
        let mut preferred = loopback;
        preferred.UseAutomaticMetric = false;
        preferred.Metric = 0;
        let mut local = gateway_routes().pop().unwrap();
        local.Metric = 0;
        unsafe {
            check(SetIpInterfaceEntry(&mut preferred)).unwrap();
            check(SetIpForwardEntry2(&local)).unwrap();
        }
        machine
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        unsafe {
            DeleteUnicastIpAddressEntry(&self.address);
            SetIpInterfaceEntry(&mut self.loopback);
        }
    }
}

/// Põe a `wintun.dll` do `target/debug` ao lado deste executável, que o cargo deixa numa pasta abaixo, com
/// nome que muda com a versão dele. Uma vez por processo, antes de ela ser carregada: em uso, não é trocada.
fn copy_wintun() {
    static COPIED: Once = Once::new();
    COPIED.call_once(|| {
        let beside = std::env::current_exe().unwrap().with_file_name("wintun.dll");
        let downloaded = beside.ancestors().skip(2).map(|dir| dir.join("wintun.dll")).find(|dll| dll.exists());
        fs::copy(downloaded.expect("no wintun.dll in target/debug: run windows/wintun.sh"), &beside).unwrap();
    });
}

/// O que há na máquina enquanto a Sessão está de pé, lido de uma vez para as conferências virem depois do Disconnect.
struct Snapshot {
    tunnel: u64,
    default: (u64, Ipv4Addr),
    addresses: Vec<(Ipv4Addr, u8)>,
    mtu: u32,
    routes: Vec<MIB_IPFORWARD_ROW2>,
}

impl Snapshot {
    fn take() -> Self {
        let tunnel = adapter_luid().expect("no tunnel adapter");
        let mut table = std::ptr::null_mut();
        let rows = unsafe {
            check(GetUnicastIpAddressTable(AF_INET, &mut table)).unwrap();
            let rows = std::slice::from_raw_parts((&raw const (*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(), (*table).NumEntries as usize).to_vec();
            FreeMibTable(table.cast());
            rows
        };
        Self {
            tunnel,
            default: default_route(Some(tunnel)).unwrap(),
            addresses: rows.iter().filter(|a| unsafe { a.InterfaceLuid.Value } == tunnel).map(|a| (ip_of(&a.Address), a.OnLinkPrefixLength)).collect(),
            mtu: interface(tunnel).unwrap().NlMtu,
            routes: routes().unwrap(),
        }
    }

    fn has(&self, route: Route, luid: u64, via: Ipv4Addr) -> bool {
        self.routes.iter().any(|r| is_route(r, route) && luid_of(r) == luid && next_hop(r) == via)
    }

    fn assert_applied(&self, ip: Ipv4Addr, networks: &[Route]) {
        assert_eq!(self.addresses, [(ip, 32)]);
        assert!((576..=1500).contains(&self.mtu), "MTU {}", self.mtu);
        for network in networks {
            assert!(self.has(*network, self.tunnel, Ipv4Addr::UNSPECIFIED), "{network} is not in the tunnel");
        }
        let (luid, via) = self.default;
        assert_ne!(luid, self.tunnel);
        assert!(self.has(host(GATEWAY), luid, via), "the gateway is not reached through {via}");
    }
}

/// O adaptador do túnel, se está na rede: o de um processo morto só deixa o nome registrado.
fn adapter_luid() -> Option<u64> {
    let mut luid = NET_LUID_LH::default();
    let found = unsafe { (ConvertInterfaceAliasToLuid(ADAPTER_NAME, &mut luid) == 0).then(|| luid.Value) };
    found.filter(|luid| interface(*luid).is_ok())
}

/// Os /32 do `GATEWAY`; sem Sessão, só o da própria loopback.
fn gateway_routes() -> Vec<MIB_IPFORWARD_ROW2> {
    routes().unwrap().into_iter().filter(|r| is_route(r, host(GATEWAY))).collect()
}

fn networks() -> Vec<Route> {
    NETWORKS.iter().map(|n| Route::parse_cidr(n).unwrap()).collect()
}

fn assert_clean() {
    assert_eq!(adapter_luid(), None, "the tunnel adapter is still there");
    for route in networks().into_iter().chain(FULL_TUNNEL) {
        assert!(!routes().unwrap().iter().any(|r| is_route(r, route)), "{route} is still there");
    }
    assert_eq!(gateway_routes().len(), 1, "the route to the gateway is still there");
}

/// Conecta e devolve as linhas de log, já com a Sessão de pé.
async fn connect(c: &mut Client, mut profile: Value, password: &str, networks: &[&str]) -> Vec<String> {
    profile["tunnel_routes"] = json!(networks);
    c.send(json!({"v": 2, "cmd": "connect", "profile": profile, "password": password, "otp": null})).await;
    let mut log = Vec::new();
    loop {
        let frame = c.recv().await.expect("the Helper closed the connection");
        if let Some(line) = frame["line"].as_str() {
            log.push(line.to_string());
        }
        assert_ne!(frame["state"], "disconnected", "{frame}");
        if frame["state"] == "connected" {
            return log;
        }
    }
}

async fn system_session() -> (Client, Arc<Session>) {
    let (path, session) = start_session(allow_all(), Session::new(Arc::new(SystemOs::default()))).await;
    (client(&path).await, session)
}

/// Um pacote UDP devolvido a quem o mandou: trocar os endereços e as portas não muda os checksums.
fn reply_to(packet: &[u8]) -> Vec<u8> {
    let mut reply = packet.to_vec();
    reply[12..16].copy_from_slice(&packet[16..20]);
    reply[16..20].copy_from_slice(&packet[12..16]);
    let udp = usize::from(packet[0] & 0xf) * 4;
    reply[udp..udp + 2].copy_from_slice(&packet[udp + 2..udp + 4]);
    reply[udp + 2..udp + 4].copy_from_slice(&packet[udp..udp + 2]);
    reply
}

/// Sobe a Sessão com as `NETWORKS`, passa um pacote em cada sentido, desconecta e confere tudo.
macro_rules! session_up_and_down {
    ($gateway:expr, $profile:expr, $password:expr, $ip:expr) => {{
        let gateway = $gateway;
        let (mut c, _session) = system_session().await;
        let log = connect(&mut c, $profile, $password, &NETWORKS).await;
        let up = Snapshot::take();

        let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        socket.send_to(b"ping", (INSIDE, 9)).await.unwrap();
        // O Windows também manda multicast dele pelo adaptador novo.
        let sent = loop {
            let packet = gateway.recv_ip().await;
            if packet[16..20] == INSIDE.octets() {
                break packet;
            }
        };
        gateway.send_ip(reply_to(&sent));
        let mut answer = [0; 16];
        let (len, from) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut answer)).await.expect("no answer through the tunnel").unwrap();

        let ended = disconnect(&mut c).await;
        assert_clean();
        up.assert_applied($ip, &networks());
        assert_eq!(sent[12..16], $ip.octets());
        assert_eq!((&answer[..len], from.ip()), (&b"ping"[..], IpAddr::V4(INSIDE)));
        assert!(log.iter().any(|l| l.contains("tunnel stays up without DNS")), "{log:?}");
        assert!(ended.get("reason").is_none(), "{ended}");
        assert!(!SystemOs::default().state_file().exists());
    }};
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the network of the machine; needs an administrator and wintun.dll"]
async fn fortinet_session_routes_its_networks_and_leaves_nothing_behind() {
    let _machine = Machine::take().await;
    let gw = FakeGateway::start(GatewayOptions { host: Some(GATEWAY), ..Default::default() }).await;
    session_up_and_down!(&gw, gw.profile(), PASSWORD, fake_gateway::ASSIGNED_IP);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the network of the machine; needs an administrator and wintun.dll"]
async fn checkpoint_session_routes_its_networks_and_leaves_nothing_behind() {
    let _machine = Machine::take().await;
    let options = CheckpointOptions {
        host: Some(GATEWAY),
        no_otp: true,
        login_options: Some(vec![(fake_checkpoint::PASSWORD_OPTION, "password")]),
        ..Default::default()
    };
    let gw = FakeCheckpoint::start(options).await;
    session_up_and_down!(&gw, gw.password_profile(), CP_PASSWORD, fake_checkpoint::ASSIGNED_IP);
}

// Por um instante todo o tráfego da máquina entra no túnel. As conferências ficam para depois do Disconnect;
// se algo falha antes dele, o fim do teste solta o adaptador, e as rotas vão junto.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the network of the machine; needs an administrator and wintun.dll"]
async fn full_tunnel_keeps_the_default_route_and_the_way_to_the_gateway() {
    let _machine = Machine::take().await;
    let before = default_route(None).unwrap();
    let gw = FakeGateway::start(GatewayOptions { host: Some(GATEWAY), full_tunnel: true, ..Default::default() }).await;
    let (mut c, _session) = system_session().await;
    connect(&mut c, gw.profile(), PASSWORD, &[]).await;
    let up = Snapshot::take();
    disconnect(&mut c).await;
    assert_clean();
    up.assert_applied(fake_gateway::ASSIGNED_IP, &FULL_TUNNEL);
    assert_eq!(up.default, before);
    assert_eq!(default_route(None).unwrap(), before);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the network of the machine; needs an administrator and wintun.dll"]
async fn gateway_route_follows_the_default_route() {
    let _machine = Machine::take().await;
    let ours = |(luid, via): (u64, Ipv4Addr)| gateway_routes().iter().any(|r| (luid_of(r), next_hop(r)) == (luid, via));
    let os = SystemOs::default();
    let before = default_route(None).unwrap();
    let other_via = Ipv4Addr::new(203, 0, 113, 1);
    os.add_gateway_route(GATEWAY.into()).unwrap();
    assert!(ours(before));

    // Outra rede, que vira a default pela métrica. Só dura as três chamadas abaixo.
    let other = block_in_place(|| Adapter::create(w!("VPN Connect Test"), ADAPTER_NAME, &GUID::from_u128(0x0b9f6c1e_2f0b_4a52_9d43_51a7c6e80f27))).unwrap();
    configure(other.luid(), Ipv4Addr::new(203, 0, 113, 2), 1400).unwrap();
    let default = Route { addr: Ipv4Addr::UNSPECIFIED, mask: Ipv4Addr::UNSPECIFIED };
    create_route(&route_row(other.luid(), default, other_via).unwrap()).unwrap();
    let moved = os.move_gateway_route(GATEWAY.into());
    let (new, old) = (ours((other.luid(), other_via)), ours(before));
    let luid = other.luid();
    block_in_place(|| drop(other));
    assert_eq!(moved, Ok(IpAddr::V4(other_via)));
    assert!(new && !old, "new route: {new}, old route: {old}");

    // A rede nova caiu e levou o /32 com ela: ele volta para a default que ficou.
    assert!(!ours((luid, other_via)));
    assert_eq!(os.move_gateway_route(GATEWAY.into()), Ok(IpAddr::V4(before.1)));
    assert!(ours(before));
    os.remove_gateway_route(GATEWAY.into(), before.1.into());
    assert_clean();
}

/// O Helper num processo à parte, para o teste poder matá-lo.
struct Helper(Child);

impl Helper {
    /// Sobe o Helper e espera o canal dele, que só atende depois da recuperação.
    async fn start() -> (Self, Client) {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "net::system::real_network::helper_process"])
            .env(HELPER_ENV, "1")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let helper = Self(child);
        let path = PathBuf::from(pipe::SOCKET_PATH);
        for _ in 0..100 {
            if pipe::connect(&path).await.is_ok() {
                return (helper, client(&path).await);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the Helper did not start");
    }

    fn kill(&mut self) {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// O próprio Helper, quando o `Helper::start` o chama; na suíte, não faz nada.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "started by the test that kills the Helper"]
async fn helper_process() {
    if std::env::var_os(HELPER_ENV).is_some() {
        server::run(std::future::pending()).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the network of the machine; needs an administrator and wintun.dll"]
async fn next_helper_undoes_what_a_killed_one_left() {
    let _machine = Machine::take().await;
    let gw = FakeGateway::start(GatewayOptions { host: Some(GATEWAY), ..Default::default() }).await;
    let state_file = SystemOs::default().state_file();
    let (mut helper, mut c) = Helper::start().await;
    connect(&mut c, gw.profile(), PASSWORD, &NETWORKS).await;
    Snapshot::take().assert_applied(fake_gateway::ASSIGNED_IP, &networks());

    helper.kill();
    // O Windows tira o adaptador, com as rotas dele, quando o processo que o criou morre.
    for _ in 0..100 {
        if adapter_luid().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(gateway_routes().len(), 2, "nothing left to undo");
    assert!(state_file.exists());

    let (_helper, mut c) = Helper::start().await;
    assert_clean();
    assert!(!state_file.exists());
    // O que sobrou do adaptador morto não impede a Sessão seguinte.
    connect(&mut c, gw.profile(), PASSWORD, &NETWORKS).await;
    disconnect(&mut c).await;
    assert_clean();
}
