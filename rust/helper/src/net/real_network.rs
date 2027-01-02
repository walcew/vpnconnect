//! Testes de rede real do Windows: sobem a Sessão com o `SystemOs` diante dos gateways falsos. Pedem
//! administrador e a `wintun.dll` em `target/debug`, e por isso só rodam com `--ignored` (AGENTS.md).
//! Mexem na rede da máquina: rodam um por vez e desfazem o que fizeram.

use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Once;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, MutexGuard};
use windows_sys::Win32::NetworkManagement::IpHelper::{ConvertInterfaceAliasToLuid, DeleteUnicastIpAddressEntry, GetUnicastIpAddressTable, SetIpForwardEntry2};

use super::*;
use crate::net::FULL_TUNNEL;
use crate::server::{self, system as pipe};
use crate::session::{Event, Reconnect, Session};
use crate::testing::fake_checkpoint::{self, CheckpointOptions, FakeCheckpoint, CP_PASSWORD};
use crate::testing::fake_gateway::{self, FakeGateway, GatewayOptions, PASSWORD};
use crate::testing::{allow_all, client, disconnect, start_session, Client};

/// Endereço do gateway falso, posto na loopback: o /32 de um 127.0.0.1 não teria como sair pela default.
const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
/// As Redes pela VPN dos testes, de documentação: nada real passa por elas.
const NETWORKS: [&str; 2] = ["198.51.100.0/24", "203.0.113.0/24"];
const INSIDE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);
/// O que o DNS da VPN responde a qualquer nome, menos ao `HIDDEN_NAME`.
const VPN_ANSWER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 77);
/// Um nome num domínio que os gateways falsos anunciam. O TLD `example` não existe no DNS público.
const VPN_NAME: &str = "host.corp.example";
/// Um nome de fora, que o DNS normal da máquina resolve.
const OUTSIDE_NAME: &str = "example.com";
/// Um nome que o DNS normal resolve e o da VPN diz não existir.
const HIDDEN_NAME: &str = "example.org";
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
        let address = add_address(luid_of(&localhost), GATEWAY);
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
        // Se o teste falhou no meio da Sessão, a máquina não fica com o DNS dela.
        dns::remove(&ADAPTER_GUID);
    }
}

fn add_address(luid: u64, ip: Ipv4Addr) -> MIB_UNICASTIPADDRESS_ROW {
    let mut address = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe {
        InitializeUnicastIpAddressEntry(&mut address);
        address.InterfaceLuid.Value = luid;
        address.Address = sockaddr(ip);
        address.OnLinkPrefixLength = 32;
        address.DadState = IpDadStatePreferred;
        check(CreateUnicastIpAddressEntry(&address)).unwrap();
    }
    address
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
    adapter_dns: (String, String),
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
            adapter_dns: adapter_dns(),
        }
    }

    fn has(&self, route: Route, luid: u64, via: Ipv4Addr) -> bool {
        self.routes.iter().any(|r| is_route(r, route) && luid_of(r) == luid && next_hop(r) == via)
    }

    fn assert_applied(&self, ip: Ipv4Addr, networks: &[Route]) {
        assert_eq!(self.addresses, [(ip, 32)]);
        assert!((576..=1500).contains(&self.mtu), "MTU {}", self.mtu);
        for network in networks.iter().copied().chain(fake_gateway::XML_DNS.map(host)) {
            assert!(self.has(network, self.tunnel, Ipv4Addr::UNSPECIFIED), "{network} is not in the tunnel");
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

/// Os servidores e os domínios de busca que o registro guarda para o adaptador do túnel, mesmo sem ele de pé.
fn adapter_dns() -> (String, String) {
    let script = r"$i = Get-ItemProperty -ErrorAction Ignore 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{6c2e93ff-7973-4e18-9c5a-196cea0581d2}'
        '[{0}]' -f $i.NameServer; '[{0}]' -f $i.SearchList";
    let shown = powershell(script);
    let mut lines = shown.lines().map(|l| l.trim_matches(['[', ']']).to_string());
    (lines.next().unwrap(), lines.next().unwrap())
}

fn powershell(script: &str) -> String {
    let out = Command::new("powershell").args(["-NoProfile", "-Command", script]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// Desfaz o que um teste criou. Não entra em pânico: dentro de um `Drop`, isso pularia a limpeza da `Machine`.
fn undo(script: &str) {
    let _ = Command::new("powershell").args(["-NoProfile", "-Command", script]).status();
}

/// O que o Windows responde a um programa que pergunta por `name`, só em IPv4; vazio se o nome não existe.
async fn resolve(name: &str) -> Vec<IpAddr> {
    tokio::net::lookup_host((name, 0)).await.map_or_else(|_| Vec::new(), |found| found.map(|a| a.ip()).filter(IpAddr::is_ipv4).collect())
}

/// A resposta do DNS da VPN a um pacote que saiu pelo túnel, com o nome perguntado; None se ele não é uma pergunta.
fn dns_answer(packet: &[u8]) -> Option<(String, Vec<u8>)> {
    let udp = usize::from(packet[0] & 0xf) * 4;
    let dns = udp + 8;
    if packet[9] != 17 || packet[udp + 2..udp + 4] != 53u16.to_be_bytes() {
        return None;
    }
    let mut end = dns + 12;
    let mut labels = Vec::new();
    while packet[end] != 0 {
        let next = end + 1 + usize::from(packet[end]);
        labels.push(String::from_utf8_lossy(&packet[end + 1..next]).to_lowercase());
        end = next;
    }
    // O zero do nome, o tipo e a classe.
    let is_a = packet[end + 1..end + 3] == [0, 1];
    let mut reply = reply_to(&packet[..end + 5]);
    let name = labels.join(".");
    let hidden = name == HIDDEN_NAME;
    let answers = is_a && !hidden;
    // Resposta com uma pergunta e um A, ou nenhum: nome que não existe (código 3) ou pedido de outro tipo.
    reply[dns + 2..dns + 12].copy_from_slice(&[0x81, if hidden { 0x83 } else { 0x80 }, 0, 1, 0, answers.into(), 0, 0, 0, 0]);
    if answers {
        reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        reply.extend(VPN_ANSWER.octets());
    }
    let len = reply.len();
    reply[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    reply[udp + 4..udp + 6].copy_from_slice(&((len - udp) as u16).to_be_bytes());
    // O checksum do UDP é opcional no IPv4; o do IP, não.
    reply[udp + 6..udp + 8].fill(0);
    reply[10..12].fill(0);
    let sum: u32 = reply[..udp].chunks(2).map(|b| u32::from(u16::from_be_bytes([b[0], b[1]]))).sum();
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = !((sum & 0xffff) + (sum >> 16)) as u16;
    reply[10..12].copy_from_slice(&sum.to_be_bytes());
    Some((name, reply))
}

/// Faz o gateway responder ao DNS que chega pelo túnel enquanto `work` roda. Devolve o resultado dele e os nomes
/// perguntados à VPN.
macro_rules! with_vpn_dns {
    ($gateway:expr, $work:expr) => {{
        let mut asked = Vec::new();
        let answer = async {
            loop {
                if let Some((name, reply)) = dns_answer(&$gateway.recv_ip().await) {
                    asked.push(name);
                    $gateway.send_ip(reply);
                }
            }
        };
        let result = tokio::select! {
            result = $work => result,
            _ = answer => unreachable!(),
        };
        (result, asked)
    }};
}

/// O DNS voltou a ser o da máquina: nem a VPN responde, nem o cache guarda o que ela respondeu.
async fn assert_normal_dns() {
    assert_eq!(resolve(VPN_NAME).await, [] as [IpAddr; 0]);
    let outside = resolve(OUTSIDE_NAME).await;
    assert!(!outside.is_empty() && !outside.contains(&VPN_ANSWER.into()), "{outside:?}");
}

fn assert_clean() {
    assert_eq!(dns::our_rules(), [] as [String; 0], "DNS rules are still there");
    assert_eq!(adapter_dns(), Default::default(), "the DNS of the tunnel adapter is still there");
    assert_eq!(adapter_luid(), None, "the tunnel adapter is still there");
    for route in networks().into_iter().chain(FULL_TUNNEL).chain(fake_gateway::XML_DNS.map(host)) {
        assert!(!routes().unwrap().iter().any(|r| is_route(r, route)), "{route} is still there");
    }
    assert_eq!(gateway_routes().len(), 1, "the route to the gateway is still there");
}

/// Conecta e devolve as linhas de log, já com a Sessão de pé.
async fn connect(c: &mut Client, mut profile: Value, password: &str, networks: &[&str]) -> Vec<String> {
    profile["tunnel_routes"] = json!(networks);
    c.send(json!({"v": 2, "cmd": "connect", "profile": profile, "password": password, "otp": null})).await;
    until_connected(c).await
}

/// Espera o `connected` e devolve as linhas de log que vieram antes.
async fn until_connected(c: &mut Client) -> Vec<String> {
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

/// Sobe a Sessão com as `NETWORKS`, resolve nomes, passa um pacote em cada sentido, desconecta e confere tudo.
macro_rules! session_up_and_down {
    ($gateway:expr, $profile:expr, $password:expr, $ip:expr) => {{
        let gateway = $gateway;
        // O cache guarda que o nome não existe: a Sessão precisa esvaziá-lo.
        assert_normal_dns().await;
        let (mut c, _session) = system_session().await;
        let log = connect(&mut c, $profile, $password, &NETWORKS).await;
        let up = Snapshot::take();
        let names = async { [resolve(VPN_NAME).await, resolve("corp.example").await, resolve("host").await, resolve(OUTSIDE_NAME).await] };
        let ([inside, domain, short, outside], asked) = with_vpn_dns!(gateway, names);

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
        assert!(!log.iter().any(|l| l.contains("DNS setup failed")), "{log:?}");
        assert_eq!([inside, domain, short], [(); 3].map(|()| vec![IpAddr::V4(VPN_ANSWER)]), "the VPN was asked for {asked:?}");
        assert!(!outside.is_empty() && !outside.contains(&VPN_ANSWER.into()), "{outside:?}");
        assert!(asked.iter().all(|n| ["corp.example", "lab.example"].iter().any(|d| n.ends_with(d))), "{asked:?}");
        assert_eq!(up.adapter_dns, (String::new(), "corp.example,lab.example".into()));
        assert_normal_dns().await;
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
    let names = async {
        let mut found = Vec::new();
        for name in [VPN_NAME, "host", OUTSIDE_NAME, HIDDEN_NAME] {
            found.push((name, resolve(name).await));
        }
        found
    };
    let (found, asked) = with_vpn_dns!(&gw, names);
    disconnect(&mut c).await;
    assert_clean();
    for (name, addresses) in found {
        let expected = if name == HIDDEN_NAME { vec![] } else { vec![IpAddr::V4(VPN_ANSWER)] };
        assert_eq!(addresses, expected, "{name}; the VPN was asked for {asked:?}");
    }
    assert_eq!(up.adapter_dns, ("198.51.100.53,198.51.100.54".into(), "corp.example,lab.example".into()));
    assert_normal_dns().await;
    up.assert_applied(fake_gateway::ASSIGNED_IP, &FULL_TUNNEL);
    assert_eq!(up.default, before);
    assert_eq!(default_route(None).unwrap(), before);
}

/// A rede local da máquina: a rota dela, mais específica que as do túnel, e um endereço livre nela.
fn local_network() -> (Route, Ipv4Addr) {
    let (luid, via) = default_route(None).unwrap();
    let all = routes().unwrap();
    let row = all
        .iter()
        .filter(|r| luid_of(r) == luid && next_hop(r).is_unspecified() && (2..=30).contains(&r.DestinationPrefix.PrefixLength))
        .find(|r| u32::from(via) >> (32 - r.DestinationPrefix.PrefixLength) == u32::from(ip_of(&r.DestinationPrefix.Prefix)) >> (32 - r.DestinationPrefix.PrefixLength))
        .expect("no local network");
    let network = Route { addr: ip_of(&row.DestinationPrefix.Prefix), mask: Ipv4Addr::from(u32::MAX << (32 - row.DestinationPrefix.PrefixLength)) };
    // Os últimos endereços da rede, menos o de broadcast, o roteador e os desta máquina, que têm um /32.
    let last = u32::from(network.addr) | !u32::from(network.mask);
    let free = (1..).map(|i| Ipv4Addr::from(last - i)).find(|ip| *ip != via && !all.iter().any(|r| is_route(r, host(*ip)))).unwrap();
    (network, free)
}

/// Um servidor DNS da VPN com o endereço do roteador da rede local, ou com um dela em que ninguém responde.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the network of the machine; needs an administrator and wintun.dll"]
async fn vpn_dns_with_an_address_of_the_local_network_is_asked_through_the_tunnel() {
    let _machine = Machine::take().await;
    let (luid, router) = default_route(None).unwrap();
    let (local, free) = local_network();
    // Uma rede pela VPN que contém a local: em split, a rota da local ganha dela do mesmo jeito.
    let wider = Route { addr: local.addr, mask: Ipv4Addr::from(u32::from(local.mask) << 1) };
    let wider = Route::parse_cidr(&wider.to_string()).unwrap().to_string();
    let IpAddr::V4(outside) = resolve(OUTSIDE_NAME).await[0] else { unreachable!() };
    for (server, networks) in [(router, vec![]), (free, vec![]), (free, vec![wider.as_str()])] {
        let gw = FakeGateway::start(GatewayOptions { host: Some(GATEWAY), full_tunnel: true, dns_servers: Some(vec![server]), ..Default::default() }).await;
        let (mut c, _session) = system_session().await;
        connect(&mut c, gw.profile(), PASSWORD, &networks).await;
        let up = Snapshot::take();
        let (found, asked) = with_vpn_dns!(&gw, resolve(VPN_NAME));
        // Um /32 como o do gateway segue por fora do túnel, mesmo que o DNS da VPN tenha o endereço do roteador.
        let way_out = route_row(luid, host(outside), router).unwrap();
        create_route(&way_out).unwrap();
        let reached = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((outside, 80))).await;
        delete_route(&way_out).unwrap();
        disconnect(&mut c).await;
        assert_clean();
        let left = routes().unwrap().iter().any(|r| is_route(r, host(server)) && luid_of(r) == up.tunnel);
        assert_eq!(found, [IpAddr::V4(VPN_ANSWER)], "{server} through {networks:?}; the VPN was asked for {asked:?}");
        assert!(up.has(host(server), up.tunnel, Ipv4Addr::UNSPECIFIED), "{server} is not in the tunnel");
        assert!(!left, "the route to {server} is still there");
        assert!(matches!(reached, Ok(Ok(_))), "{server} through {networks:?}: {reached:?}");
        assert_eq!(default_route(None).unwrap(), (luid, router));
        assert_normal_dns().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the network of the machine; needs an administrator and wintun.dll"]
async fn full_tunnel_without_vpn_dns_keeps_the_system_servers_with_the_fallback() {
    let _machine = Machine::take().await;
    let shown = powershell("(Get-NetIPConfiguration | Where-Object IPv4DefaultGateway).DNSServer.ServerAddresses");
    let servers: Vec<&str> = shown.lines().filter(|s| s.parse::<Ipv4Addr>().is_ok()).collect();
    assert!(!servers.is_empty(), "{shown}");
    let gw = FakeGateway::start(GatewayOptions { host: Some(GATEWAY), full_tunnel: true, no_dns: true, ..Default::default() }).await;
    let mut profile = gw.profile();
    profile["dns_fallback_servers"] = json!(servers);
    let (mut c, _session) = system_session().await;
    connect(&mut c, profile, PASSWORD, &[]).await;
    let up = Snapshot::take();
    let outside = resolve(OUTSIDE_NAME).await;
    disconnect(&mut c).await;
    assert_clean();
    assert!(!outside.is_empty(), "{servers:?} did not answer");
    assert!(up.adapter_dns.0.starts_with(&servers.join(",")), "{:?}", up.adapter_dns);
    assert_normal_dns().await;
}

/// Um `DnsPolicyConfig` de política de grupo, vazio, que some no fim do teste com as chaves que nasceram com ele.
struct PolicyRules(&'static str);

impl PolicyRules {
    const POLICIES: &'static str = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";

    fn create() -> Self {
        let had_parent = powershell(&format!("Test-Path '{}'", Self::POLICIES)).trim() == "True";
        powershell(&format!("New-Item -Force '{}\\DnsPolicyConfig'", Self::POLICIES));
        Self(if had_parent { r"\DnsPolicyConfig" } else { "" })
    }
}

impl Drop for PolicyRules {
    fn drop(&mut self) {
        undo(&format!("Remove-Item -Recurse -Force '{}{}'", Self::POLICIES, self.0));
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the network of the machine; needs an administrator and wintun.dll"]
async fn dns_domains_are_refused_with_the_dns_rules_of_a_group_policy() {
    let _machine = Machine::take().await;
    let _policy = PolicyRules::create();
    let refused = SystemOs::default().set_dns(&fake_gateway::XML_DNS, &["corp.example".into()], false);
    assert!(refused.unwrap_err().contains("managed by group policy"));
    assert_clean();
}

// Sem a regra de todos os nomes, os servidores do adaptador já bastam para o full tunnel.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the network of the machine; needs an administrator and wintun.dll"]
async fn full_tunnel_uses_the_vpn_dns_with_the_dns_rules_of_a_group_policy() {
    let _machine = Machine::take().await;
    let _policy = PolicyRules::create();
    let gw = FakeGateway::start(GatewayOptions { host: Some(GATEWAY), full_tunnel: true, ..Default::default() }).await;
    let (mut c, _session) = system_session().await;
    let log = connect(&mut c, gw.profile(), PASSWORD, &[]).await;
    let (rules, adapter) = (dns::our_rules(), adapter_dns());
    let (found, asked) = with_vpn_dns!(&gw, async { [resolve(VPN_NAME).await, resolve("host").await, resolve(OUTSIDE_NAME).await] });
    disconnect(&mut c).await;
    assert_clean();
    assert!(!log.iter().any(|l| l.contains("DNS setup failed")), "{log:?}");
    assert_eq!(found, [(); 3].map(|()| vec![IpAddr::V4(VPN_ANSWER)]), "the VPN was asked for {asked:?}");
    assert_eq!(rules, [] as [String; 0]);
    assert_eq!(adapter, ("198.51.100.53,198.51.100.54".into(), "corp.example,lab.example".into()));
    assert_normal_dns().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the network of the machine; needs an administrator and wintun.dll"]
async fn every_dns_domain_of_a_long_list_goes_to_the_vpn() {
    let _machine = Machine::take().await;
    let gw = FakeGateway::start(GatewayOptions { host: Some(GATEWAY), ..Default::default() }).await;
    let mut profile = gw.profile();
    profile["dns_match_domains"] = json!((0..60).map(|i| format!("d{i}.example")).collect::<Vec<_>>());
    let (mut c, _session) = system_session().await;
    connect(&mut c, profile, PASSWORD, &NETWORKS).await;
    let (found, asked) = with_vpn_dns!(&gw, async { [resolve("host.d0.example").await, resolve("host.d59.example").await] });
    disconnect(&mut c).await;
    assert_clean();
    assert_eq!(found, [(); 2].map(|()| vec![IpAddr::V4(VPN_ANSWER)]), "the VPN was asked for {asked:?}");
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
    create_route(&route_row(other.luid(), DEFAULT, other_via).unwrap()).unwrap();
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

/// Liga a observação da rede à Sessão, como o `server::run`. Devolve a conta dos avisos.
fn watch_network(session: &Arc<Session>) -> Arc<AtomicUsize> {
    let count = Arc::new(AtomicUsize::new(0));
    let (session, counted) = (session.clone(), count.clone());
    tokio::spawn(async move {
        crate::net::watch::run(|| {
            counted.fetch_add(1, SeqCst);
            session.network_changed();
        })
        .await
    });
    count
}

/// Espera o /32 do gateway sair só por aqui, no prazo de quem agrupa os avisos da troca.
async fn gateway_route_moves_to((luid, via): (u64, Ipv4Addr)) -> bool {
    for _ in 0..50 {
        let ours: Vec<_> = gateway_routes().iter().filter(|r| !next_hop(r).is_unspecified()).map(|r| (luid_of(r), next_hop(r))).collect();
        if ours == [(luid, via)] {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the network of the machine; needs an administrator and wintun.dll"]
async fn session_moves_the_gateway_route_when_the_default_route_changes() {
    let _machine = Machine::take().await;
    let gw = FakeGateway::start(GatewayOptions { host: Some(GATEWAY), ..Default::default() }).await;
    let (mut c, session) = system_session().await;
    let changes = watch_network(&session);
    connect(&mut c, gw.profile(), PASSWORD, &NETWORKS).await;
    let before = default_route(adapter_luid()).unwrap();

    // Outra rede, que vira a default pela métrica e some no fim.
    let other_via = Ipv4Addr::new(203, 0, 113, 129);
    let other = block_in_place(|| Adapter::create(w!("VPN Connect Test"), ADAPTER_NAME, &GUID::from_u128(0x0b9f6c1e_2f0b_4a52_9d43_51a7c6e80f27))).unwrap();
    configure(other.luid(), Ipv4Addr::new(203, 0, 113, 130), 1400).unwrap();
    create_route(&route_row(other.luid(), DEFAULT, other_via).unwrap()).unwrap();
    let moved = gateway_route_moves_to((other.luid(), other_via)).await;

    // A métrica é da interface, e a rota default fica como está: só o aviso da interface conta a troca.
    let mut metric = interface(other.luid()).unwrap();
    metric.SitePrefixLength = 0;
    metric.Metric = 9000;
    unsafe { check(SetIpInterfaceEntry(&mut metric)).unwrap() };
    let outranked = gateway_route_moves_to(before).await;
    metric.Metric = 0;
    unsafe { check(SetIpInterfaceEntry(&mut metric)).unwrap() };
    let preferred = gateway_route_moves_to((other.luid(), other_via)).await;

    // Um endereço a mais na mesma rede não muda rota default nem interface: só o aviso de endereço o conta.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let quiet = changes.load(SeqCst);
    add_address(other.luid(), Ipv4Addr::new(203, 0, 113, 131));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let addressed = changes.load(SeqCst) - quiet;

    block_in_place(|| drop(other));
    let back = gateway_route_moves_to(before).await;
    let ended = disconnect(&mut c).await;
    assert_clean();
    assert!(moved && back, "moved to the new default: {moved}, back to the old one: {back}");
    assert!(outranked && preferred, "moved when the metric rose: {outranked}, when it fell: {preferred}");
    assert!(addressed > 0, "the new address went unnoticed");
    // A Sessão seguiu de pé: o fim foi o pedido.
    assert!(ended.get("reason").is_none(), "{ended}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the network of the machine; needs an administrator and wintun.dll"]
async fn what_the_helper_does_to_the_network_is_not_a_network_change() {
    let _machine = Machine::take().await;
    for full_tunnel in [true, false] {
        let gw = FakeGateway::start(GatewayOptions { host: Some(GATEWAY), full_tunnel, ..Default::default() }).await;
        let (mut c, session) = system_session().await;
        let changes = watch_network(&session);
        connect(&mut c, gw.profile(), PASSWORD, if full_tunnel { &[] } else { &NETWORKS }).await;
        // Os avisos do Windows chegam depois da mudança.
        tokio::time::sleep(Duration::from_secs(4)).await;
        let connected = changes.load(SeqCst);
        disconnect(&mut c).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_clean();
        assert_eq!((connected, changes.load(SeqCst)), (0, 0), "full tunnel: {full_tunnel}");
    }
}

/// A placa de rede da VM perde a rede e a recupera, com uma Sessão contra o gateway que o `windows/network-drop.sh`
/// deixou no Mac. Só ele chama este teste; na suíte, não faz nada.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "started by windows/network-drop.sh, only inside the VM"]
async fn lost_network_ends_the_session_or_brings_it_back() {
    let Some(profile) = std::env::var_os(fake_gateway::VM_PROFILE_ENV) else { return };
    assert_eq!(powershell("(Get-CimInstance Win32_ComputerSystem).Manufacturer").trim(), "QEMU", "this is not the VM");
    let _turn = NETWORK.lock().await;
    copy_wintun();
    let mut profile: Value = serde_json::from_slice(&fs::read(profile).unwrap()).unwrap();
    profile["tunnel_routes"] = json!(NETWORKS);
    let gateway: Ipv4Addr = profile["host"].as_str().unwrap().parse().unwrap();
    // Sem o aviso da rede, a segunda tentativa só sairia minutos depois.
    let wait = Duration::from_secs(240);
    let reconnect = Reconnect { first_wait: wait, max_wait: wait, ..Reconnect::default() };
    for auto_reconnect in [true, false] {
        let (path, session) = start_session(allow_all(), Session::new(Arc::new(SystemOs::default())).with_reconnect(reconnect)).await;
        watch_network(&session);
        let mut events = session.subscribe();
        tokio::spawn(async move {
            while let Ok(event) = events.recv().await {
                if !matches!(event, Event::Bandwidth { .. }) {
                    println!("{} {}", chrono::Local::now().format("%T%.3f"), json!(event));
                }
            }
        });
        let mut c = client(&path).await;
        c.send(json!({"v": 2, "cmd": "connect", "profile": profile, "password": PASSWORD, "otp": null, "auto_reconnect": auto_reconnect})).await;
        until_connected(&mut c).await;

        // Tempo de o gateway do `openvpn-tcp` começar uma renovação das chaves.
        tokio::time::sleep(Duration::from_secs(1)).await;
        // Sem o Disable-NetAdapter: na vez em que foi usado, o Windows da VM caiu (AGENTS.md).
        ipconfig("/release");
        let dropped = state_after(&session, "connected").await;
        // Tempo de a primeira tentativa começar ainda sem rede.
        tokio::time::sleep(Duration::from_secs(3)).await;
        ipconfig("/renew");
        if auto_reconnect {
            assert_eq!((&dropped["state"], &dropped["resuming"]), (&json!("connecting"), &json!(true)), "{dropped}");
            let back = state_after(&session, "connecting").await;
            assert_eq!(back["state"], "connected", "{back}");
            let (luid, via) = default_route(adapter_luid()).unwrap();
            assert!(routes().unwrap().iter().any(|r| is_route(r, host(gateway)) && (luid_of(r), next_hop(r)) == (luid, via)));
            assert!(disconnect(&mut c).await.get("reason").is_none());
        } else {
            assert_eq!((&dropped["state"], &dropped["cause"]), (&json!("disconnected"), &json!("tunnel-dropped")), "{dropped}");
        }
        assert_eq!(adapter_luid(), None, "the tunnel adapter is still there");
        assert_eq!(dns::our_rules(), [] as [String; 0], "DNS rules are still there");
        assert!(!routes().unwrap().iter().any(|r| is_route(r, host(gateway))), "the route to the gateway is still there");
    }
}

/// O estado em que a Sessão fica ao sair de `old`. O prazo é o da queda, três sondagens sem resposta, com folga.
async fn state_after(session: &Session, old: &str) -> Value {
    for _ in 0..450 {
        let state = json!(session.state());
        if state["state"] != old {
            return state;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("still {old} after 45 s");
}

fn ipconfig(action: &str) {
    let out = Command::new("ipconfig").arg(action).output().unwrap();
    assert!(out.status.success(), "ipconfig {action}: {}", String::from_utf8_lossy(&out.stdout));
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
    killed_helper(&NETWORKS).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the network of the machine; needs an administrator and wintun.dll"]
async fn next_helper_undoes_a_full_tunnel_that_a_killed_one_left() {
    killed_helper(&[]).await;
}

/// Mata o Helper com a Sessão de pé, por estas Redes pela VPN ou em full tunnel sem elas, e confere o que o próximo faz.
async fn killed_helper(tunnel: &[&str]) {
    let _machine = Machine::take().await;
    let foreign = ForeignRule::create();
    let full_tunnel = tunnel.is_empty();
    let routes = if full_tunnel { FULL_TUNNEL.to_vec() } else { networks() };
    let gw = FakeGateway::start(GatewayOptions { host: Some(GATEWAY), full_tunnel, ..Default::default() }).await;
    let state_file = SystemOs::default().state_file();
    let (mut helper, mut c) = Helper::start().await;
    connect(&mut c, gw.profile(), PASSWORD, tunnel).await;
    Snapshot::take().assert_applied(fake_gateway::ASSIGNED_IP, &routes);

    helper.kill();
    // O Windows tira o adaptador, com as rotas dele, quando o processo que o criou morre.
    for _ in 0..100 {
        if adapter_luid().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(gateway_routes().len(), 2, "nothing left to undo");
    assert_ne!(dns::our_rules(), [] as [String; 0], "nothing left to undo");
    assert!(state_file.exists());

    let (_helper, mut c) = Helper::start().await;
    assert_clean();
    assert_normal_dns().await;
    assert!(!state_file.exists());
    // O que sobrou do adaptador morto não impede a Sessão seguinte.
    connect(&mut c, gw.profile(), PASSWORD, tunnel).await;
    disconnect(&mut c).await;
    assert_clean();
    assert_eq!(foreign.shown().lines().collect::<Vec<_>>(), [".other.example", "192.0.2.53"]);
}

/// Uma regra da NRPT de outro software, com o nome que o Windows lhe deu. Some no fim do teste.
struct ForeignRule(String);

impl ForeignRule {
    fn create() -> Self {
        Self(powershell("(Add-DnsClientNrptRule -Namespace .other.example -NameServers 192.0.2.53 -PassThru).Name").trim().into())
    }

    fn shown(&self) -> String {
        powershell(&format!("$r = Get-DnsClientNrptRule -Name '{}'; $r.Namespace; $r.NameServers.IPAddressToString", self.0))
    }
}

impl Drop for ForeignRule {
    fn drop(&mut self) {
        undo(&format!("Remove-DnsClientNrptRule -Name '{}' -Force", self.0));
    }
}
