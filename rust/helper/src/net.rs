//! Camada de rede, independente de protocolo: recebe do Engine a config do túnel e o
//! canal de pacotes IP e os entrega ao sistema (interface, rotas, /32 do gateway, DNS).

use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

#[cfg_attr(windows, path = "net/windows.rs")]
pub mod system;
pub mod watch;

pub use system::SystemOs;

/// Rede IPv4 por endereço e máscara, como o gateway as envia.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub addr: Ipv4Addr,
    pub mask: Ipv4Addr,
}

/// Máximo de redes pela VPN num Profile; acima disso é engano, não configuração.
pub const MAX_TUNNEL_ROUTES: usize = 256;

impl Route {
    /// Lê `a.b.c.d/n` (n de 1 a 32) ou um endereço sozinho (/32), zerando os bits de host.
    /// A /0 é recusada: full tunnel não é algo que o Profile peça.
    pub fn parse_cidr(text: &str) -> Result<Route, String> {
        let invalid = || format!("Invalid tunnel route: {}", text);
        let (addr, len) = match text.split_once('/') {
            Some((addr, len)) if !len.is_empty() && len.bytes().all(|b| b.is_ascii_digit()) => {
                (addr, len.parse::<u32>().map_err(|_| invalid())?)
            }
            Some(_) => return Err(invalid()),
            None => (text, 32),
        };
        let addr: Ipv4Addr = addr.parse().map_err(|_| invalid())?;
        if !(1..=32).contains(&len) {
            return Err(invalid());
        }
        let mask = u32::MAX << (32 - len);
        Ok(Route { addr: Ipv4Addr::from(u32::from(addr) & mask), mask: Ipv4Addr::from(mask) })
    }

    /// O intervalo `[início, fim)` de endereços da rede; `None` com máscara não contígua.
    fn range(&self) -> Option<(u64, u64)> {
        let mask = u32::from(self.mask);
        (mask.leading_ones() + mask.trailing_zeros() == 32).then(|| {
            let start = u64::from(u32::from(self.addr) & mask);
            (start, start + u64::from(!mask) + 1)
        })
    }
}

impl std::fmt::Display for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mask = u32::from(self.mask);
        if mask.leading_ones() + mask.trailing_zeros() == 32 {
            write!(f, "{}/{}", self.addr, mask.leading_ones())
        } else {
            write!(f, "{}/{}", self.addr, self.mask)
        }
    }
}

/// As redes pela VPN de um Profile, validadas; a primeira inválida recusa todas.
pub fn parse_tunnel_routes(routes: &[String]) -> Result<Vec<Route>, String> {
    let mut parsed: Vec<Route> = Vec::new();
    for text in routes {
        let route = Route::parse_cidr(text.trim())?;
        if !parsed.contains(&route) {
            parsed.push(route);
        }
    }
    // Conta depois de tirar as repetidas, como o app faz ao salvar o Profile.
    if parsed.len() > MAX_TUNNEL_ROUTES {
        return Err(format!("Too many tunnel routes: {} (at most {})", parsed.len(), MAX_TUNNEL_ROUTES));
    }
    Ok(parsed)
}

/// O que o Engine negociou e a camada de rede precisa aplicar.
#[derive(Debug, Clone, PartialEq)]
pub struct TunnelConfig {
    /// Endereço do gateway, que ganha um /32 pela interface física.
    pub gateway: IpAddr,
    pub ip: Ipv4Addr,
    pub peer: Ipv4Addr,
    pub dns_servers: Vec<Ipv4Addr>,
    pub dns_suffixes: Vec<String>,
    /// Vazio quando `full_tunnel`.
    pub routes: Vec<Route>,
    pub full_tunnel: bool,
    pub mtu: u16,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Canal de pacotes IP visto do lado da interface: `tx` manda para o gateway e `rx`
/// entrega o que chegou dele.
#[derive(Debug)]
pub struct Packets {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
}

/// Operações de SO que a camada de rede usa. A implementação real é o `SystemOs` de cada
/// sistema; os testes usam um fake que registra as chamadas.
/// As remoções não falham: o teardown sempre tenta tudo.
pub trait Os: Send + Sync {
    /// Cria a interface do túnel e assume o canal de pacotes. Rotas dela somem com ela.
    /// Em erro, não deixa interface para trás.
    fn up(&self, ip: Ipv4Addr, peer: Ipv4Addr, mtu: u16, packets: Packets) -> Result<(), String>;
    /// Rota pela interface do túnel.
    fn add_route(&self, route: Route) -> Result<(), String>;
    /// Dá ao servidor DNS da VPN um /32 pela interface do túnel; Ok também se ele já sai por ela. Erro se a rota dele
    /// é de outra interface.
    fn add_dns_route(&self, server: Ipv4Addr) -> Result<(), String>;
    /// /32 do gateway pelo default atual; devolve o next-hop usado.
    fn add_gateway_route(&self, gateway: IpAddr) -> Result<IpAddr, String>;
    /// Leva o /32 do gateway para o default atual sem removê-lo antes (o tráfego do gateway nunca
    /// cai no túnel); cria se ele não existir. Devolve o next-hop usado.
    fn move_gateway_route(&self, gateway: IpAddr) -> Result<IpAddr, String>;
    /// `global`: os servidores respondem por todos os nomes, e os sufixos ficam só como domínios de
    /// busca. Sem ele, respondem só pelos sufixos (ou por tudo, sem sufixos).
    fn set_dns(&self, servers: &[Ipv4Addr], suffixes: &[String], global: bool) -> Result<(), String>;
    fn remove_dns(&self);
    /// Remove o /32 só se ele ainda sai por `via`: outro software pode ter um /32 do mesmo IP.
    fn remove_gateway_route(&self, gateway: IpAddr, via: IpAddr);
    fn down(&self);
    /// Arquivo de estado da recuperação de crash: o que está aplicado no SO enquanto há sessão.
    fn state_file(&self) -> PathBuf;
}

// shortcut: só IPv4 (a rota do gateway e a default), evoluir quando houver gateway IPv6.
fn ipv4(ip: IpAddr) -> Result<Ipv4Addr, String> {
    match ip {
        IpAddr::V4(ip) => Ok(ip),
        IpAddr::V6(ip) => Err(format!("IPv6 VPN gateway not supported: {}", ip)),
    }
}

/// Full tunnel em duas metades, para nunca trocar a rota default.
const FULL_TUNNEL: [Route; 2] = [
    Route { addr: Ipv4Addr::new(0, 0, 0, 0), mask: Ipv4Addr::new(128, 0, 0, 0) },
    Route { addr: Ipv4Addr::new(128, 0, 0, 0), mask: Ipv4Addr::new(128, 0, 0, 0) },
];

/// O que já entrou no SO, para o teardown desfazer só isso. O /32 e o DNS vão também para o
/// arquivo de estado; a interface não, porque ela some com o processo.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Applied {
    gateway_route: Option<IpAddr>,
    /// Next-hop do /32; ausente em arquivos de estado antigos.
    #[serde(default)]
    gateway_via: Option<IpAddr>,
    #[serde(skip)]
    interface: bool,
    dns: bool,
}

/// Muda `applied` e grava o arquivo de estado. Falha ao gravar não derruba a sessão: só perde a
/// recuperação de crash, e o log diz isso.
fn record(os: &dyn Os, applied: &Mutex<Applied>, change: impl FnOnce(&mut Applied)) {
    let mut applied = applied.lock().unwrap();
    change(&mut applied);
    if let Err(e) = save_state(&os.state_file(), &applied) {
        log::warn!("crash recovery state not saved: {}", e);
    }
}

/// Grava de forma atômica (temporário + rename), num diretório e num arquivo que só o Helper abre.
fn save_state(path: &Path, applied: &Applied) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        system::private_dir(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut file = system::private_file(&tmp)?;
    file.write_all(&serde_json::to_vec(applied)?)?;
    file.sync_all()?;
    fs::rename(&tmp, path)
}

/// Ao iniciar o Helper: desfaz o que uma sessão anterior deixou no arquivo de estado (crash ou
/// `kill -9`) e apaga o arquivo. Sem arquivo, nada.
pub fn recover(os: &dyn Os) {
    let path = os.state_file();
    let data = match fs::read(&path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => return log::warn!("crash recovery state unreadable: {}: {}", path.display(), e),
    };
    match serde_json::from_slice::<Applied>(&data) {
        Ok(applied) => {
            log::info!("undoing leftovers of a previous session: {:?}", applied);
            teardown(os, &Mutex::new(applied));
        }
        Err(e) => {
            log::warn!("crash recovery state invalid, discarding: {}", e);
            remove_state(&path);
        }
    }
}

fn remove_state(path: &Path) {
    if let Err(e) = fs::remove_file(path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            log::warn!("crash recovery state not removed: {}: {}", path.display(), e);
        }
    }
}

/// Aplica a config, marcando em `applied` cada passo que deu certo. Em erro (ou pânico),
/// o chamador faz `teardown` para desfazer o que entrou. A falha do DNS não é fatal: o túnel
/// sobe sem ele, ou só com os servidores que deram certo, a config fica com o que foi aplicado e
/// `Ok(Some(aviso))` diz por quê. `vpn_dns`: os servidores DNS são os da VPN, e não os do fallback, que
/// podem ser da rede local e continuam por fora do túnel.
pub fn apply(os: &dyn Os, config: &mut TunnelConfig, vpn_dns: bool, packets: Packets, applied: &Mutex<Applied>) -> Result<Option<String>, String> {
    // O /32 entra antes das rotas do túnel para o gateway nunca ser roteado por dentro dele.
    let via = os.add_gateway_route(config.gateway)?;
    record(os, applied, |a| (a.gateway_route, a.gateway_via) = (Some(config.gateway), Some(via)));
    os.up(config.ip, config.peer, config.mtu, packets)?;
    applied.lock().unwrap().interface = true;
    let routes = tunnel_routes(config);
    for route in &routes {
        os.add_route(*route)?;
    }
    let left_out = if vpn_dns { add_dns_routes(os, config, &routes) } else { None };
    if !config.dns_servers.is_empty() {
        // Em full tunnel o DNS do sistema também sai pelo túnel, e o gateway pode bloquear DNS
        // externo: o da VPN resolve todos os nomes. Restringir aos sufixos só vale em split tunnel.
        // Marcado antes de entrar: o Helper pode morrer no meio, e tirar um DNS que não entrou não faz mal.
        record(os, applied, |a| a.dns = true);
        if let Err(e) = os.set_dns(&config.dns_servers, &config.dns_suffixes, is_full_tunnel(config)) {
            record(os, applied, |a| a.dns = false);
            return Ok(Some(without_dns(config, e)));
        }
    } else if let Some(e) = left_out {
        return Ok(Some(without_dns(config, e)));
    }
    Ok(left_out)
}

/// Tira o DNS da config, para o estado não anunciar o que não foi aplicado, e devolve o aviso.
fn without_dns(config: &mut TunnelConfig, reason: String) -> String {
    config.dns_servers.clear();
    config.dns_suffixes.clear();
    format!("DNS setup failed, tunnel stays up without DNS: {}", reason)
}

/// Dá um /32 pelo túnel a cada servidor DNS que as `routes` já levam: se o endereço dele existe também na rede local, a
/// rota dela é mais específica que as do túnel, e a pergunta sairia por ela. O gateway fica de fora, porque o /32 dele é
/// o da interface física. Tira da config o servidor cuja rota o sistema recusa e devolve o aviso.
fn add_dns_routes(os: &dyn Os, config: &mut TunnelConfig, routes: &[Route]) -> Option<String> {
    let mut left_out = Vec::new();
    config.dns_servers.retain(|&server| {
        let address = u64::from(u32::from(server));
        let in_tunnel = routes.iter().filter_map(Route::range).any(|(start, end)| (start..end).contains(&address));
        if !in_tunnel || config.gateway == server {
            return true;
        }
        let added = os.add_dns_route(server);
        if let Err(e) = &added {
            left_out.push(format!("VPN DNS server {} left out, it is not reachable through the tunnel: {}", server, e));
        }
        added.is_ok()
    });
    (!left_out.is_empty()).then(|| left_out.join("; "))
}

/// Tira de `config.routes` a rota anunciada que é exatamente o /32 do gateway: ela colidiria com o
/// /32 pela interface física. Devolve as rotas tiradas, para o chamador registrar no log.
pub fn drop_gateway_routes(config: &mut TunnelConfig) -> Vec<Route> {
    let IpAddr::V4(gateway) = config.gateway else { return Vec::new() };
    let (ignored, kept) = config.routes.iter().partition(|r| r.addr == gateway && r.mask == Ipv4Addr::BROADCAST);
    config.routes = kept;
    ignored
}

/// Rotas pelo túnel. Uma default (máscara 0) vinda do gateway vira as duas metades,
/// como no full tunnel: a rota default do sistema nunca é tocada.
fn tunnel_routes(config: &TunnelConfig) -> Vec<Route> {
    if config.full_tunnel {
        return FULL_TUNNEL.to_vec();
    }
    config
        .routes
        .iter()
        .flat_map(|r| if r.mask.is_unspecified() { FULL_TUNNEL.to_vec() } else { vec![*r] })
        .collect()
}

/// A sessão leva todo o tráfego IPv4 da máquina: a união das rotas pelo túnel cobre o espaço de
/// endereços inteiro, venha do full tunnel, de uma default do gateway ou de várias redes que,
/// somadas, cobrem tudo.
pub fn is_full_tunnel(config: &TunnelConfig) -> bool {
    let mut ranges: Vec<(u64, u64)> = tunnel_routes(config).iter().filter_map(Route::range).collect();
    ranges.sort_unstable();
    let mut covered = 0u64;
    for (start, end) in ranges {
        if start > covered {
            return false;
        }
        covered = covered.max(end);
    }
    covered == 1 << 32
}

/// As rotas pelo túnel, para o log: as primeiras e quantas faltam (o gateway pode mandar milhares).
pub fn describe_routes(config: &TunnelConfig) -> String {
    const SHOWN: usize = 20;
    let routes = tunnel_routes(config);
    if routes.is_empty() {
        return "none".into();
    }
    let mut text = routes.iter().take(SHOWN).map(Route::to_string).collect::<Vec<_>>().join(", ");
    if routes.len() > SHOWN {
        text.push_str(&format!(" and {} more", routes.len() - SHOWN));
    }
    text
}

pub fn teardown(os: &dyn Os, applied: &Mutex<Applied>) {
    let applied = std::mem::take(&mut *applied.lock().unwrap());
    if applied.dns {
        os.remove_dns();
    }
    if applied.interface {
        os.down();
    }
    match (applied.gateway_route, applied.gateway_via) {
        (Some(gateway), Some(via)) => os.remove_gateway_route(gateway, via),
        (Some(gateway), None) => log::warn!("host route to {} left in place: its next hop was not recorded", gateway),
        _ => {}
    }
    remove_state(&os.state_file());
}

/// Há /32 do gateway aplicado, logo uma troca de rede precisa refazê-lo.
pub fn has_gateway_route(applied: &Mutex<Applied>) -> bool {
    applied.lock().unwrap().gateway_route.is_some()
}

/// Depois de uma troca de rede: leva o /32 do `gateway` da sessão para o default atual. Se falhar
/// (na troca de Wi-Fi a default some antes da nova chegar), o registro fica como estava e o próximo
/// evento tenta de novo; até lá a detecção de túnel morto decide.
// shortcut: só IPv4, como o resto da camada de rede; evoluir junto com o suporte a gateway IPv6.
pub fn rehome_gateway_route(os: &dyn Os, gateway: IpAddr, applied: &Mutex<Applied>) -> Result<(), String> {
    let via = os.move_gateway_route(gateway)?;
    record(os, applied, |a| (a.gateway_route, a.gateway_via) = (Some(gateway), Some(via)));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::fake_os::{Failure, FakeOs, OsCall};

    fn cidr(text: &str) -> Route {
        Route::parse_cidr(text).unwrap()
    }

    fn config_with(routes: &[&str], full_tunnel: bool) -> TunnelConfig {
        TunnelConfig {
            gateway: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            ip: Ipv4Addr::new(10, 100, 0, 2),
            peer: Ipv4Addr::new(169, 254, 2, 1),
            dns_servers: vec![],
            dns_suffixes: vec![],
            routes: routes.iter().map(|r| cidr(r)).collect(),
            full_tunnel,
            mtu: 1354,
            expires_at: None,
        }
    }

    /// O pânico faz as vezes da morte do Helper no meio do `set_dns`: o próximo precisa saber que há DNS a desfazer.
    #[test]
    fn dns_is_in_the_state_file_before_it_is_applied() {
        let os = FakeOs::failing_set_dns(Failure::Panic);
        let mut config = config_with(&[], true);
        config.dns_servers = vec![Ipv4Addr::new(10, 1, 0, 53)];
        let (_gateway, rx) = mpsc::channel(1);
        let packets = Packets { tx: mpsc::channel(1).0, rx };
        let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| apply(&os, &mut config, true, packets, &Mutex::default())));
        assert!(died.is_err());
        assert_eq!(os.saved_state().unwrap()["dns"], true);
    }

    /// Aplica a config com estes servidores DNS, da VPN ou do fallback. Devolve as rotas pelo túnel, os servidores que
    /// ficaram e o aviso.
    fn apply_dns(os: &FakeOs, mut config: TunnelConfig, servers: &[&str], from_vpn: bool) -> (Vec<String>, Vec<String>, Option<String>) {
        config.dns_servers = servers.iter().map(|s| s.parse().unwrap()).collect();
        let (_gateway, rx) = mpsc::channel(1);
        let warning = apply(os, &mut config, from_vpn, Packets { tx: mpsc::channel(1).0, rx }, &Mutex::default()).unwrap();
        let routes = os.calls().iter().filter_map(|c| if let OsCall::AddRoute(r) = c { Some(r.to_string()) } else { None }).collect();
        let set = os.calls().into_iter().find_map(|c| if let OsCall::SetDns { servers, .. } = c { Some(servers) } else { None });
        assert_eq!(set.unwrap_or_default(), config.dns_servers);
        (routes, config.dns_servers.iter().map(Ipv4Addr::to_string).collect(), warning)
    }

    #[test]
    fn vpn_dns_servers_inside_the_tunnel_get_their_own_route() {
        // Em full tunnel, todos.
        let (routes, servers, _) = apply_dns(&FakeOs::default(), config_with(&[], true), &["192.168.1.53", "10.1.0.53"], true);
        assert_eq!(routes, ["0.0.0.0/1", "128.0.0.0/1", "192.168.1.53/32", "10.1.0.53/32"]);
        assert_eq!(servers, ["192.168.1.53", "10.1.0.53"]);
        // Em split, só o que as Redes pela VPN já levam: um DNS público segue por fora.
        let (routes, servers, _) = apply_dns(&FakeOs::default(), config_with(&["10.0.0.0/8"], false), &["10.1.0.53", "198.51.100.53"], true);
        assert_eq!(routes, ["10.0.0.0/8", "10.1.0.53/32"]);
        assert_eq!(servers, ["10.1.0.53", "198.51.100.53"]);
    }

    #[test]
    fn the_gateway_and_the_system_dns_servers_stay_out_of_the_tunnel() {
        let (routes, servers, _) = apply_dns(&FakeOs::default(), config_with(&[], true), &["203.0.113.5", "10.1.0.53"], true);
        assert_eq!(routes, ["0.0.0.0/1", "128.0.0.0/1", "10.1.0.53/32"]);
        assert_eq!(servers, ["203.0.113.5", "10.1.0.53"]);
        let (routes, servers, _) = apply_dns(&FakeOs::default(), config_with(&[], true), &["192.168.1.1", "8.8.8.8"], false);
        assert_eq!(routes, ["0.0.0.0/1", "128.0.0.0/1"]);
        assert_eq!(servers, ["192.168.1.1", "8.8.8.8"]);
    }

    /// Perguntar a ele levaria os nomes da VPN para a rede local.
    #[test]
    fn a_vpn_dns_server_that_the_tunnel_cannot_reach_is_left_out() {
        let refusing = || FakeOs::refusing_dns_route(Ipv4Addr::new(192, 168, 1, 1));
        let (_, servers, warning) = apply_dns(&refusing(), config_with(&[], true), &["192.168.1.1", "10.1.0.53"], true);
        assert_eq!(servers, ["10.1.0.53"]);
        let warning = warning.unwrap();
        assert!(warning.contains("VPN DNS server 192.168.1.1 left out") && !warning.contains("DNS setup failed"), "{warning}");
        // Ser uma das redes pela VPN não basta: o `add_route` do macOS não acusa a recusa.
        let (_, servers, _) = apply_dns(&refusing(), config_with(&["192.168.1.1/32"], false), &["192.168.1.1"], true);
        assert!(servers.is_empty());
        let (_, servers, warning) = apply_dns(&refusing(), config_with(&[], true), &["192.168.1.1"], true);
        assert!(servers.is_empty());
        assert!(warning.unwrap().contains("DNS setup failed"));
    }

    #[test]
    fn cidr_is_read_with_the_host_bits_cleared() {
        assert_eq!(cidr("10.1.2.3/8"), Route { addr: Ipv4Addr::new(10, 0, 0, 0), mask: Ipv4Addr::new(255, 0, 0, 0) });
        assert_eq!(cidr("172.16.0.0/12").mask, Ipv4Addr::new(255, 240, 0, 0));
        assert_eq!(cidr("192.0.2.7"), Route { addr: Ipv4Addr::new(192, 0, 2, 7), mask: Ipv4Addr::BROADCAST });
        assert_eq!(cidr("10.0.0.0/8").to_string(), "10.0.0.0/8");
    }

    #[test]
    fn invalid_or_default_cidr_is_refused() {
        for bad in ["", "0.0.0.0/0", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/+8", "10.0.0/8", "corp.example/8", "::1/128", "10.0.0.0/8 x"] {
            let err = Route::parse_cidr(bad).unwrap_err();
            assert!(err.contains("Invalid tunnel route"), "{bad}: {err}");
        }
    }

    #[test]
    fn tunnel_routes_drop_duplicates_and_have_a_limit() {
        let routes = parse_tunnel_routes(&[" 10.0.0.0/8".into(), "10.9.9.9/8".into(), "172.16.0.0/12".into()]).unwrap();
        assert_eq!(routes, [cidr("10.0.0.0/8"), cidr("172.16.0.0/12")]);
        let mut many: Vec<String> = (0..=MAX_TUNNEL_ROUTES).map(|i| format!("10.{}.{}.0/24", i / 256, i % 256)).collect();
        assert!(parse_tunnel_routes(&many).unwrap_err().contains("Too many tunnel routes"));
        // As repetidas não contam para o limite.
        many.pop();
        many.push("10.0.0.0/24".into());
        assert_eq!(parse_tunnel_routes(&many).unwrap().len(), MAX_TUNNEL_ROUTES);
    }

    #[test]
    fn full_tunnel_is_any_set_of_routes_that_covers_everything() {
        assert!(is_full_tunnel(&config_with(&[], true)));
        assert!(is_full_tunnel(&config_with(&["10.0.0.0/8", "0.0.0.0/1", "128.0.0.0/1"], false)));
        // Uma default no split vira as duas metades.
        let mut default_in_split = config_with(&["10.0.0.0/8"], false);
        default_in_split.routes.push(Route { addr: Ipv4Addr::UNSPECIFIED, mask: Ipv4Addr::UNSPECIFIED });
        assert!(is_full_tunnel(&default_in_split));
        assert!(!is_full_tunnel(&config_with(&["10.0.0.0/8", "172.16.0.0/12"], false)));
        assert!(!is_full_tunnel(&config_with(&["0.0.0.0/1"], false)));
        assert!(!is_full_tunnel(&config_with(&[], false)));
        // Fragmentado em redes menores, também cobre tudo.
        assert!(is_full_tunnel(&config_with(&["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/3", "224.0.0.0/3"], false)));
        assert!(!is_full_tunnel(&config_with(&["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/3"], false)));
        assert!(is_full_tunnel(&config_with(&["128.0.0.0/2", "0.0.0.0/1", "192.0.0.0/2", "10.0.0.0/8"], false)));
    }

    #[test]
    fn routes_are_described_up_to_a_limit() {
        assert_eq!(describe_routes(&config_with(&["10.0.0.0/8", "172.16.0.0/12"], false)), "10.0.0.0/8, 172.16.0.0/12");
        assert_eq!(describe_routes(&config_with(&[], true)), "0.0.0.0/1, 128.0.0.0/1");
        assert_eq!(describe_routes(&config_with(&[], false)), "none");
        let many: Vec<String> = (0..25).map(|i| format!("10.{i}.0.0/16")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(describe_routes(&config_with(&refs, false)).ends_with("10.19.0.0/16 and 5 more"));
    }
}
