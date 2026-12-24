//! Camada de SO real no Windows: adaptador do Wintun, endereço, MTU e rotas pela IP Helper API, e o DNS (`dns`).

use std::fs::{self, File};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Mutex};

use tokio::runtime::Handle;
use tokio::task::{block_in_place, JoinHandle};
use windows_sys::core::{w, GUID, PCWSTR};
use windows_sys::Win32::Foundation::{LocalFree, ERROR_DIRECTORY, ERROR_INVALID_OWNER, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS, HANDLE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry,
    InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry, IP_ADDRESS_PREFIX, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
    MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET};
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, IsWellKnownSid, SetFileSecurityW, TokenOwner, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID, TOKEN_OWNER,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

use super::{ipv4, Os, Packets, Route};
use crate::server::system::Permission;
use wintun::Adapter;

mod dns;
mod wintun;
#[cfg(test)]
mod real_network;

const ADAPTER_NAME: PCWSTR = w!("VPN Connect");
const ADAPTER_GUID: GUID = GUID::from_u128(0x6c2e93ff_7973_4e18_9c5a_196cea0581d2);
/// A rota default do sistema. O túnel nunca tem uma: em full tunnel, ele leva as duas metades.
pub const DEFAULT: Route = Route { addr: Ipv4Addr::UNSPECIFIED, mask: Ipv4Addr::UNSPECIFIED };

/// Túnel ativo: o adaptador e a task que o liga ao canal de pacotes.
struct Tunnel {
    adapter: Arc<Adapter>,
    bridge: JoinHandle<()>,
}

#[derive(Default)]
pub struct SystemOs {
    tunnel: Mutex<Option<Tunnel>>,
    /// O /32 do gateway que este processo criou, para o `move_gateway_route` tirá-lo depois do novo.
    gateway_route: Mutex<Option<MIB_IPFORWARD_ROW2>>,
}

impl SystemOs {
    /// O LUID do adaptador do túnel, se ele está de pé.
    fn tunnel_luid(&self) -> Option<u64> {
        self.tunnel.lock().unwrap().as_ref().map(|t| t.adapter.luid())
    }
}

// Criar e remover o adaptador leva de décimos a alguns segundos, e o DNS fala com um serviço: rodam em
// `block_in_place`, para não prender a worker thread do runtime. As chamadas da IP Helper API voltam na hora.
impl Os for SystemOs {
    // O túnel é uma interface sem vizinhos, e as rotas saem por ela sem next-hop: o `peer` não é usado.
    fn up(&self, ip: Ipv4Addr, _peer: Ipv4Addr, mtu: u16, packets: Packets) -> Result<(), String> {
        // Em erro o adaptador some no `Drop`.
        let adapter = block_in_place(|| {
            let adapter = Adapter::create(ADAPTER_NAME, ADAPTER_NAME, &ADAPTER_GUID)?;
            configure(adapter.luid(), ip, mtu).map(|()| Arc::new(adapter))
        })?;
        let bridge = tokio::spawn(bridge_packets(adapter.clone(), packets));
        *self.tunnel.lock().unwrap() = Some(Tunnel { adapter, bridge });
        log::info!("tunnel adapter created");
        Ok(())
    }

    fn add_route(&self, route: Route) -> Result<(), String> {
        let luid = self.tunnel_luid().ok_or("add_route: tunnel interface is not up")?;
        match create_route(&route_row(luid, route, Ipv4Addr::UNSPECIFIED)?) {
            // Só este adaptador é nosso: a rota já é a que se quer, repetida pelo gateway ou posta pelo
            // Windows com o endereço (o /32 dele, multicast e broadcast).
            Err(e) if is(&e, ERROR_OBJECT_ALREADY_EXISTS) => Ok(()),
            r => r.map_err(|e| format!("route {} not added: {}", route, e)),
        }
    }

    fn add_dns_route(&self, server: Ipv4Addr) -> Result<(), String> {
        self.add_route(host(server))
    }

    fn add_gateway_route(&self, gateway: IpAddr) -> Result<IpAddr, String> {
        let gateway = ipv4(gateway)?;
        let (luid, via) = default_route(self.tunnel_luid())?;
        let row = route_row(luid, host(gateway), via)?;
        create_route(&row).map_err(|e| {
            // Resíduo de uma sessão anterior é limpo pela recuperação de crash, não aqui: o /32 pode ser de
            // outro software.
            if is(&e, ERROR_OBJECT_ALREADY_EXISTS) {
                format!("a host route to the VPN gateway {} already exists: {}", gateway, e)
            } else {
                format!("host route to the VPN gateway {} not added: {}", gateway, e)
            }
        })?;
        *self.gateway_route.lock().unwrap() = Some(row);
        Ok(IpAddr::V4(via))
    }

    fn move_gateway_route(&self, gateway: IpAddr) -> Result<IpAddr, String> {
        let gateway = ipv4(gateway)?;
        let (luid, via) = default_route(self.tunnel_luid())?;
        let row = route_row(luid, host(gateway), via)?;
        match create_route(&row) {
            Err(e) if !is(&e, ERROR_OBJECT_ALREADY_EXISTS) => return Err(format!("host route to the VPN gateway {} not moved: {}", gateway, e)),
            _ => {}
        }
        // O Windows aceita os dois /32 ao mesmo tempo: o antigo só sai com o novo no lugar.
        if let Some(old) = self.gateway_route.lock().unwrap().replace(row) {
            if (luid_of(&old), next_hop(&old)) != (luid, via) {
                // Falha também quando a interface antiga caiu e já levou a rota.
                if let Err(e) = delete_route(&old) {
                    log::warn!("previous host route to {} not removed: {}", gateway, e);
                }
            }
        }
        Ok(IpAddr::V4(via))
    }

    fn set_dns(&self, servers: &[Ipv4Addr], suffixes: &[String], global: bool) -> Result<(), String> {
        block_in_place(|| dns::set(&ADAPTER_GUID, servers, suffixes, global))
    }

    fn remove_dns(&self) {
        block_in_place(|| dns::remove(&ADAPTER_GUID))
    }

    fn remove_gateway_route(&self, gateway: IpAddr, via: IpAddr) {
        let (Ok(gateway), Ok(via)) = (ipv4(gateway), ipv4(via)) else { return };
        self.gateway_route.lock().unwrap().take();
        let ours = match routes() {
            Ok(all) => all.into_iter().filter(|r| is_route(r, host(gateway)) && next_hop(r) == via).collect::<Vec<_>>(),
            Err(e) => return log::warn!("{}", e),
        };
        if ours.is_empty() {
            log::warn!("host route to {} via {} is gone or changed owner, left in place", gateway, via);
        }
        for row in &ours {
            if let Err(e) = delete_route(row) {
                log::warn!("host route to {} via {} not removed: {}", gateway, via, e);
            }
        }
    }

    fn down(&self) {
        if let Some(Tunnel { adapter, bridge }) = self.tunnel.lock().unwrap().take() {
            bridge.abort();
            block_in_place(|| {
                // Com a task encerrada, este é o último dono do adaptador: ele some antes de o `down` voltar.
                let _ = Handle::current().block_on(bridge);
                drop(adapter);
            });
            log::info!("tunnel adapter removed");
        }
    }

    fn state_file(&self) -> PathBuf {
        let data = std::env::var_os("ProgramData").map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
        data.join("VPN Connect").join("session-state.json")
    }
}

/// Liga o adaptador ao canal de pacotes até um dos lados fechar.
async fn bridge_packets(adapter: Arc<Adapter>, Packets { tx, mut rx }: Packets) {
    let from_system = async {
        loop {
            match adapter.receive() {
                // O Windows manda também IPv6, que não vai para o túnel.
                Ok(Some(packet)) if packet.first().is_some_and(|b| b >> 4 == 4) => {
                    if tx.send(packet).await.is_err() {
                        return;
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) => adapter.readable().await,
                Err(e) => return log::warn!("tunnel adapter read: {}", e),
            }
        }
    };
    let to_system = async {
        while let Some(packet) = rx.recv().await {
            if let Err(e) = adapter.send(&packet) {
                return log::warn!("tunnel adapter write: {}", e);
            }
        }
    };
    tokio::select! {
        _ = from_system => {}
        _ = to_system => {}
    }
}

/// Põe o endereço e o MTU no adaptador do túnel.
fn configure(luid: u64, ip: Ipv4Addr, mtu: u16) -> Result<(), String> {
    let mut interface = interface(luid).map_err(|e| format!("tunnel adapter settings not read: {}", e))?;
    interface.NlMtu = mtu.into();
    // A menor métrica: uma rede pela VPN ganha da rota igual de outra interface.
    interface.UseAutomaticMetric = false;
    interface.Metric = 0;
    // Sem vizinhos, não há endereço repetido a procurar, e o endereço vale na hora.
    interface.DadTransmits = 0;
    // O IPv4 exige zero ao gravar.
    interface.SitePrefixLength = 0;
    let mut address = MIB_UNICASTIPADDRESS_ROW::default();
    // SAFETY: linhas inicializadas, válidas durante as chamadas.
    unsafe {
        check(SetIpInterfaceEntry(&mut interface)).map_err(|e| format!("tunnel adapter MTU {} not set: {}", mtu, e))?;
        InitializeUnicastIpAddressEntry(&mut address);
        address.InterfaceLuid.Value = luid;
        address.Address = sockaddr(ip);
        address.OnLinkPrefixLength = 32;
        address.DadState = IpDadStatePreferred;
        check(CreateUnicastIpAddressEntry(&address)).map_err(|e| format!("tunnel address {} not set: {}", ip, e))
    }
}

/// A interface e o next-hop da rota default em uso, sem contar o túnel.
// shortcut: recusa quando a default não tem gateway IP (só de interface, ou saindo por outra VPN);
// evoluir se aparecer caso real.
fn default_route(tunnel: Option<u64>) -> Result<(u64, Ipv4Addr), String> {
    routes()?
        .into_iter()
        .filter(|r| is_route(r, DEFAULT) && Some(luid_of(r)) != tunnel)
        // A métrica que o Windows compara soma a da rota e a da interface.
        .filter_map(|r| interface(luid_of(&r)).ok().filter(|i| i.Connected).map(|i| (r.Metric.saturating_add(i.Metric), r)))
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, r)| (luid_of(&r), next_hop(&r)))
        .filter(|(_, via)| !via.is_unspecified())
        .ok_or_else(|| "no IPv4 default gateway to reach the VPN gateway".into())
}

/// A tabela de rotas IPv4.
pub fn routes() -> Result<Vec<MIB_IPFORWARD_ROW2>, String> {
    let mut table = ptr::null_mut();
    // SAFETY: em sucesso `table` aponta para `NumEntries` linhas, copiadas antes de a memória ser devolvida.
    unsafe {
        check(GetIpForwardTable2(AF_INET, &mut table)).map_err(|e| format!("routing table not read: {}", e))?;
        let rows = std::slice::from_raw_parts((&raw const (*table).Table).cast(), (*table).NumEntries as usize).to_vec();
        FreeMibTable(table.cast());
        Ok(rows)
    }
}

/// As configurações IPv4 de uma interface.
fn interface(luid: u64) -> io::Result<MIB_IPINTERFACE_ROW> {
    let mut row = MIB_IPINTERFACE_ROW { Family: AF_INET, InterfaceLuid: NET_LUID_LH { Value: luid }, ..Default::default() };
    // SAFETY: linha com a família e a interface preenchidas, como a chamada pede.
    check(unsafe { GetIpInterfaceEntry(&mut row) }).map(|()| row)
}

/// A linha da rota pela interface `luid`; sem next-hop, `via` é 0.0.0.0.
fn route_row(luid: u64, route: Route, via: Ipv4Addr) -> Result<MIB_IPFORWARD_ROW2, String> {
    let prefix = prefix_len(route).ok_or_else(|| format!("route {} has an invalid netmask", route))?;
    let mut row = MIB_IPFORWARD_ROW2::default();
    // SAFETY: a chamada só preenche a linha com os valores padrão.
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid.Value = luid;
    // O Windows recusa bits de host no destino, e o gateway pode mandá-los.
    let network = Ipv4Addr::from(u32::from(route.addr) & u32::from(route.mask));
    row.DestinationPrefix = IP_ADDRESS_PREFIX { Prefix: sockaddr(network), PrefixLength: prefix };
    row.NextHop = sockaddr(via);
    row.Metric = 0;
    Ok(row)
}

/// O tamanho do prefixo; None com máscara não contígua, que o Windows não aceita.
fn prefix_len(route: Route) -> Option<u8> {
    route.range().map(|_| u32::from(route.mask).leading_ones() as u8)
}

fn host(ip: Ipv4Addr) -> Route {
    Route { addr: ip, mask: Ipv4Addr::BROADCAST }
}

pub fn is_route(row: &MIB_IPFORWARD_ROW2, route: Route) -> bool {
    ip_of(&row.DestinationPrefix.Prefix) == route.addr && Some(row.DestinationPrefix.PrefixLength) == prefix_len(route)
}

fn next_hop(row: &MIB_IPFORWARD_ROW2) -> Ipv4Addr {
    ip_of(&row.NextHop)
}

pub fn luid_of(row: &MIB_IPFORWARD_ROW2) -> u64 {
    // SAFETY: toda combinação de bits do LUID é um u64 válido.
    unsafe { row.InterfaceLuid.Value }
}

fn create_route(row: &MIB_IPFORWARD_ROW2) -> io::Result<()> {
    // SAFETY: linha feita por `route_row`.
    check(unsafe { CreateIpForwardEntry2(row) })
}

fn delete_route(row: &MIB_IPFORWARD_ROW2) -> io::Result<()> {
    // SAFETY: linha feita por `route_row` ou lida da tabela.
    check(unsafe { DeleteIpForwardEntry2(row) })
}

fn sockaddr(ip: Ipv4Addr) -> SOCKADDR_INET {
    let sin_addr = IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(ip.octets()) } };
    SOCKADDR_INET { Ipv4: SOCKADDR_IN { sin_family: AF_INET, sin_addr, ..Default::default() } }
}

/// O endereço de um SOCKADDR_INET de IPv4, a única família que este módulo pede ao sistema.
fn ip_of(address: &SOCKADDR_INET) -> Ipv4Addr {
    // SAFETY: toda combinação de bits do endereço é um u32 válido.
    Ipv4Addr::from(unsafe { address.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes())
}

/// O código que a IP Helper API devolve, como erro.
fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

fn is(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == Some(code as i32)
}

/// O pseudo-handle do `GetCurrentProcessToken`, que só existe no cabeçalho do Windows. Não se fecha.
const CURRENT_PROCESS_TOKEN: HANDLE = -4isize as HANDLE;

/// O SYSTEM ou o grupo dos administradores, donos que um usuário comum não consegue dar a uma pasta. O serviço e um
/// terminal elevado criam as deles em nome do grupo, e o Windows Installer, em nome do SYSTEM.
///
/// # Safety
/// `owner` aponta para um SID válido.
unsafe fn is_privileged(owner: PSID) -> bool {
    [WinLocalSystemSid, WinBuiltinAdministratorsSid].iter().any(|&known| unsafe { IsWellKnownSid(owner, known) } != 0)
}

/// Cria o diretório com a permissão de [`Permission::private`], ou a corrige se ele já existe com outra. Recusa diretório de
/// outro dono ou que não é diretório (link incluído): qualquer usuário cria pastas no `ProgramData`, e o arquivo
/// guarda o que o sistema vai remover ao iniciar.
pub fn private_dir(dir: &Path) -> io::Result<()> {
    let private = Permission::private()?;
    let name: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: o nome e o descritor vivem até o fim das chamadas. `owner` aponta para dentro de `current`, que é
    // deste processo até o `LocalFree`.
    unsafe {
        if CreateDirectoryW(name.as_ptr(), &private.attributes()) != 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e);
        }
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(io::Error::from_raw_os_error(ERROR_DIRECTORY as i32));
        }
        let (mut owner, mut current) = (ptr::null_mut(), ptr::null_mut());
        let read = GetNamedSecurityInfoW(
            name.as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut current,
        );
        if read != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(read as i32));
        }
        // O dono do que este processo cria, que nos testes é um usuário comum. O buffer leva o TOKEN_OWNER e o SID para o
        // qual ele aponta.
        let mut token = [0usize; 16];
        let known = GetTokenInformation(CURRENT_PROCESS_TOKEN, TokenOwner, token.as_mut_ptr().cast(), size_of_val(&token) as u32, &mut 0);
        let ours = is_privileged(owner) || known != 0 && EqualSid(owner, (*token.as_ptr().cast::<TOKEN_OWNER>()).Owner) != 0;
        LocalFree(current);
        if !ours {
            return Err(io::Error::from_raw_os_error(ERROR_INVALID_OWNER as i32));
        }
        if SetFileSecurityW(name.as_ptr(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, private.descriptor()) == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Abre `path`, vazio, para escrita. É sempre um arquivo novo, com a permissão que o diretório passa: um que já
/// existia manteria a dele.
pub fn private_file(path: &Path) -> io::Result<File> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => File::create_new(path),
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;

    use super::*;
    use crate::server::system::describe_acl;

    fn route(addr: &str, mask: &str) -> Route {
        Route { addr: addr.parse().unwrap(), mask: mask.parse().unwrap() }
    }

    #[test]
    fn route_rows_carry_the_network_the_interface_and_the_next_hop() {
        let via = Ipv4Addr::new(192, 0, 2, 1);
        let row = route_row(42, route("198.51.100.7", "255.255.255.0"), via).unwrap();
        assert!(is_route(&row, route("198.51.100.0", "255.255.255.0")));
        assert_eq!((luid_of(&row), next_hop(&row), row.Metric), (42, via, 0));
        let half = route_row(42, route("128.0.0.0", "128.0.0.0"), Ipv4Addr::UNSPECIFIED).unwrap();
        assert_eq!(half.DestinationPrefix.PrefixLength, 1);
        assert!(is_route(&route_row(42, host(via), via).unwrap(), host(via)));
    }

    #[test]
    fn route_with_a_netmask_that_is_not_a_prefix_is_refused() {
        let err = route_row(42, route("198.51.100.0", "255.0.255.0"), Ipv4Addr::UNSPECIFIED).err().unwrap();
        assert!(err.contains("invalid netmask"), "{err}");
    }

    #[test]
    fn the_routing_table_is_read_without_administrator_rights() {
        let loopback = route("127.0.0.0", "255.0.0.0");
        let row = routes().unwrap().into_iter().find(|r| is_route(r, loopback)).expect("no loopback route");
        assert!(interface(luid_of(&row)).unwrap().Connected);
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ovg-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    /// A ACL de `path`, no formato de [`describe_acl`]. Lida neste processo: um PowerShell por leitura atrasaria os testes de prazo curto que rodam junto.
    fn acl(path: &Path) -> String {
        let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut current = ptr::null_mut();
        // SAFETY: o nome vive até o fim da chamada, e `current` recebe o descritor, que o `describe_acl` libera.
        let read = unsafe {
            GetNamedSecurityInfoW(
                name.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut current,
            )
        };
        assert_eq!(read, ERROR_SUCCESS);
        describe_acl(current)
    }

    const PRIVATE: &str = "D:PAI(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    /// Os itens da ACL sem a ordem nem a marca de herança automática (`AI`), que o Windows põe ou não.
    fn rules(acl: &str) -> (bool, Vec<&str>) {
        let (flags, items) = acl.split_once('(').unwrap();
        let mut items: Vec<&str> = items.split('(').collect();
        items.sort_unstable();
        (flags.contains('P'), items)
    }

    #[test]
    fn the_state_dir_and_its_files_are_only_for_the_system_and_administrators() {
        let dir = temp_dir("state-dir");
        private_dir(&dir).unwrap();
        private_file(&dir.join("state")).unwrap();
        assert_eq!(rules(&acl(&dir)), rules(PRIVATE));
        let file = acl(&dir.join("state"));
        assert_eq!(rules(&file).1, ["A;ID;FA;;;BA)", "A;ID;FA;;;OW)", "A;ID;FA;;;SY)"], "{file}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// O MSI cria a pasta como SYSTEM, e um terminal elevado, como administrador: cada um aceita a do outro.
    #[test]
    fn a_state_dir_of_the_system_or_of_the_administrators_is_trusted() {
        // Pela ordem: o SYSTEM, os administradores, os usuários e todo mundo.
        for (sid, trusted) in [(w!("S-1-5-18"), true), (w!("S-1-5-32-544"), true), (w!("S-1-5-32-545"), false), (w!("S-1-1-0"), false)] {
            let mut owner = ptr::null_mut();
            // SAFETY: `owner` recebe um SID que fica deste teste até o `LocalFree`.
            unsafe {
                assert_ne!(ConvertStringSidToSidW(sid, &mut owner), 0);
                assert_eq!(is_privileged(owner), trusted);
                LocalFree(owner);
            }
        }
    }

    #[test]
    fn an_open_dir_and_a_file_left_in_it_are_closed() {
        let dir = temp_dir("loose-dir");
        fs::create_dir(&dir).unwrap();
        let file = dir.join("state");
        fs::write(&file, "planted").unwrap();
        // Everyone (`*S-1-1-0`) com acesso total, no arquivo e no diretório.
        for path in [&dir, &file] {
            assert!(std::process::Command::new("icacls").arg(path).args(["/grant", "*S-1-1-0:F"]).output().unwrap().status.success());
        }
        private_dir(&dir).unwrap();
        private_file(&file).unwrap();
        assert_eq!(rules(&acl(&dir)), rules(PRIVATE));
        assert!(!acl(&file).contains(";WD)"), "{}", acl(&file));
        assert_eq!(fs::read(&file).unwrap(), b"");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_link_in_place_of_the_state_dir_is_refused() {
        let (target, link) = (temp_dir("link-target"), temp_dir("link"));
        fs::create_dir(&target).unwrap();
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).args([&link, &target]).output().unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let before = acl(&target);
        assert_eq!(private_dir(&link).unwrap_err().raw_os_error(), Some(ERROR_DIRECTORY as i32));
        assert_eq!(acl(&target), before);
        fs::remove_dir(&link).unwrap();
        fs::remove_dir(&target).unwrap();
    }
}
