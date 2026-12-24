//! O DNS do Windows, pela lista de adaptadores da IP Helper API.

use std::net::Ipv4Addr;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

/// Os servidores do adaptador que leva o tráfego da máquina, na ordem dele: o de menor métrica entre os que têm
/// gateway e DNS. Vazio se não deu para ler.
pub fn nameservers() -> Vec<String> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    // Em u64, pelo alinhamento da lista. A lista pode crescer entre as chamadas, e o Windows diz o tamanho que falta.
    let mut buffer = vec![0u64; 2048];
    loop {
        let mut size = size_of_val(&buffer[..]) as u32;
        // SAFETY: `size` é o tamanho do buffer em bytes.
        match unsafe { GetAdaptersAddresses(AF_INET.into(), flags, ptr::null(), buffer.as_mut_ptr().cast(), &mut size) } {
            ERROR_SUCCESS => break,
            ERROR_BUFFER_OVERFLOW => buffer.resize(size as usize / size_of::<u64>() + 1, 0),
            _ => return Vec::new(),
        }
    }
    // SAFETY: em sucesso o buffer guarda a lista encadeada, com os endereços dentro dele; pedidos só os de IPv4.
    unsafe {
        let adapters = list(buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(), |a| a.Next);
        adapters
            .filter(|a| a.OperStatus == IfOperStatusUp && !a.FirstDnsServerAddress.is_null())
            // Sem gateway só o de uma conexão ponto a ponto: fica para o fim, se nenhum outro servir.
            .min_by_key(|a| (a.FirstGatewayAddress.is_null(), a.Ipv4Metric))
            .into_iter()
            .flat_map(|a| list(a.FirstDnsServerAddress.cast_const(), |s| s.Next))
            .filter(|s| (*s.Address.lpSockaddr).sa_family == AF_INET)
            .map(|s| Ipv4Addr::from((*s.Address.lpSockaddr.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr.to_ne_bytes()).to_string())
            .collect()
    }
}

/// Os itens de uma lista encadeada do Windows.
///
/// # Safety
/// `first` e cada `next` são nulos ou apontam para um item que vive tanto quanto o iterador.
unsafe fn list<'a, T: 'a>(first: *const T, next: impl Fn(&T) -> *mut T) -> impl Iterator<Item = &'a T> {
    std::iter::successors(first.as_ref(), move |item| next(item).as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_servers_of_the_adapter_in_use_are_read() {
        let command = "(Get-NetIPConfiguration | Where-Object IPv4DefaultGateway).DNSServer.ServerAddresses";
        let shown = std::process::Command::new("powershell").args(["-NoProfile", "-Command", command]).output().unwrap().stdout;
        let shown = String::from_utf8_lossy(&shown);
        let servers = nameservers();
        assert!(!servers.is_empty(), "the system shows {shown}");
        for server in servers {
            assert!(shown.lines().any(|l| l.trim() == server), "{server} not in {shown}");
        }
    }
}
