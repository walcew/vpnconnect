#[cfg_attr(windows, path = "dns_manager/windows.rs")]
mod system;

/// Os servidores DNS IPv4 configurados no sistema (por DHCP ou à mão), sem repetição e na ordem dele.
pub fn get_current_dns_servers() -> Vec<String> {
    let mut servers = Vec::new();
    for ip in system::nameservers() {
        let parts: Vec<&str> = ip.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) && !servers.contains(&ip) {
            servers.push(ip);
        }
    }
    log::info!("Current system DNS servers: {:?}", servers);
    servers
}
