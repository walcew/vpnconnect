//! A configuração da Sessão: o que o gateway manda no `PUSH_REPLY`, somado ao que o arquivo define.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use crate::engine::clean;
use crate::net::{Route, TunnelConfig};
use crate::profile::{Framing, OpenVpn};
use crate::validation::is_valid_hostname;
use crate::LogFn;

const DEFAULT_MTU: u32 = 1500;
/// O menor que o IPv4 garante.
const MIN_MTU: u32 = 576;
/// Opções ignoradas que uma linha do log mostra.
const MAX_LOGGED: usize = 20;
/// O `ping-restart` do protocolo para quem não diz outro, em segundos.
const DEFAULT_PING_RESTART: u32 = 120;

/// O prazo de uma chave, o `reneg-sec` do protocolo, para quem não diz outro, em segundos.
const DEFAULT_RENEG: u32 = 3600;

/// Teto dos avisos de saída pelo canal de dados.
const MAX_EXIT_NOTICES: u32 = 5;

/// O que vale nesta Sessão.
pub struct Settings {
    /// O MTU é o que foi pedido: falta ver se ele, cifrado, cabe na rede física.
    pub tunnel: TunnelConfig,
    /// Em segundos; None desliga.
    pub ping: Option<u32>,
    pub ping_restart: Option<u32>,
    /// De quanto em quanto tempo o Engine renova as chaves.
    pub reneg_sec: Option<u32>,
    pub peer_id: Option<u32>,
    /// A cifra que o gateway escolheu; None se ele não negocia.
    pub cipher: Option<String>,
    /// O enquadramento de compressão do gateway ou, se ele não diz, o do arquivo.
    pub framing: Option<Framing>,
    /// As chaves saem do exportador do TLS, e não da PRF.
    pub exporter: bool,
    /// O aviso de saída vai pelo canal de controle, e não pelo de dados.
    pub exit_by_control: bool,
    /// Por UDP, quantos avisos de saída vão pelo canal de dados, que não os confirma; 0 não avisa de jeito nenhum.
    pub exit_notices: u32,
}

impl Settings {
    /// `options`: as opções que o gateway mandou, de todas as partes. As do arquivo somam; com o
    /// `route-nopull`, as rotas e o DNS são só os dele.
    pub fn new(gateway: IpAddr, options: &[String], file: &OpenVpn, log: &LogFn) -> Result<Self, String> {
        let options: Vec<Vec<&str>> = options.iter().map(|o| o.split_whitespace().collect()).collect();
        let pushed = |name: &str| options.iter().rev().find(|o| o.first() == Some(&name)).map(|o| &o[1..]);
        let address = |name: &str, at: usize| pushed(name)?.get(at)?.parse::<Ipv4Addr>().ok();
        let number = |name: &str| pushed(name)?.first()?.parse::<u32>().ok();

        let ip = address("ifconfig", 0).ok_or("The gateway assigned no tunnel address")?;
        let second = address("ifconfig", 1).ok_or("The gateway assigned no tunnel address")?;
        // Na topologia `subnet` o segundo endereço é a máscara; nas outras, o par, que nunca começa com
        // 255. Isto vale também se a topologia está só no arquivo.
        let (peer, own) = if second.octets()[0] == 255 {
            (ip, network(ip, second).ok_or("The gateway assigned an invalid tunnel network")?)
        } else {
            (second, Route { addr: second, mask: Ipv4Addr::BROADCAST })
        };
        let mut tunnel = TunnelConfig {
            gateway,
            ip,
            peer,
            // A rede do túnel, ou o par: no Windows a interface não dá rota a nenhum dos dois.
            routes: vec![own],
            full_tunnel: file.redirect_gateway,
            dns_servers: Vec::new(),
            dns_suffixes: Vec::new(),
            mtu: number("tun-mtu").or(file.tun_mtu).unwrap_or(DEFAULT_MTU).clamp(MIN_MTU, u16::MAX.into()) as u16,
            expires_at: None,
        };
        // Por onde a rota sai: sem gateway, pelo túnel; com ele, só se for o do túnel.
        let through_tunnel = |gateway: Option<&&str>| match gateway {
            None | Some(&("default" | "vpn_gateway")) => true,
            Some(gateway) => gateway.parse().is_ok_and(|g: Ipv4Addr| {
                Some(g) == address("route-gateway", 0) || network(g, own.mask) == Some(own)
            }),
        };
        let framing = match options.iter().rev().find(|o| matches!(o.first(), Some(&("compress" | "comp-lzo")))).map(Vec::as_slice) {
            None => file.compress,
            Some(["comp-lzo", "no"]) => Some(Framing::Lzo),
            Some(["compress"] | ["compress", "stub"]) => Some(Framing::Stub),
            Some(["compress", "stub-v2"]) => Some(Framing::StubV2),
            Some(real) => return Err(format!("The gateway requires compression ({}), which is not supported", clean(&real.join(" ")))),
        };
        // Uma linha no log por motivo, com tudo o que ele deixou de fora.
        let mut ignored: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        let mut ignore = |what, option: &[&str]| ignored.entry(what).or_default().push(clean(&option.join(" ")));
        for option in &options {
            match option.as_slice() {
                ["ifconfig" | "topology" | "route-gateway" | "tun-mtu" | "ping" | "ping-restart" | "peer-id" | "cipher", ..] => {}
                ["key-derivation" | "protocol-flags" | "explicit-exit-notify" | "compress" | "comp-lzo" | "reneg-sec", ..] => {}
                // O token é da renovação de chaves (`Renewal`).
                ["auth-token" | "auth-token-user", ..] => {}
                ["route" | "route-ipv6" | "redirect-gateway" | "dhcp-option", ..] if file.route_nopull => {
                    ignore("routes and DNS, because the .ovpn file has route-nopull", option);
                }
                ["route", addr, rest @ ..] => {
                    let mask = rest.first().filter(|m| **m != "default").map_or(Some(Ipv4Addr::BROADCAST), |m| m.parse().ok());
                    let route = addr.parse().ok().zip(mask).and_then(|(addr, mask)| network(addr, mask));
                    match route.filter(|_| through_tunnel(rest.get(1))) {
                        Some(route) => add(&mut tunnel.routes, route),
                        None => ignore("routes that do not go through the VPN", option),
                    }
                }
                ["route-ipv6" | "ifconfig-ipv6", ..] => ignore("IPv6, which is not supported", option),
                ["redirect-gateway", flags @ ..] => tunnel.full_tunnel |= !flags.contains(&"!ipv4"),
                ["dhcp-option", "DNS", server] => match server.parse() {
                    Ok(server) => add(&mut tunnel.dns_servers, server),
                    Err(_) => ignore("DNS servers that are not IPv4 addresses", option),
                },
                ["dhcp-option", "DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX", domain] => match domain.trim_matches('.') {
                    domain if is_valid_hostname(domain) => add(&mut tunnel.dns_suffixes, domain.to_string()),
                    _ => ignore("invalid DNS domains", option),
                },
                // Só o nome: o valor pode ser segredo.
                [name, ..] => ignore("options with no use here", &[name]),
                [] => {}
            }
        }
        for (what, mut options) in ignored {
            // O gateway pode mandar milhares.
            let left_out = options.len().saturating_sub(MAX_LOGGED);
            if left_out > 0 {
                options.truncate(MAX_LOGGED);
                options.push(format!("and {} more", left_out));
            }
            log(format!("ignoring from the gateway {}: {}", what, options.join("; ")));
        }
        for route in &file.routes {
            add(&mut tunnel.routes, file_route(route)?);
        }
        file.dns_servers.iter().for_each(|s| add(&mut tunnel.dns_servers, *s));
        file.dns_domains.iter().for_each(|d| add(&mut tunnel.dns_suffixes, d.clone()));
        // Uma rota para tudo, sem o `redirect-gateway`, é Full tunnel do mesmo jeito.
        if tunnel.full_tunnel || tunnel.routes.iter().any(|r| r.mask == Ipv4Addr::UNSPECIFIED) {
            tunnel.full_tunnel = true;
            tunnel.routes.clear();
        }
        let has_flag = |name: &str, flag: &str| pushed(name).is_some_and(|flags| flags.contains(&flag));
        Ok(Self {
            tunnel,
            ping: number("ping").or(file.ping).filter(|s| *s > 0),
            ping_restart: number("ping-restart").or(file.ping_restart).or(Some(DEFAULT_PING_RESTART)).filter(|s| *s > 0),
            reneg_sec: number("reneg-sec").or(file.reneg_sec).or(Some(DEFAULT_RENEG)).filter(|s| *s > 0),
            peer_id: number("peer-id"),
            cipher: pushed("cipher").and_then(|c| c.first()).map(|c| c.to_ascii_uppercase()),
            framing,
            exporter: has_flag("key-derivation", "tls-ekm") || has_flag("protocol-flags", "tls-ekm"),
            exit_by_control: has_flag("protocol-flags", "cc-exit"),
            exit_notices: number("explicit-exit-notify").or(file.explicit_exit_notify).unwrap_or(1).min(MAX_EXIT_NOTICES),
        })
    }
}

/// Uma rota do arquivo, em CIDR. Ao contrário das Redes pela VPN, a /0 vale.
pub fn file_route(cidr: &str) -> Result<Route, String> {
    match cidr {
        "0.0.0.0/0" => Ok(Route { addr: Ipv4Addr::UNSPECIFIED, mask: Ipv4Addr::UNSPECIFIED }),
        cidr => Route::parse_cidr(cidr),
    }
}

fn add<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// A rede de um endereço; None se a máscara não é contígua.
fn network(addr: Ipv4Addr, mask: Ipv4Addr) -> Option<Route> {
    let bits = u32::from(mask);
    (bits.leading_ones() + bits.trailing_zeros() == 32).then(|| Route { addr: Ipv4Addr::from(u32::from(addr) & bits), mask })
}
