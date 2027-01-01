//! A configuração da Sessão: o que o gateway manda no `PUSH_REPLY`, somado ao que o arquivo define.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use super::data;
use crate::net::Route;
use crate::profile::OpenVpn;
use crate::validation::is_valid_hostname;
use crate::LogFn;

const DEFAULT_MTU: u32 = 1500;
/// O pacote cifrado cabe num segmento de uma rede física de 1500: saem o IP, o TCP com as opções e o
/// tamanho que o protocolo põe antes de cada pacote.
const MAX_MTU: u32 = 1500 - 20 - 32 - 2 - data::OVERHEAD as u32;
/// O menor que o IPv4 garante.
const MIN_MTU: u32 = 576;

/// O que vale nesta Sessão.
pub struct Settings {
    pub ip: Ipv4Addr,
    /// O par do túnel ponto a ponto; na topologia `subnet`, o próprio endereço.
    pub peer: Ipv4Addr,
    /// Vazia quando `full_tunnel`.
    pub routes: Vec<Route>,
    pub full_tunnel: bool,
    pub dns_servers: Vec<Ipv4Addr>,
    pub dns_suffixes: Vec<String>,
    pub mtu: u16,
    /// Em segundos; None desliga.
    pub ping: Option<u32>,
    pub ping_restart: Option<u32>,
    pub peer_id: Option<u32>,
    /// A cifra que o gateway escolheu; None se ele não negocia.
    pub cipher: Option<String>,
    /// As chaves saem do exportador do TLS, e não da PRF.
    pub exporter: bool,
}

impl Settings {
    /// `options`: as opções do gateway, de todas as partes. As do arquivo somam; com o `route-nopull`, as
    /// rotas e o DNS são só os dele.
    pub fn new(options: &[String], file: &OpenVpn, log: &LogFn) -> Result<Self, String> {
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
        let mut settings = Self {
            ip,
            peer,
            // A rede do túnel, ou o par: no Windows a interface não dá rota a nenhum dos dois.
            routes: vec![own],
            full_tunnel: file.redirect_gateway,
            dns_servers: Vec::new(),
            dns_suffixes: Vec::new(),
            mtu: number("tun-mtu").or(file.tun_mtu).unwrap_or(DEFAULT_MTU).clamp(MIN_MTU, MAX_MTU) as u16,
            ping: number("ping").or(file.ping).filter(|s| *s > 0),
            ping_restart: number("ping-restart").or(file.ping_restart).filter(|s| *s > 0),
            peer_id: number("peer-id"),
            cipher: pushed("cipher").and_then(|c| c.first()).map(|c| c.to_ascii_uppercase()),
            exporter: ["key-derivation", "protocol-flags"].iter().any(|name| pushed(name).is_some_and(|v| v.contains(&"tls-ekm"))),
        };
        // Por onde a rota sai: sem gateway, pelo túnel; com ele, só se for o do túnel.
        let through_tunnel = |gateway: Option<&&str>| match gateway {
            None | Some(&("default" | "vpn_gateway")) => true,
            Some(gateway) => gateway.parse().is_ok_and(|g: Ipv4Addr| {
                Some(g) == address("route-gateway", 0) || network(g, own.mask) == Some(own)
            }),
        };
        // Uma linha no log por motivo, com tudo o que ele deixou de fora.
        let mut ignored: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        let mut ignore = |what, option: &[&str]| ignored.entry(what).or_default().push(option.join(" "));
        for option in &options {
            match option.as_slice() {
                ["ifconfig" | "topology" | "route-gateway" | "tun-mtu" | "ping" | "ping-restart" | "peer-id" | "cipher", ..] => {}
                ["key-derivation" | "protocol-flags", ..] => {}
                ["compress" | "comp-lzo", ..] => return Err("The gateway asked for compression, which is not supported yet".into()),
                ["route" | "route-ipv6" | "redirect-gateway" | "dhcp-option", ..] if file.route_nopull => {
                    ignore("routes and DNS, because the .ovpn file has route-nopull", option);
                }
                ["route", addr, rest @ ..] => {
                    let mask = rest.first().filter(|m| **m != "default").map_or(Some(Ipv4Addr::BROADCAST), |m| m.parse().ok());
                    let route = addr.parse().ok().zip(mask).and_then(|(addr, mask)| network(addr, mask));
                    match route.filter(|_| through_tunnel(rest.get(1))) {
                        Some(route) => settings.add_route(route),
                        None => ignore("routes that do not go through the VPN", option),
                    }
                }
                ["route-ipv6" | "ifconfig-ipv6", ..] => ignore("IPv6, which is not supported", option),
                ["redirect-gateway", flags @ ..] => settings.full_tunnel |= !flags.contains(&"!ipv4"),
                ["dhcp-option", "DNS", server] => match server.parse() {
                    Ok(server) => settings.add_server(server),
                    Err(_) => ignore("DNS servers that are not IPv4 addresses", option),
                },
                ["dhcp-option", "DOMAIN" | "DOMAIN-SEARCH" | "ADAPTER_DOMAIN_SUFFIX", domain] => match domain.trim_matches('.') {
                    domain if is_valid_hostname(domain) => settings.add_suffix(domain),
                    _ => ignore("invalid DNS domains", option),
                },
                // Só o nome: o valor pode ser segredo, como o do `auth-token`.
                [name, ..] => ignore("options with no use here", &[name]),
                [] => {}
            }
        }
        for (what, options) in ignored {
            log(format!("ignoring from the gateway {}: {}", what, options.join("; ")));
        }
        for route in &file.routes {
            match route.as_str() {
                "0.0.0.0/0" => settings.full_tunnel = true,
                route => settings.add_route(Route::parse_cidr(route)?),
            }
        }
        file.dns_servers.iter().for_each(|s| settings.add_server(*s));
        file.dns_domains.iter().for_each(|d| settings.add_suffix(d));
        // Uma rota para tudo, sem o `redirect-gateway`, é Full tunnel do mesmo jeito.
        if settings.full_tunnel || settings.routes.iter().any(|r| r.mask == Ipv4Addr::UNSPECIFIED) {
            settings.full_tunnel = true;
            settings.routes.clear();
        }
        Ok(settings)
    }

    fn add_route(&mut self, route: Route) {
        if !self.routes.contains(&route) {
            self.routes.push(route);
        }
    }

    fn add_server(&mut self, server: Ipv4Addr) {
        if !self.dns_servers.contains(&server) {
            self.dns_servers.push(server);
        }
    }

    fn add_suffix(&mut self, suffix: &str) {
        if !self.dns_suffixes.iter().any(|s| s == suffix) {
            self.dns_suffixes.push(suffix.into());
        }
    }
}

/// A rede de um endereço; None se a máscara não é contígua.
fn network(addr: Ipv4Addr, mask: Ipv4Addr) -> Option<Route> {
    let bits = u32::from(mask);
    (bits.leading_ones() + bits.trailing_zeros() == 32).then(|| Route { addr: Ipv4Addr::from(u32::from(addr) & bits), mask })
}
