//! Camada de SO no Windows. O túnel ainda não existe: toda tentativa de subir um falha antes de mexer na rede.

use std::fs::{self, File};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use super::{Os, Packets, Route};

const UNSUPPORTED: &str = "The VPN tunnel is not supported on Windows yet";

#[derive(Default)]
pub struct SystemOs;

impl Os for SystemOs {
    fn up(&self, _ip: Ipv4Addr, _peer: Ipv4Addr, _mtu: u16, _packets: Packets) -> Result<(), String> {
        Err(UNSUPPORTED.into())
    }

    fn add_route(&self, _route: Route) -> Result<(), String> {
        Err(UNSUPPORTED.into())
    }

    fn add_gateway_route(&self, _gateway: IpAddr) -> Result<IpAddr, String> {
        Err(UNSUPPORTED.into())
    }

    fn move_gateway_route(&self, _gateway: IpAddr) -> Result<IpAddr, String> {
        Err(UNSUPPORTED.into())
    }

    fn set_dns(&self, _servers: &[Ipv4Addr], _suffixes: &[String], _global: bool) -> Result<(), String> {
        Err(UNSUPPORTED.into())
    }

    fn remove_dns(&self) {}

    fn remove_gateway_route(&self, _gateway: IpAddr, _via: IpAddr) {}

    fn down(&self) {}

    fn state_file(&self) -> PathBuf {
        let data = std::env::var_os("ProgramData").map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
        data.join("VPN Connect").join("session-state.json")
    }
}

// shortcut: valem as permissões herdadas da pasta; restringir ao sistema e aos administradores antes de o Helper
// gravar aqui de verdade (#132).
pub fn private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)
}

pub fn private_file(path: &Path) -> std::io::Result<File> {
    File::create(path)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::session::Session;
    use crate::testing::fake_gateway::{FakeGateway, GatewayOptions, PASSWORD};
    use crate::testing::{allow_all, client, start_session};

    #[tokio::test]
    async fn connecting_ends_with_the_reason_after_the_login() {
        let gw = FakeGateway::start(GatewayOptions::default()).await;
        let (path, _session) = start_session(allow_all(), Session::new(Arc::new(SystemOs))).await;
        let mut c = client(&path).await;
        c.send(json!({"v": 2, "cmd": "connect", "profile": gw.profile(), "password": PASSWORD, "otp": null})).await;
        let state = loop {
            let frame = c.recv_skipping_logs().await;
            if frame["state"] == "disconnected" {
                break frame;
            }
        };
        assert!(state["reason"].as_str().unwrap().contains(UNSUPPORTED), "{state}");
    }
}
