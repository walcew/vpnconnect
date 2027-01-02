//! A ligação com o gateway, que entrega e leva pacotes inteiros do protocolo. Por TCP, cada um vai
//! atrás do tamanho dele, em 16 bits.

use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};

const READ_CHUNK: usize = 65536;

pub struct Link {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Link {
    pub async fn connect(host: &str, port: u16) -> Result<Self, String> {
        let unreachable = |e| format!("Cannot reach {}:{}: {}", host, port, e);
        // A camada de rede só leva IPv4 por fora do túnel: pelo IPv6 do mesmo nome, o login iria até o fim para nada.
        let addresses: Vec<SocketAddr> = lookup_host((host, port)).await.map_err(unreachable)?.filter(SocketAddr::is_ipv4).collect();
        if addresses.is_empty() {
            return Err(format!("The gateway {} has no IPv4 address, and IPv6 is not supported", host));
        }
        let stream = TcpStream::connect(&addresses[..]).await.map_err(unreachable)?;
        // Cada pacote é uma escrita: sem isto, o sistema segura os pequenos à espera do ACK do anterior.
        let _ = stream.set_nodelay(true);
        Ok(Self { stream, buf: Vec::new() })
    }

    pub fn gateway(&self) -> Result<IpAddr, String> {
        self.stream.peer_addr().map(|a| a.ip()).map_err(|e| e.to_string())
    }

    /// O próximo pacote inteiro. Pode ser cancelado sem perder dados.
    pub async fn recv(&mut self) -> Result<Vec<u8>, String> {
        loop {
            if let Some((len, rest)) = self.buf.split_first_chunk() {
                let len = usize::from(u16::from_be_bytes(*len));
                if rest.len() >= len {
                    return Ok(self.buf.drain(..2 + len).skip(2).collect());
                }
            }
            self.buf.reserve(READ_CHUNK);
            match self.stream.read_buf(&mut self.buf).await {
                Ok(0) => return Err("Connection closed by the gateway".into()),
                Ok(_) => {}
                Err(e) => return Err(format!("Read failed: {}", e)),
            }
        }
    }

    pub async fn send(&mut self, packet: &[u8]) -> Result<(), String> {
        let len = u16::try_from(packet.len()).map_err(|_| "Packet too large")?;
        self.stream.write_all(&[&len.to_be_bytes()[..], packet].concat()).await.map_err(|e| format!("Write failed: {}", e))
    }
}
