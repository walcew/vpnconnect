//! A ligação com um gateway, que entrega e leva pacotes inteiros do protocolo. Por UDP, cada um é um datagrama;
//! por TCP, vai atrás do tamanho dele, em 16 bits.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream, UdpSocket};

use crate::profile::{Proto, Remote};

const READ_CHUNK: usize = 65536;
/// Pausa depois de um erro na leitura por UDP, para um que não passa não ocupar o processador.
const ERROR_PAUSE: Duration = Duration::from_millis(10);

pub struct Link {
    transport: Transport,
    gateway: IpAddr,
    buf: Vec<u8>,
}

enum Transport {
    Tcp(TcpStream),
    Udp {
        socket: UdpSocket,
        /// O gateway, até ele responder. Depois disso, o erro de um envio ou de uma leitura é
        /// passageiro: quem diz que o gateway sumiu é o silêncio dele.
        unheard: Option<Remote>,
    },
}

/// Os endereços IPv4 de um gateway. A camada de rede só leva IPv4 por fora do túnel: pelo IPv6 do mesmo nome, o
/// login iria até o fim para nada.
pub async fn resolve(remote: &Remote) -> Result<Vec<SocketAddr>, String> {
    let found = lookup_host((remote.host.as_str(), remote.port)).await.map_err(|e| unreachable(remote, e))?;
    let mut addresses: Vec<SocketAddr> = Vec::new();
    for address in found.filter(SocketAddr::is_ipv4) {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    if addresses.is_empty() {
        return Err(format!("The gateway {} has no IPv4 address, and IPv6 is not supported", remote.host));
    }
    Ok(addresses)
}

fn unreachable(remote: &Remote, error: std::io::Error) -> String {
    format!("Cannot reach {}:{}: {}", remote.host, remote.port, error)
}

impl Link {
    /// `address` é um dos endereços de `remote`.
    pub async fn connect(remote: &Remote, address: SocketAddr) -> Result<Self, String> {
        let transport = match remote.proto {
            Proto::Tcp => {
                let stream = TcpStream::connect(address).await.map_err(|e| unreachable(remote, e))?;
                // Cada pacote é uma escrita: sem isto, o sistema segura os pequenos à espera do ACK do anterior.
                let _ = stream.set_nodelay(true);
                Transport::Tcp(stream)
            }
            Proto::Udp => {
                let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.map_err(|e| unreachable(remote, e))?;
                // Ligado ao gateway, o socket só recebe dele, e também os avisos de que não há ninguém na porta.
                socket.connect(address).await.map_err(|e| unreachable(remote, e))?;
                Transport::Udp { socket, unheard: Some(remote.clone()) }
            }
        };
        Ok(Self { transport, gateway: address.ip(), buf: Vec::new() })
    }

    pub fn gateway(&self) -> IpAddr {
        self.gateway
    }

    /// Por UDP um pacote pode se perder, repetir ou chegar fora de ordem.
    pub fn is_udp(&self) -> bool {
        matches!(self.transport, Transport::Udp { .. })
    }

    /// O gateway respondeu.
    pub fn heard(&mut self) {
        if let Transport::Udp { unheard, .. } = &mut self.transport {
            *unheard = None;
        }
    }

    /// O próximo pacote inteiro. Pode ser cancelado sem perder dados.
    pub async fn recv(&mut self) -> Result<Vec<u8>, String> {
        match &mut self.transport {
            Transport::Tcp(stream) => loop {
                if let Some((len, rest)) = self.buf.split_first_chunk() {
                    let len = usize::from(u16::from_be_bytes(*len));
                    if rest.len() >= len {
                        return Ok(self.buf.drain(..2 + len).skip(2).collect());
                    }
                }
                self.buf.reserve(READ_CHUNK);
                match stream.read_buf(&mut self.buf).await {
                    Ok(0) => return Err("Connection closed by the gateway".into()),
                    Ok(_) => {}
                    Err(e) => return Err(format!("Read failed: {}", e)),
                }
            },
            Transport::Udp { socket, unheard } => loop {
                self.buf.resize(READ_CHUNK, 0);
                match (socket.recv(&mut self.buf).await, &unheard) {
                    (Ok(len), _) => return Ok(self.buf[..len].to_vec()),
                    (Err(e), Some(remote)) => return Err(unreachable(remote, e)),
                    (Err(_), None) => tokio::time::sleep(ERROR_PAUSE).await,
                }
            },
        }
    }

    pub async fn send(&mut self, packet: &[u8]) -> Result<(), String> {
        match &mut self.transport {
            Transport::Tcp(stream) => {
                let len = u16::try_from(packet.len()).map_err(|_| "Packet too large")?;
                stream.write_all(&[&len.to_be_bytes()[..], packet].concat()).await.map_err(|e| format!("Write failed: {}", e))
            }
            Transport::Udp { socket, unheard } => match (socket.send(packet).await, unheard) {
                (Err(e), Some(remote)) => Err(unreachable(remote, e)),
                _ => Ok(()),
            },
        }
    }
}
