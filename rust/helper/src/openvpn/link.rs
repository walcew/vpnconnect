//! A ligação com um gateway, que entrega e leva pacotes inteiros do protocolo. Por UDP, cada um é um datagrama;
//! por TCP, vai atrás do tamanho dele, em 16 bits.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream, UdpSocket};
use tokio::time::Instant;

use crate::profile::{Proto, Remote};

const READ_CHUNK: usize = 65536;
/// Pausa depois de um erro na leitura por UDP, para um que não passa não ocupar o processador.
const ERROR_PAUSE: Duration = Duration::from_millis(10);
/// Depois de uma escrita que falha por TCP, o prazo para ler o que o gateway mandou antes da queda.
const LAST_WORDS: Duration = Duration::from_secs(1);

pub struct Link {
    transport: Transport,
    gateway: IpAddr,
    buf: Vec<u8>,
    /// Por TCP, foi o gateway quem fechou a conexão, e não uma falha da rede.
    hung_up: bool,
}

enum Transport {
    Tcp {
        stream: TcpStream,
        /// Por que uma escrita falhou e até quando ainda se lê. Nada mais sai.
        broken: Option<(String, Instant)>,
    },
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
                Transport::Tcp { stream, broken: None }
            }
            Proto::Udp => {
                let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.map_err(|e| unreachable(remote, e))?;
                // Ligado ao gateway, o socket só recebe dele, e também os avisos de que não há ninguém na porta.
                socket.connect(address).await.map_err(|e| unreachable(remote, e))?;
                Transport::Udp { socket, unheard: Some(remote.clone()) }
            }
        };
        Ok(Self { transport, gateway: address.ip(), buf: Vec::new(), hung_up: false })
    }

    pub fn gateway(&self) -> IpAddr {
        self.gateway
    }

    pub fn proto(&self) -> Proto {
        match self.transport {
            Transport::Tcp { .. } => Proto::Tcp,
            Transport::Udp { .. } => Proto::Udp,
        }
    }

    pub fn hung_up(&self) -> bool {
        self.hung_up
    }

    /// O gateway respondeu.
    pub fn heard(&mut self) {
        if let Transport::Udp { unheard, .. } = &mut self.transport {
            *unheard = None;
        }
    }

    /// Depois de uma troca de rede, passa por UDP a um socket novo se o sistema agora chega ao gateway por outro endereço
    /// local: o de antes está preso ao endereço antigo. A rota até o gateway já tem de estar refeita. Se ela falta, em Full
    /// tunnel, o caminho seria o próprio túnel, e o endereço, `tunnel`: aí o socket fica. `anyway` não confere se mudou.
    pub async fn roam(&mut self, tunnel: Ipv4Addr, anyway: bool) -> io::Result<bool> {
        let Transport::Udp { socket, .. } = &mut self.transport else { return Ok(false) };
        let fresh = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        fresh.connect(socket.peer_addr()?).await?;
        let address = fresh.local_addr()?.ip();
        let moved = socket.local_addr().map_or(true, |old| old.ip() != address);
        if address == tunnel || !(moved || anyway) {
            return Ok(false);
        }
        *socket = fresh;
        Ok(true)
    }

    /// O próximo pacote inteiro. Pode ser cancelado sem perder dados.
    pub async fn recv(&mut self) -> Result<Vec<u8>, String> {
        match &mut self.transport {
            Transport::Tcp { stream, broken } => loop {
                if let Some((len, rest)) = self.buf.split_first_chunk() {
                    let len = usize::from(u16::from_be_bytes(*len));
                    if rest.len() >= len {
                        return Ok(self.buf.drain(..2 + len).skip(2).collect());
                    }
                }
                self.buf.reserve(READ_CHUNK);
                let read = stream.read_buf(&mut self.buf);
                let read = match broken {
                    Some((reason, until)) => match tokio::time::timeout_at(*until, read).await {
                        Ok(Ok(len)) if len > 0 => Ok(len),
                        _ => return Err(reason.clone()),
                    },
                    None => read.await,
                };
                match read {
                    Ok(0) => {
                        self.hung_up = true;
                        return Err("Connection closed by the gateway".into());
                    }
                    Ok(_) => {}
                    Err(e) => {
                        self.hung_up = was_closed(stream, &e);
                        return Err(format!("Read failed: {}", e));
                    }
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

    /// Por TCP, a escrita que falha só aparece no `recv`, depois do que o gateway já mandou: pode ser a recusa do login.
    pub async fn send(&mut self, packet: &[u8]) -> Result<(), String> {
        match &mut self.transport {
            Transport::Tcp { stream, broken } => {
                let len = u16::try_from(packet.len()).map_err(|_| "Packet too large")?;
                if broken.is_none() {
                    let written = stream.write_all(&[&len.to_be_bytes()[..], packet].concat()).await;
                    if let Err(e) = written {
                        self.hung_up = was_closed(stream, &e);
                        *broken = Some((format!("Write failed: {}", e), Instant::now() + LAST_WORDS));
                    }
                }
                Ok(())
            }
            Transport::Udp { socket, unheard } => match (socket.send(packet).await, unheard) {
                (Err(e), Some(remote)) => Err(unreachable(remote, e)),
                _ => Ok(()),
            },
        }
    }
}

/// O erro é de uma conexão que o outro lado fechou. O Windows pode dizer que ela foi abortada, e dá os mesmos erros quando a
/// placa perde o endereço dela: aí foi a rede.
fn was_closed(stream: &TcpStream, e: &io::Error) -> bool {
    let has_address = stream.local_addr().is_ok_and(|local| std::net::UdpSocket::bind((local.ip(), 0)).is_ok());
    has_address && matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe)
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    /// O que chegou antes da queda pode ser a recusa da senha. Fechar só o lado que escreve faz a escrita falhar em
    /// qualquer sistema, sem uma corrida com o gateway.
    #[tokio::test]
    async fn what_came_before_a_failed_write_by_tcp_is_still_read() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let remote = Remote { host: "127.0.0.1".into(), port: address.port(), proto: Proto::Tcp };
        let mut link = Link::connect(&remote, address).await.unwrap();
        let (mut gateway, _) = listener.accept().await.unwrap();
        let Transport::Tcp { stream, .. } = &mut link.transport else { unreachable!() };
        stream.shutdown().await.unwrap();
        link.send(b"late").await.unwrap();
        gateway.write_all(b"\0\x07refused").await.unwrap();
        assert_eq!(link.recv().await.unwrap(), b"refused");
        // A conexão continua aberta do outro lado, e mesmo assim a espera acaba.
        assert!(link.recv().await.unwrap_err().starts_with("Write failed: "));
    }

    /// Sem a rota até o gateway, em Full tunnel, o caminho seria o próprio túnel: o socket de antes fica.
    #[tokio::test]
    async fn udp_link_moves_only_to_an_address_outside_the_tunnel() {
        let gateway = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = gateway.local_addr().unwrap();
        let remote = Remote { host: "127.0.0.1".into(), port: address.port(), proto: Proto::Udp };
        let mut link = Link::connect(&remote, address).await.unwrap();
        let other = Ipv4Addr::new(10, 8, 0, 6);
        for (tunnel, anyway, moves) in [(Ipv4Addr::LOCALHOST, true, false), (other, false, false), (other, true, true)] {
            assert_eq!(link.roam(tunnel, anyway).await.unwrap(), moves);
        }
    }
}
