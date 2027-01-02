//! Engine OpenVPN por TCP: o canal de controle em `control`, com a proteção de `wrap` e o TLS de `tls` dentro
//! dele, a troca das chaves, a configuração de `push` e os pacotes de `data`. Login e túnel são a mesma conexão. O
//! protocolo está em `docs/openvpn-protocol.md`.

mod control;
mod data;
pub(crate) mod keys;
mod link;
mod push;
#[cfg(test)]
mod tests;
mod tls;
mod wrap;

use std::collections::VecDeque;
use std::future::Future;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::{ClientConfig, ClientConnection};
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;

use crate::engine::{self, clean, Credentials, LoginError, Tuning, Tunnel, TunnelError, Waiting};
use crate::net::{Packets, TunnelConfig};
use crate::profile::{self, Auth, Profile, Proto, Remote};
use crate::validation::is_valid_hostname;
use crate::LogFn;
use control::Control;
use data::{Cipher, DataChannel, CIPHERS};
use keys::KeySource;
use link::Link;
use push::Settings;
use wrap::{ControlKey, Wrap};

/// Prazo da conexão e do TLS com o gateway.
const STEP_TIMEOUT: Duration = Duration::from_secs(15);
/// Prazo entre mandar as credenciais e receber a configuração: o gateway pode consultar outro servidor
/// antes de responder. É o prazo de negociação padrão do protocolo.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(60);
/// O gateway só responde ao pedido de configuração depois de aceitar o login, e o cliente o repete.
const PUSH_REQUEST_INTERVAL: Duration = Duration::from_secs(5);
/// Teto da configuração somada de todas as partes, para um gateway não crescer a memória sem limite.
const MAX_PUSH: usize = 256 * 1024;
/// O conteúdo de um pacote de sondagem, que não é um pacote IP.
const PING: [u8; 16] = [0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48];
/// O `IV_PROTO` que o Engine anuncia: dados com o id do par (bit 1) e chaves pelo exportador do TLS (bit 3).
const PROTOCOL_FLAGS: u32 = 1 << 1 | 1 << 3;

/// O Engine OpenVPN de um `connect`. O login deixa a conexão pronta em `established`, e o `open_tunnel` a leva.
pub struct OpenVpn {
    file: profile::OpenVpn,
    remote: Remote,
    auth: Auth,
    username: String,
    /// As cifras oferecidas ao gateway: as do arquivo que o Engine fala.
    ciphers: Vec<&'static Cipher>,
    tls: Arc<ClientConfig>,
    control_key: Option<ControlKey>,
    step_timeout: Duration,
    login_timeout: Duration,
    established: Mutex<Option<Established>>,
    log: LogFn,
}

/// Uma conexão com o login aceito e a configuração recebida.
struct Established {
    channel: Channel,
    data: DataChannel,
    settings: Settings,
}

impl OpenVpn {
    /// De `credentials`, aqui só contam as chaves.
    pub fn new(profile: &Profile, credentials: &Credentials, log: LogFn, tuning: Tuning) -> Result<Self, String> {
        let file = profile.openvpn.clone().ok_or("The Profile has no OpenVPN settings")?;
        let username = profile.username.trim().to_string();
        match profile.auth {
            Auth::Password if username.is_empty() => return Err("An OpenVPN password Profile needs a user name".into()),
            Auth::Certificate if file.cert.is_empty() => return Err("The Profile has no certificate to log in with".into()),
            Auth::Saml => return Err("The OpenVPN Engine has no browser login".into()),
            _ => {}
        }
        if file.static_challenge.is_some() {
            return Err("This gateway asks for a code along with the password, which is not supported yet".into());
        }
        if file.compress.is_some() {
            return Err("This gateway uses compression framing, which is not supported yet".into());
        }
        let remote = file.remotes.iter().find(|r| r.proto == Proto::Tcp).cloned().ok_or("This gateway only takes UDP, which is not supported yet")?;
        if !is_valid_hostname(&remote.host) {
            return Err(format!("Invalid host: {}", remote.host));
        }
        // O importador já confere estes; num Profile mudado por fora, o erro vem antes de a senha sair.
        for route in &file.routes {
            push::file_route(route)?;
        }
        if let Some(domain) = file.dns_domains.iter().find(|d| !is_valid_hostname(d)) {
            return Err(format!("Invalid DNS domain: {}", domain));
        }
        let allowed = |cipher: &Cipher| file.data_ciphers.is_empty() || file.data_ciphers.iter().any(|c| c.eq_ignore_ascii_case(cipher.name));
        let ciphers: Vec<_> = CIPHERS.iter().filter(|c| allowed(c)).collect();
        if ciphers.is_empty() {
            return Err(format!("None of the Profile's ciphers is supported yet: {}", file.data_ciphers.join(", ")));
        }
        let control_key = file.control_key.as_ref().map(|k| ControlKey::new(k, file.auth.as_deref(), credentials.control_key.as_deref())).transpose()?;
        let tls = tls::config(&file, credentials.private_key.as_deref())?;
        Ok(Self {
            tls,
            control_key,
            remote,
            auth: profile.auth,
            username,
            ciphers,
            step_timeout: tuning.login_timeout.unwrap_or(STEP_TIMEOUT),
            login_timeout: tuning.login_timeout.unwrap_or(LOGIN_TIMEOUT),
            established: Mutex::new(None),
            log,
            file,
        })
    }

    /// O motivo de um login que acabou sem nenhuma resposta: com a chave do canal de controle errada, o gateway
    /// não diz nada.
    fn suspect_key(&self, error: LoginError) -> LoginError {
        match (&self.file.control_key, error) {
            (Some(key), LoginError::Failed(reason)) => {
                let what = if key.kind == "tls-auth" { "tls-auth key, its key-direction or the auth digest" } else { &format!("{} key", key.kind) };
                LoginError::Failed(format!("{}: the {} in the .ovpn file may be wrong", reason, what))
            }
            (_, error) => error,
        }
    }

    /// As informações deste cliente. O endereço físico da placa, que outros clientes mandam, não vai.
    fn peer_info(&self) -> String {
        // O `IV_NCP=2` promete as duas cifras AES-GCM a um gateway antigo, que não lê a lista.
        let both = if self.ciphers.len() == CIPHERS.len() { "IV_NCP=2\n" } else { "" };
        let ciphers: Vec<_> = self.ciphers.iter().map(|c| c.name).collect();
        format!("IV_GUI_VER=VPN Connect {}\nIV_PROTO={}\n{}IV_CIPHERS={}\n", env!("CARGO_PKG_VERSION"), PROTOCOL_FLAGS, both, ciphers.join(":"))
    }

    /// A cifra que o arquivo manda usar com um gateway que não negocia.
    fn fallback(&self) -> Option<&String> {
        self.file.data_ciphers_fallback.as_ref().or(self.file.cipher.as_ref())
    }

    /// A mensagem de chaves do cliente, que leva também o usuário, a senha e as informações dele.
    fn key_message(&self, source: &KeySource, password: &str) -> Result<Vec<u8>, LoginError> {
        let (username, password) = if self.auth == Auth::Password { (self.username.as_str(), password) } else { ("", "") };
        // O gateway compara a linha com a dele e só registra as diferenças.
        let fallback = self.fallback().and_then(|name| CIPHERS.iter().find(|c| c.name.eq_ignore_ascii_case(name)));
        let cipher = fallback.unwrap_or(self.ciphers[0]);
        let options = format!(
            "V4,dev-type tun,tun-mtu 1500,proto TCPv4_CLIENT,cipher {},auth [null-digest],keysize {},key-method 2,tls-client",
            cipher.name,
            cipher.key_bits()
        );
        let mut message = [&[0, 0, 0, 0, 2][..], &source.pre_master, &source.random1, &source.random2].concat();
        for text in [&options, username, password, &self.peer_info()] {
            // Cada texto vai com o tamanho e um NUL no fim, que entra na conta; o vazio é só o tamanho zero.
            let text = if text.is_empty() { Vec::new() } else { [text.as_bytes(), b"\0"].concat() };
            let len = u16::try_from(text.len()).map_err(|_| LoginError::Failed("User name or password too long".into()))?;
            message.extend(len.to_be_bytes());
            message.extend(text);
        }
        Ok(message)
    }

    /// Troca as chaves, com as credenciais, e espera a configuração.
    async fn negotiate(&self, mut channel: Channel, password: &str) -> Result<Established, LoginError> {
        use LoginError::Failed;
        let ours = KeySource { pre_master: random()?, random1: random()?, random2: random()? };
        channel.say(&self.key_message(&ours, password)?).await.map_err(Failed)?;
        let message = loop {
            match channel.messages.pop_front() {
                Some(message) => break message,
                None => channel.receive().await.map(drop).map_err(Failed)?,
            }
        };
        check_refusal(&message)?;
        let theirs = server_source(&message).ok_or_else(|| Failed("Invalid key message from the gateway".into()))?;
        let options = self.request_settings(&mut channel).await?;
        let gateway = channel.link.gateway().map_err(Failed)?;
        let settings = Settings::new(gateway, &options, &self.file, &self.log).map_err(Failed)?;

        let cipher = match &settings.cipher {
            Some(name) => *self.ciphers.iter().find(|c| c.name == name).ok_or_else(|| {
                Failed(format!("The gateway picked the cipher {}, which is not one of the Profile's", clean(name)))
            })?,
            // Sem negociação vale a do arquivo.
            None => {
                let name = self.fallback().ok_or_else(|| {
                    Failed("The gateway picked no cipher and the .ovpn file has no fallback one".into())
                })?;
                CIPHERS.iter().find(|c| c.name.eq_ignore_ascii_case(name)).ok_or_else(|| Failed(format!("The cipher {} is not supported yet", clean(name))))?
            }
        };
        let keys = if settings.exporter {
            channel.tls.export_keying_material([0; keys::KEYS_LEN], keys::EXPORTER_LABEL, None).map_err(|e| Failed(e.to_string()))?
        } else {
            let peer = channel.control.peer.ok_or_else(|| Failed("The gateway has no session".into()))?;
            keys::from_sources(&ours, &theirs, &channel.control.session, &peer)
        };
        let data = DataChannel::new(cipher, &keys, settings.peer_id);
        Ok(Established { channel, data, settings })
    }

    /// Pede a configuração até o gateway mandar todas as partes, e devolve as opções.
    async fn request_settings(&self, channel: &mut Channel) -> Result<Vec<String>, LoginError> {
        use LoginError::Failed;
        let mut options: Vec<String> = Vec::new();
        let mut size = 0;
        let mut ask = tokio::time::interval(PUSH_REQUEST_INTERVAL);
        loop {
            while let Some(message) = channel.messages.pop_front() {
                check_refusal(&message)?;
                let text: String = String::from_utf8_lossy(&message).chars().filter(|c| !c.is_control()).collect();
                let Some(part) = text.strip_prefix("PUSH_REPLY") else {
                    (self.log)(message_line(&message));
                    continue;
                };
                size += part.len();
                if size > MAX_PUSH {
                    return Err(Failed("The gateway sent too many options".into()));
                }
                let more = part.split(',').any(|o| o == "push-continuation 2");
                options.extend(part.split(',').filter(|o| !o.is_empty() && !o.starts_with("push-continuation ")).map(String::from));
                if !more {
                    return Ok(options);
                }
            }
            tokio::select! {
                packet = channel.link.recv() => channel.handle(&packet.map_err(Failed)?).await.map(drop),
                _ = ask.tick(), if options.is_empty() => channel.say(b"PUSH_REQUEST\0").await,
            }
            .map_err(Failed)?;
        }
    }
}

/// Uma etapa do login, até `deadline`.
async fn within<T>(deadline: Instant, step: impl Future<Output = Result<T, LoginError>>) -> Result<T, LoginError> {
    tokio::time::timeout_at(deadline, step).await.map_err(|_| LoginError::Failed("The gateway did not answer in time".into()))?
}

fn random<const N: usize>() -> Result<[u8; N], LoginError> {
    let mut bytes = [0; N];
    SystemRandom::new().fill(&mut bytes).map_err(|_| LoginError::Failed("No random numbers from the system".into()))?;
    Ok(bytes)
}

/// A linha do log de uma mensagem do gateway: só o tipo, porque o resto pode levar segredo.
fn message_line(message: &[u8]) -> String {
    let text = String::from_utf8_lossy(message);
    format!("gateway message: {}", clean(text.split(',').next().unwrap_or_default()))
}

/// Erro se a mensagem diz que o login não foi aceito ou precisa de mais um passo.
fn check_refusal(message: &[u8]) -> Result<(), LoginError> {
    let text = String::from_utf8_lossy(message);
    let text = text.trim_end_matches('\0');
    if let Some(reason) = text.strip_prefix("AUTH_FAILED") {
        let reason = clean(reason.trim_start_matches(','));
        if reason.starts_with("CRV1:") {
            return Err(LoginError::Failed("The gateway asked for a code after the password, which is not supported yet".into()));
        }
        let detail = if reason.is_empty() { String::new() } else { format!(": {}", reason) };
        return Err(LoginError::Refused(format!("The gateway refused the login{}", detail)));
    }
    if text.starts_with("INFO_PRE,") || text.starts_with("INFO,") {
        return Err(LoginError::Failed("The gateway asked for another login step, which is not supported yet".into()));
    }
    Ok(())
}

/// A fonte de chaves do gateway: zeros, o método 2 e os dois números aleatórios. O que vem depois não é usado.
fn server_source(message: &[u8]) -> Option<KeySource> {
    let random = message.strip_prefix(&[0, 0, 0, 0, 2])?;
    let (random1, rest) = random.split_first_chunk()?;
    Some(KeySource { pre_master: [0; 48], random1: *random1, random2: *rest.first_chunk()? })
}

/// A conversa com o gateway: a ligação, o canal de controle e o TLS dentro dele.
struct Channel {
    link: Link,
    control: Control,
    tls: ClientConnection,
    /// Bytes do TLS que ainda não formam um registro.
    records: Vec<u8>,
    /// Mensagens do gateway ainda não lidas. Cada uma vem num registro do TLS.
    messages: VecDeque<Vec<u8>>,
}

impl Channel {
    /// Conecta, sem mandar nada ainda.
    async fn open(remote: &Remote, tls: Arc<ClientConfig>, key: Option<ControlKey>) -> Result<Self, LoginError> {
        use LoginError::Failed;
        let control = Control::new(random()?, Wrap::new(key));
        let tls = ClientConnection::new(tls, tls::unused_name()).map_err(|e| Failed(tls::describe(e)))?;
        let link = Link::connect(&remote.host, remote.port).await.map_err(Failed)?;
        Ok(Self { link, control, tls, records: Vec::new(), messages: VecDeque::new() })
    }

    /// Abre a sessão nova. O TLS só começa depois que o gateway responde.
    async fn start(&mut self) -> Result<(), LoginError> {
        self.send_control().await.map_err(LoginError::Failed)?;
        while self.control.peer.is_none() {
            self.receive().await.map_err(LoginError::Failed)?;
        }
        Ok(())
    }

    async fn handshake(&mut self) -> Result<(), LoginError> {
        while self.tls.is_handshaking() {
            self.receive().await.map_err(LoginError::Failed)?;
        }
        Ok(())
    }

    /// Espera o próximo pacote do gateway e o trata.
    async fn receive(&mut self) -> Result<bool, String> {
        let packet = self.link.recv().await?;
        self.handle(&packet).await
    }

    /// Trata um pacote de controle e manda o que ele fez sair: confirmação, TLS ou o alerta de uma recusa.
    /// Falso se ele foi descartado.
    async fn handle(&mut self, packet: &[u8]) -> Result<bool, String> {
        if control::is_data(packet) {
            return Ok(false);
        }
        let accepted = self.accept(packet);
        let sent = self.flush().await;
        accepted.and_then(|fresh| sent.map(|()| fresh))
    }

    fn accept(&mut self, packet: &[u8]) -> Result<bool, String> {
        let Some(tls) = self.control.receive(packet)? else { return Ok(false) };
        self.records.extend(tls);
        // Um registro por vez: o cabeçalho tem 5 bytes, e o tamanho está nos dois últimos.
        while let Some(len) = self.records.get(3..5).map(|l| 5 + usize::from(u16::from_be_bytes([l[0], l[1]]))) {
            if self.records.len() < len {
                break;
            }
            let record: Vec<u8> = self.records.drain(..len).collect();
            let mut unread = &record[..];
            while !unread.is_empty() && self.tls.read_tls(&mut unread).map_err(|e| e.to_string())? > 0 {
                self.tls.process_new_packets().map_err(tls::describe)?;
            }
            let mut message = Vec::new();
            // Sem mais texto o rustls responde `WouldBlock`, ou o fim se o gateway fechou o TLS.
            let _ = self.tls.reader().read_to_end(&mut message);
            if !message.is_empty() {
                self.messages.push_back(message);
            }
        }
        Ok(true)
    }

    /// Manda uma mensagem ao gateway, num registro do TLS.
    async fn say(&mut self, message: &[u8]) -> Result<(), String> {
        self.tls.writer().write_all(message).map_err(|e| e.to_string())?;
        self.flush().await
    }

    /// Manda o que o TLS tem pronto. Antes da resposta do gateway não há sessão em que mandá-lo.
    async fn flush(&mut self) -> Result<(), String> {
        let mut records = Vec::new();
        while self.control.peer.is_some() && self.tls.wants_write() {
            self.tls.write_tls(&mut records).map_err(|e| e.to_string())?;
        }
        self.control.push(&records);
        self.send_control().await
    }

    async fn send_control(&mut self) -> Result<(), String> {
        for packet in self.control.outgoing() {
            self.link.send(&packet).await?;
        }
        Ok(())
    }
}

/// Uma escrita na conexão, até `deadline`: num TCP meio aberto ela travaria quem espera. O erro é o motivo da queda.
async fn write_by<T>(deadline: Instant, write: impl Future<Output = Result<T, String>>) -> Result<T, String> {
    let written = tokio::time::timeout_at(deadline, write).await.unwrap_or_else(|_| Err("Write timed out".into()));
    written.map_err(|e| format!("Tunnel dropped: {}", e))
}

/// Conduz o túnel até ele cair e devolve o motivo. Uma sondagem sai depois de `ping` sem nada mandar e a
/// cada `probe`; `ping-restart` sem ouvir o gateway derruba o túnel.
async fn run(
    established: Established,
    probe: Arc<Notify>,
    to_iface: mpsc::Sender<Vec<u8>>,
    mut from_iface: mpsc::Receiver<Vec<u8>>,
    log: LogFn,
) -> String {
    /// Sem o intervalo do gateway, um tão longo que nunca chega.
    const NEVER: u32 = u32::MAX;
    let Established { mut channel, mut data, settings } = established;
    let interval = |seconds: Option<u32>| Duration::from_secs(seconds.unwrap_or(NEVER).into());
    let (ping, silence) = (interval(settings.ping), interval(settings.ping_restart));
    let (mut sent, mut heard) = (Instant::now(), Instant::now());
    loop {
        let out = tokio::select! {
            packet = channel.link.recv() => {
                let packet = match packet {
                    Ok(packet) => packet,
                    Err(e) => return format!("Tunnel dropped: {}", e),
                };
                if control::is_data(&packet) {
                    let Some(ip) = data.open(packet) else { continue };
                    heard = Instant::now();
                    // Só IPv4 vai para a interface. A sondagem e os outros avisos do protocolo não são pacotes IP.
                    if ip.first().is_some_and(|b| b >> 4 == 4) {
                        // A interface já pode ter sido desfeita no teardown.
                        let _ = to_iface.send(ip).await;
                    }
                    continue;
                }
                match write_by(heard + silence, channel.handle(&packet)).await {
                    Ok(true) => heard = Instant::now(),
                    Ok(false) => {}
                    Err(reason) => return reason,
                }
                channel.messages.drain(..).for_each(|message| log(message_line(&message)));
                continue;
            }
            Some(packet) = from_iface.recv() => packet,
            _ = tokio::time::sleep_until(sent + ping) => PING.to_vec(),
            _ = probe.notified() => PING.to_vec(),
            _ = tokio::time::sleep_until(heard + silence) => return "Tunnel dropped: No response from the gateway".into(),
        };
        let Some(packet) = data.seal(&out) else {
            return "Tunnel dropped: The keys need to be renewed, which is not supported yet".into();
        };
        // O prazo é o mesmo do silêncio do gateway.
        if let Err(reason) = write_by(heard + silence, channel.link.send(&packet)).await {
            return reason;
        }
        sent = Instant::now();
    }
}

impl engine::Engine for OpenVpn {
    async fn login(&mut self, credentials: &Credentials, _: &(dyn Fn(Waiting) + Sync)) -> Result<(), LoginError> {
        // O Profile mostra o primeiro gateway do arquivo, que pode ser o do UDP.
        (self.log)(format!("using the TCP gateway {}:{}", self.remote.host, self.remote.port));
        let deadline = Instant::now() + self.step_timeout;
        let mut channel = within(deadline, Channel::open(&self.remote, self.tls.clone(), self.control_key.clone())).await?;
        within(deadline, channel.start()).await.map_err(|e| self.suspect_key(e))?;
        within(deadline, channel.handshake()).await?;
        let established = within(Instant::now() + self.login_timeout, self.negotiate(channel, &credentials.password)).await?;
        *self.established.lock().unwrap() = Some(established);
        Ok(())
    }

    /// Usa a conexão do login. Depois que ela cai, só outro login abre outra.
    async fn open_tunnel(&self, _: DateTime<Utc>) -> Result<(TunnelConfig, Packets, Tunnel), TunnelError> {
        let established = self.established.lock().unwrap().take().ok_or_else(|| TunnelError::Refused("The connection with the gateway is over".into()))?;
        let config = established.settings.tunnel.clone();
        let (to_iface, rx) = mpsc::channel(256);
        let (tx, from_iface) = mpsc::channel(256);
        let probe = Arc::new(Notify::new());
        let task = tokio::spawn(run(established, probe.clone(), to_iface, from_iface, self.log.clone()));
        Ok((config, Packets { tx, rx }, Tunnel::new(task, probe)))
    }

    /// Por TCP não há despedida: fechar a conexão já encerra a sessão no gateway.
    async fn logout(&self) -> Result<(), String> {
        self.established.lock().unwrap().take();
        Ok(())
    }
}
