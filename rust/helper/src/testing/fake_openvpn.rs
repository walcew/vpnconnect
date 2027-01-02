//! Gateway OpenVPN falso em loopback, por TCP ou por UDP. Fala o canal de controle, com a proteção de uma chave ou sem ela,
//! o TLS do rustls dentro dele, a troca de chaves, o `PUSH_REPLY` e o canal de dados. Os pacotes são
//! montados à mão a partir de `docs/openvpn-protocol.md`; só as chaves pela PRF usam o código do Engine,
//! que tem testes de unidade com valores de fora. Modos novos entram como campos em `OpenVpnOptions`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockCipher, BlockDecrypt, BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyIvInit, StreamCipher};
use aes_gcm::{AeadInPlace, KeyInit};
use data_encoding::BASE64;
use rcgen::{BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305};
use ring::hmac;
use rustls::crypto::ring as provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig, ServerConnection, SupportedProtocolVersion};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use super::fake_gateway::PROFILE_ID;
use crate::openvpn::keys::{self, KeySource};

pub const USERNAME: &str = "ana.souza";
pub const PASSWORD: &str = "T0ken do t\u{fa}nel!";
/// O CN do certificado do gateway.
pub const GATEWAY_NAME: &str = "vpn.example";
pub const ASSIGNED_IP: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 6);
/// A configuração padrão: topologia `subnet`, uma rota, DNS e sufixo.
pub const PUSH: &str = "PUSH_REPLY,route 10.1.0.0 255.255.0.0,dhcp-option DNS 10.1.0.53,dhcp-option DOMAIN corp.example,\
                        route-gateway 10.8.0.1,topology subnet,ping 10,ping-restart 120,ifconfig 10.8.0.6 255.255.255.0,peer-id 7,cipher AES-256-GCM";
/// O conteúdo de um pacote de sondagem.
pub const PING: [u8; 16] = [0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48];

/// O conteúdo do aviso de saída que vai pelo canal de dados.
pub const EXIT: [u8; 17] = [0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81, 0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c, 6];
/// O maior datagrama que uma rede física de 1492, a do PPPoE, leva inteiro: saem os cabeçalhos do IP e do UDP.
const MAX_DATAGRAM: usize = 1464;
/// Espera do gateway para mandar de novo, por UDP, o que o cliente não confirmou.
const RESEND: Duration = Duration::from_millis(200);

const SESSION: [u8; 8] = [0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8];

/// O certificado que o gateway apresenta.
#[derive(Clone, Copy)]
pub enum GatewayCert {
    Server,
    /// De servidor, mas de outra autoridade com o mesmo nome.
    OtherAuthority,
    /// Da mesma autoridade, só de cliente.
    Client,
    /// Da mesma autoridade, sem dizer o uso.
    NoUsage,
    /// De servidor, com o que o teste muda nele.
    Changed(fn(&mut CertificateParams)),
    /// Um certificado pronto, em base64. A chave do TLS não é a dele: o cliente tem de recusar antes de chegar nela.
    Ready(&'static str),
}

/// Onde o gateway para de responder, com a conexão aberta.
#[derive(Clone, Copy, PartialEq)]
pub enum Mute {
    Reset,
    Tls,
    Keys,
    Push,
}

/// O que o gateway responde ao `PUSH_REQUEST` de um login, no lugar de conferir a senha.
#[derive(Clone, Copy)]
pub enum Answer {
    /// Esta mensagem, e mais nada.
    Say(&'static str),
    Silence,
    /// Por TCP, fecha a conexão sem dizer nada.
    HangUp,
    Accept,
    /// Aceita, mas só no segundo pedido: no primeiro, ainda não decidiu o login.
    AcceptLate,
}

/// A chave do canal de controle que o gateway exige.
#[derive(Clone)]
pub struct GatewayKey {
    /// `tls-auth`, `tls-crypt` ou `tls-crypt-v2`.
    pub kind: &'static str,
    /// Só do `tls-auth`: a direção do gateway, que é a oposta à do cliente.
    pub direction: Option<u8>,
    /// Só do `tls-auth`.
    pub digest: &'static str,
    /// Só do `tls-crypt-v2`: pede a chave embrulhada de novo no terceiro pacote.
    pub resend: bool,
}

impl GatewayKey {
    pub fn new(kind: &'static str) -> Self {
        Self { kind, direction: None, digest: "SHA1", resend: false }
    }
}

/// Os 256 bytes da chave estática, com cada quarto diferente dos outros.
pub fn static_key() -> Vec<u8> {
    (0..=255).collect()
}

/// A chave com que o gateway embrulha as do `tls-crypt-v2`: 64 bytes de cifra e 64 de autenticação.
pub fn server_key() -> Vec<u8> {
    (100..228).collect()
}

fn aes_ctr(key: &[u8], iv: &[u8], text: &[u8]) -> Vec<u8> {
    let mut text = text.to_vec();
    ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&key[..32], &iv[..16]).unwrap().apply_keystream(&mut text);
    text
}

/// A chave de um cliente do `tls-crypt-v2`: a dele, seguida da mesma embrulhada com a do gateway.
pub fn client_key_v2() -> Vec<u8> {
    let (server, client) = (server_key(), static_key());
    // Os metadados: o tipo 1 e a hora em que a chave foi feita.
    let content = [&client[..], &[1], &1_800_000_000u64.to_be_bytes()].concat();
    let len = (32 + content.len() as u16 + 2).to_be_bytes();
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &server[64..96]), &[&len[..], &content].concat());
    [&client[..], tag.as_ref(), &aes_ctr(&server, tag.as_ref(), &content), &len].concat()
}

#[derive(Clone)]
pub struct OpenVpnOptions {
    /// As mensagens que respondem ao `PUSH_REQUEST`, na ordem, como saem no canal de controle.
    pub push: Vec<String>,
    /// Confere usuário e senha; com outros, a resposta é `AUTH_FAILED`.
    pub password: bool,
    /// Recusa a senha logo depois da mensagem de chaves, como o openvpn 2.7, e não na resposta ao `PUSH_REQUEST`, como o 2.4.
    pub refuse_at_once: bool,
    /// Quantas vezes não responde ao pedido de chaves novas do cliente.
    pub deaf_renewals: usize,
    /// Por TCP, fecha a conexão logo depois de recusar a senha, sem ler o que o cliente ainda mandar.
    pub slam: bool,
    /// Exige o certificado do cliente.
    pub client_cert: bool,
    pub certificate: GatewayCert,
    /// O que ele apresenta nas renovações é de outra autoridade.
    pub renews_with_other_authority: bool,
    pub mute: Option<Mute>,
    /// Responde ao começo do TLS com estes bytes, e mais nada.
    pub raw_tls: Option<&'static [u8]>,
    pub tls: Vec<&'static SupportedProtocolVersion>,
    /// Fecha a conexão ao receber as credenciais.
    pub hang_up: bool,
    /// A resposta a cada login, na ordem; os que passam destes são aceitos.
    pub answers: Vec<Answer>,
    pub control_key: Option<GatewayKey>,
    /// Manda cada pacote de controle três vezes: adulterado, certo e repetido.
    pub noisy: bool,
    pub udp: bool,
    /// Por UDP, aceita o endereço novo de um cliente que o id do par identifica.
    pub floats: bool,
    /// Por UDP, perde, repete e troca de ordem os pacotes de controle, sempre do mesmo jeito (`Trouble`).
    pub lossy: bool,
    /// A cifra do gateway que não manda nenhuma no `PUSH_REPLY`.
    pub cipher: &'static str,
    /// A cifra que a linha de opções do gateway diz; vazia, a linha não traz nenhuma.
    pub line_cipher: &'static str,
    /// O HMAC dos pacotes em AES-CBC.
    pub digest: &'static str,
    /// O enquadramento de compressão do gateway, como no Profile: `lzo`, `stub`, `stub-v2` ou nenhum.
    pub framing: &'static str,
}

impl Default for OpenVpnOptions {
    fn default() -> Self {
        Self {
            push: vec![PUSH.into()],
            password: false,
            refuse_at_once: false,
            deaf_renewals: 0,
            slam: false,
            client_cert: false,
            certificate: GatewayCert::Server,
            renews_with_other_authority: false,
            mute: None,
            raw_tls: None,
            tls: rustls::ALL_VERSIONS.to_vec(),
            hang_up: false,
            answers: Vec::new(),
            control_key: None,
            noisy: false,
            udp: false,
            floats: false,
            lossy: false,
            cipher: "AES-256-GCM",
            line_cipher: "",
            digest: "SHA1",
            framing: "",
        }
    }
}

/// O que o cliente mandou na mensagem de chaves.
#[derive(Clone, Debug)]
pub struct ClientLogin {
    pub options: String,
    pub username: String,
    pub password: String,
    pub peer_info: String,
    /// Ele apresentou um certificado no TLS.
    pub certificate: bool,
}

/// O que o teste manda o gateway fazer com o túnel aberto.
enum Order {
    Ip(Vec<u8>),
    /// O mesmo pacote cifrado, duas vezes.
    Twice(Vec<u8>),
    /// Um conteúdo autêntico, sem o enquadramento de compressão.
    Unframed(Vec<u8>),
    /// Pacotes em AES-CBC que não servem: falsos, cortados e com o preenchimento errado.
    BadCbc,
    /// Uma mensagem no canal de controle.
    Say(&'static str),
    /// Com a chave anterior.
    OldKeyIp(Vec<u8>),
    /// Pede chaves novas.
    Renew,
    /// O último pacote de controle, adulterado e depois repetido, e um autêntico de um horário que já passou.
    Stale,
    /// Os números contra repetição recomeçam, com um horário mais novo.
    RestartNumbers,
    HangUp,
    /// Para de responder, com a conexão aberta.
    GoSilent,
}

struct Shared {
    options: OpenVpnOptions,
    tls: Arc<ServerConfig>,
    /// O das renovações.
    renewal_tls: Arc<ServerConfig>,
    logins: Mutex<Vec<ClientLogin>>,
    /// Conteúdos decifrados dos pacotes do cliente, as sondagens inclusive, e as mensagens de controle dele no túnel.
    from_client: mpsc::UnboundedSender<Vec<u8>>,
    /// O id da chave de cada um desses pacotes de dados.
    data_keys: Mutex<Vec<u8>>,
    orders: tokio::sync::Mutex<mpsc::UnboundedReceiver<Order>>,
    /// Quantos túneis já abriram: o novo toma as ordens do anterior, que por UDP não vê o cliente sair.
    tunnels: watch::Sender<usize>,
    /// Conexões abertas até agora e as que já terminaram.
    opened: watch::Sender<usize>,
    closed: watch::Sender<usize>,
}

pub struct FakeOpenVpn {
    pub port: u16,
    authority: Authority,
    /// O certificado do cliente, em DER, e a chave dele, os dois em base64.
    pub client_cert: String,
    pub client_key: String,
    shared: Arc<Shared>,
    /// Só por UDP: o socket do gateway; None com a porta fechada.
    socket: watch::Sender<Option<Arc<UdpSocket>>>,
    from_client: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    orders: mpsc::UnboundedSender<Order>,
}

/// Uma autoridade de certificados de teste.
pub struct Authority {
    pub cert: Certificate,
    key: KeyPair,
}

impl Authority {
    pub fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name.push(DnType::CommonName, "Example VPN CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        Self { cert: params.self_signed(&key).unwrap(), key }
    }

    pub fn issue(&self, name: &str, usage: Option<ExtendedKeyUsagePurpose>) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        self.issue_with(name, usage, |_| {})
    }

    fn issue_with(&self, name: &str, usage: Option<ExtendedKeyUsagePurpose>, change: fn(&mut CertificateParams)) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CountryName, "BR");
        params.distinguished_name.push(DnType::OrganizationName, "Example");
        params.distinguished_name.push(DnType::CommonName, name);
        params.extended_key_usages = usage.into_iter().collect();
        change(&mut params);
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        (cert.der().clone(), PrivatePkcs8KeyDer::from(key.serialize_der()).into())
    }
}

/// Apresenta o certificado sem conferir se a chave é a dele, ao contrário do `with_single_cert`.
#[derive(Debug)]
struct FixedCert(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCert {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

impl FakeOpenVpn {
    pub async fn start(options: OpenVpnOptions) -> Self {
        let authority = Authority::new();
        let server = Some(ExtendedKeyUsagePurpose::ServerAuth);
        let (cert, key) = match options.certificate {
            GatewayCert::OtherAuthority => Authority::new().issue(GATEWAY_NAME, server),
            GatewayCert::Client => authority.issue(GATEWAY_NAME, Some(ExtendedKeyUsagePurpose::ClientAuth)),
            GatewayCert::NoUsage => authority.issue(GATEWAY_NAME, None),
            GatewayCert::Changed(change) => authority.issue_with(GATEWAY_NAME, server, change),
            _ => authority.issue(GATEWAY_NAME, server),
        };
        let cert = if let GatewayCert::Ready(der) = options.certificate { BASE64.decode(der.as_bytes()).unwrap().into() } else { cert };
        let provider = Arc::new(provider::default_provider());
        let builder = ServerConfig::builder_with_provider(provider.clone()).with_protocol_versions(&options.tls).unwrap();
        let builder = if options.client_cert {
            let mut roots = RootCertStore::empty();
            roots.add(authority.cert.der().clone()).unwrap();
            builder.with_client_cert_verifier(WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build().unwrap())
        } else {
            builder.with_no_client_auth()
        };
        let config = |cert, key| {
            let signer = provider::sign::any_supported_type(&key).unwrap();
            Arc::new(builder.clone().with_cert_resolver(Arc::new(FixedCert(Arc::new(CertifiedKey::new(vec![cert], signer))))))
        };
        let tls = config(cert, key);
        let renewal_tls = if options.renews_with_other_authority {
            let (cert, key) = Authority::new().issue(GATEWAY_NAME, Some(ExtendedKeyUsagePurpose::ServerAuth));
            config(cert, key)
        } else {
            tls.clone()
        };
        let (client_cert, client_key) = authority.issue("ana.souza", Some(ExtendedKeyUsagePurpose::ClientAuth));

        let (from_tx, from_rx) = mpsc::unbounded_channel();
        let (orders, orders_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            options,
            tls,
            renewal_tls,
            logins: Mutex::default(),
            from_client: from_tx,
            data_keys: Mutex::default(),
            orders: tokio::sync::Mutex::new(orders_rx),
            tunnels: watch::channel(0).0,
            opened: watch::channel(0).0,
            closed: watch::channel(0).0,
        });
        let socket = watch::channel(None).0;
        let port = if shared.options.udp {
            let bound = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = bound.local_addr().unwrap().port();
            socket.send_replace(Some(Arc::new(bound)));
            tokio::spawn(deliver(socket.subscribe(), shared.clone()));
            port
        } else {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let accepting = shared.clone();
            tokio::spawn(async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    spawn_serve(Wire::Tcp { stream, buf: Vec::new() }, accepting.clone());
                }
            });
            port
        };
        Self {
            port,
            authority,
            client_cert: BASE64.encode(&client_cert),
            client_key: BASE64.encode(client_key.secret_der()),
            shared,
            socket,
            from_client: tokio::sync::Mutex::new(from_rx),
            orders,
        }
    }

    /// A autoridade que o Arquivo .ovpn traz, em DER, em base64.
    pub fn ca(&self) -> String {
        BASE64.encode(self.authority.cert.der())
    }

    /// A chave do canal de controle que o cliente tem, em base64.
    pub fn control_key(&self) -> Option<String> {
        let key = self.shared.options.control_key.as_ref()?;
        Some(BASE64.encode(&if key.kind == "tls-crypt-v2" { client_key_v2() } else { static_key() }))
    }

    /// Profile de login por senha, sem certificado.
    pub fn profile(&self) -> Value {
        let key = self.shared.options.control_key.as_ref();
        json!({
            "id": PROFILE_ID, "engine": "openvpn", "host": "127.0.0.1", "port": self.port, "auth": "password", "username": USERNAME,
            "openvpn": {
                "remotes": [{"host": "127.0.0.1", "port": self.port, "proto": if self.shared.options.udp { "udp" } else { "tcp" }}],
                "ca": [self.ca()],
                "remote_cert_tls": true,
                "control_key": key.map(|k| json!({"kind": k.kind, "direction": k.direction.map(|d| 1 - d)})),
                "auth": key.map(|k| k.digest),
            }
        })
    }

    /// O mesmo Profile com um campo do bloco do OpenVPN trocado.
    pub fn profile_with(&self, field: &str, value: Value) -> Value {
        let mut profile = self.profile();
        profile["openvpn"][field] = value;
        profile
    }

    /// O `profile` com todos estes campos no bloco do OpenVPN.
    pub fn profile_with_all(&self, fields: &Value) -> Value {
        let mut profile = self.profile();
        profile["openvpn"].as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
        profile
    }

    /// As credenciais de cada login, na ordem.
    pub fn logins(&self) -> Vec<ClientLogin> {
        self.shared.logins.lock().unwrap().clone()
    }

    /// Próximo conteúdo que o cliente mandou pelo túnel, sondagem inclusive.
    pub async fn recv(&self) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(5), async { self.from_client.lock().await.recv().await })
            .await
            .expect("timeout waiting for a packet from the client")
            .unwrap()
    }

    /// O id da chave de cada pacote de dados do cliente, na ordem.
    pub fn data_keys(&self) -> Vec<u8> {
        self.shared.data_keys.lock().unwrap().clone()
    }

    /// Quantos conteúdos do cliente ainda não foram lidos.
    pub fn received(&self) -> usize {
        self.from_client.try_lock().unwrap().len()
    }

    pub fn send_ip(&self, packet: Vec<u8>) {
        let _ = self.orders.send(Order::Ip(packet));
    }

    pub fn send_twice(&self, packet: Vec<u8>) {
        let _ = self.orders.send(Order::Twice(packet));
    }

    /// Manda um conteúdo cifrado como está, sem o enquadramento de compressão.
    pub fn send_unframed(&self, content: Vec<u8>) {
        let _ = self.orders.send(Order::Unframed(content));
    }

    /// Manda pacotes em AES-CBC que o cliente tem de descartar.
    pub fn send_bad_cbc(&self) {
        let _ = self.orders.send(Order::BadCbc);
    }

    pub fn say(&self, message: &'static str) {
        let _ = self.orders.send(Order::Say(message));
    }

    /// O pedido de chaves novas do gateway.
    pub fn renew_keys(&self) {
        let _ = self.orders.send(Order::Renew);
    }

    /// Manda um pacote com a chave anterior à última.
    pub fn send_ip_with_the_old_key(&self, packet: Vec<u8>) {
        let _ = self.orders.send(Order::OldKeyIp(packet));
    }

    /// Manda um pacote de controle falso, um repetido e um de horário antigo.
    pub fn send_stale(&self) {
        let _ = self.orders.send(Order::Stale);
    }

    /// Recomeça os números contra repetição, com um horário mais novo.
    pub fn restart_numbers(&self) {
        let _ = self.orders.send(Order::RestartNumbers);
    }

    /// Por UDP, fecha a porta: o sistema passa a responder ao cliente que não há ninguém nela.
    pub async fn close_port(&self) {
        self.socket.send_replace(None);
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        probe.connect((Ipv4Addr::LOCALHOST, self.port)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let _ = probe.send(&[0]).await;
                if let Ok(Err(_)) = tokio::time::timeout(Duration::from_millis(20), probe.recv(&mut [0])).await {
                    break;
                }
            }
        })
        .await
        .expect("the port is still open");
    }

    /// Abre a porta de novo, com as conexões de antes.
    pub async fn reopen_port(&self) {
        self.socket.send_replace(Some(Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, self.port)).await.unwrap())));
    }

    /// Fecha o túnel aberto.
    pub fn hang_up(&self) {
        let _ = self.orders.send(Order::HangUp);
    }

    /// Para de responder no túnel aberto, sem o fechar.
    pub fn go_silent(&self) {
        let _ = self.orders.send(Order::GoSilent);
    }

    /// Espera o cliente abrir a primeira conexão.
    pub async fn opened(&self) {
        wait_for_one(&self.shared.opened).await;
    }

    /// O cliente já abriu alguma conexão.
    pub fn was_opened(&self) -> bool {
        *self.shared.opened.borrow() > 0
    }

    /// Espera o cliente encerrar a primeira conexão.
    pub async fn closed(&self) {
        wait_for_one(&self.shared.closed).await;
    }
}

async fn wait_for_one(count: &watch::Sender<usize>) {
    tokio::time::timeout(Duration::from_secs(5), count.subscribe().wait_for(|n| *n > 0)).await.expect("timeout waiting for the connection").unwrap();
}

fn spawn_serve(wire: Wire, shared: Arc<Shared>) {
    shared.opened.send_modify(|n| *n += 1);
    tokio::spawn(async move {
        // Em outra task, para um assert que falhe aqui também contar como conexão encerrada.
        let _ = tokio::spawn(serve(wire, shared.clone())).await;
        shared.closed.send_modify(|n| *n += 1);
    });
}

/// Por UDP, entrega cada datagrama à conexão do endereço de onde ele veio; um endereço novo abre outra.
async fn deliver(mut socket: watch::Receiver<Option<Arc<UdpSocket>>>, shared: Arc<Shared>) {
    let mut clients: HashMap<SocketAddr, mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>> = HashMap::new();
    let mut last = None;
    let mut buf = vec![0; 65536];
    loop {
        let current = socket.borrow_and_update().clone();
        let received = async {
            match &current {
                Some(socket) => socket.recv_from(&mut buf).await,
                None => std::future::pending().await,
            }
        };
        let (len, from) = tokio::select! {
            changed = socket.changed() => match changed {
                Ok(()) => continue,
                Err(_) => return,
            },
            // No Windows, o erro é de um cliente que já fechou a porta dele.
            received = received => match received {
                Ok(received) => received,
                Err(_) => continue,
            },
        };
        // Dados de um endereço novo são de um cliente que mudou de rede, e não de uma conexão nova.
        if is_data(&buf[..len]) && !clients.contains_key(&from) {
            match &last {
                Some(tx) if shared.options.floats => drop(clients.insert(from, mpsc::UnboundedSender::clone(tx))),
                _ => continue,
            }
        }
        let client = clients.entry(from).or_insert_with(|| {
            let (tx, packets) = mpsc::unbounded_channel();
            let trouble = || shared.options.lossy.then(Trouble::default);
            let wire = Wire::Udp { socket: socket.clone(), client: from, packets, arrived: VecDeque::new(), inbound: trouble(), outbound: trouble() };
            spawn_serve(wire, shared.clone());
            last = Some(tx.clone());
            tx
        });
        let _ = client.send((from, buf[..len].to_vec()));
    }
}

/// Uma rede ruim sem sorteio: de cada cinco pacotes de controle, perde o primeiro, repete o segundo e entrega o
/// terceiro depois do quarto.
#[derive(Default)]
struct Trouble {
    count: usize,
    held: Option<Vec<u8>>,
}

impl Trouble {
    fn pass(&mut self, packet: Vec<u8>) -> Vec<Vec<u8>> {
        self.count += 1;
        match self.count % 5 {
            1 => Vec::new(),
            2 => vec![packet.clone(), packet],
            3 => {
                self.held = Some(packet);
                Vec::new()
            }
            _ => [Some(packet), self.held.take()].into_iter().flatten().collect(),
        }
    }
}

/// Por onde os pacotes passam.
enum Wire {
    Tcp { stream: TcpStream, buf: Vec<u8> },
    Udp {
        socket: watch::Receiver<Option<Arc<UdpSocket>>>,
        client: SocketAddr,
        packets: mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>,
        /// Os que já passaram pela rede ruim.
        arrived: VecDeque<Vec<u8>>,
        inbound: Option<Trouble>,
        outbound: Option<Trouble>,
    },
}

fn is_data(packet: &[u8]) -> bool {
    matches!(packet[0] >> 3, 6 | 9)
}

impl Wire {
    fn is_udp(&self) -> bool {
        matches!(self, Wire::Udp { .. })
    }

    /// O próximo pacote; None quando o cliente fecha a conexão, o que por UDP não se vê. Pode ser cancelado.
    async fn recv(&mut self) -> Option<Vec<u8>> {
        match self {
            Wire::Tcp { stream, buf } => loop {
                if buf.len() >= 2 {
                    let end = 2 + usize::from(u16::from_be_bytes([buf[0], buf[1]]));
                    if buf.len() >= end {
                        return Some(buf.drain(..end).skip(2).collect());
                    }
                }
                if stream.read_buf(buf).await.ok()? == 0 {
                    return None;
                }
            },
            Wire::Udp { packets, arrived, inbound, client, .. } => loop {
                if let Some(packet) = arrived.pop_front() {
                    return Some(packet);
                }
                let packet;
                (*client, packet) = packets.recv().await?;
                assert!(packet.len() <= MAX_DATAGRAM, "datagram of {} bytes", packet.len());
                match inbound {
                    Some(trouble) if !is_data(&packet) => arrived.extend(trouble.pass(packet)),
                    _ => arrived.push_back(packet),
                }
            },
        }
    }

    async fn send(&mut self, packet: &[u8]) {
        match self {
            Wire::Tcp { stream, .. } => {
                let _ = stream.write_all(&[&(packet.len() as u16).to_be_bytes()[..], packet].concat()).await;
            }
            Wire::Udp { socket, client, outbound, .. } => {
                let packets = match outbound {
                    Some(trouble) if !is_data(packet) => trouble.pass(packet.to_vec()),
                    _ => vec![packet.to_vec()],
                };
                let socket = socket.borrow().clone();
                for packet in packets {
                    if let Some(socket) = &socket {
                        let _ = socket.send_to(&packet, *client).await;
                    }
                }
            }
        }
    }

    /// Fecha só o lado que escreve: fechar com bytes por ler viraria um reset, e não um fim.
    async fn hang_up(&mut self) {
        if let Wire::Tcp { stream, .. } = self {
            let _ = stream.shutdown().await;
        }
    }
}

/// O mesmo pacote com o último bit trocado.
fn forged(packet: &[u8]) -> Vec<u8> {
    let mut packet = packet.to_vec();
    *packet.last_mut().unwrap() ^= 1;
    packet
}

/// A proteção do canal de controle do lado do gateway, com os números em sequência, como num openvpn por TCP.
/// Por UDP eles podem faltar e vir fora de ordem, e o repetido é descartado.
struct Guard {
    key: GatewayKey,
    /// Os 256 bytes em uso; no `tls-crypt-v2`, só depois do primeiro pacote.
    secret: Vec<u8>,
    sent: u32,
    time: u32,
    /// O número e o horário do último pacote do cliente.
    received: Option<(u32, [u8; 4])>,
    udp: bool,
    seen: HashSet<u32>,
}

impl Guard {
    fn new(key: GatewayKey, udp: bool) -> Self {
        Self { key, secret: static_key(), sent: 0, time: 0x6a00_0000, received: None, udp, seen: HashSet::new() }
    }

    /// A metade da chave que cada lado usa para mandar: a do gateway e a do cliente.
    fn halves(&self) -> (&[u8], &[u8]) {
        let (first, second) = self.secret.split_at(128);
        match (self.key.kind, self.key.direction) {
            ("tls-auth", None) => (first, first),
            ("tls-auth", Some(1)) => (second, first),
            _ => (first, second),
        }
    }

    fn mac(&self, half: &[u8]) -> hmac::Key {
        let (algorithm, len) = match (self.key.kind, self.key.digest) {
            ("tls-auth", "SHA1") => (hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, 20),
            ("tls-auth", "SHA384") => (hmac::HMAC_SHA384, 48),
            ("tls-auth", "SHA512") => (hmac::HMAC_SHA512, 64),
            _ => (hmac::HMAC_SHA256, 32),
        };
        hmac::Key::new(algorithm, &half[64..64 + len])
    }

    fn seal(&mut self, packet: &[u8]) -> Vec<u8> {
        self.sent += 1;
        let stamp = [self.sent.to_be_bytes(), self.time.to_be_bytes()].concat();
        let (header, body) = packet.split_at(9);
        let half = self.halves().0;
        let mac = self.mac(half);
        if self.key.kind == "tls-auth" {
            let tag = hmac::sign(&mac, &[&stamp[..], header, body].concat());
            return [header, tag.as_ref(), &stamp, body].concat();
        }
        let tag = hmac::sign(&mac, &[header, &stamp, body].concat());
        [header, &stamp, tag.as_ref(), &aes_ctr(half, tag.as_ref(), body)].concat()
    }

    /// O pacote sem a proteção; None se ele não confere.
    fn open(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let mut packet = packet.to_vec();
        // O reset do `tls-crypt-v2` e o pacote que repete a chave a trazem embrulhada no fim, com o tamanho atrás.
        if self.key.kind == "tls-crypt-v2" && matches!(packet[0] >> 3, 10 | 11) {
            let len = usize::from(u16::from_be_bytes(*packet.last_chunk()?));
            let wrapped = packet.split_off(packet.len().checked_sub(len)?);
            let (tag, content) = (&wrapped[..32], &wrapped[32..len - 2]);
            let content = aes_ctr(&server_key(), tag, content);
            hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, &server_key()[64..96]), &[&wrapped[len - 2..], &content].concat(), tag).ok()?;
            self.secret = content[..256].to_vec();
        }
        let half = self.halves().1;
        let mac = self.mac(half);
        let (header, rest) = packet.split_at_checked(9)?;
        let (stamp, body) = if self.key.kind == "tls-auth" {
            let (tag, rest) = rest.split_at_checked(mac.algorithm().digest_algorithm().output_len())?;
            let (stamp, body) = rest.split_at_checked(8)?;
            hmac::verify(&mac, &[stamp, header, body].concat(), tag).ok()?;
            (stamp, body.to_vec())
        } else {
            let (stamp, rest) = rest.split_at_checked(8)?;
            let (tag, body) = rest.split_at_checked(32)?;
            let body = aes_ctr(half, tag, body);
            hmac::verify(&mac, &[header, stamp, &body].concat(), tag).ok()?;
            (stamp, body)
        };
        let (id, time) = (u32::from_be_bytes(stamp[..4].try_into().unwrap()), stamp[4..].try_into().unwrap());
        let next = match self.received {
            Some((last, _)) => last + 1,
            // O cliente do `tls-crypt-v2` diz com este número que sabe mandar a chave de novo.
            None if self.key.kind == "tls-crypt-v2" => 0x0f00_0000,
            None => 1,
        };
        if self.udp {
            assert!(self.key.kind != "tls-crypt-v2" || id >> 8 == 0x0f_0000, "the reset lost the mark of its number");
            if !self.seen.insert(id) {
                return None;
            }
        } else {
            assert_eq!(id, next, "replay number out of order");
        }
        assert!(self.received.is_none_or(|(_, before)| before == time), "the time of the numbers changed");
        self.received = Some((id, time));
        Some([header, &body].concat())
    }
}

/// O lado do gateway numa conexão.
struct Peer {
    wire: Wire,
    /// A chave que o canal de controle usa; numa renovação, a nova.
    key_id: u8,
    /// Quantos pedidos de chaves novas do cliente ainda ignora.
    deaf_renewals: usize,
    tls: ServerConnection,
    client: [u8; 8],
    next_id: u32,
    /// O próximo número que o cliente deve mandar.
    expected: u32,
    /// Os números que já chegaram, do mais novo para o mais velho.
    received: VecDeque<u32>,
    owes_ack: bool,
    /// Por UDP, os que chegaram antes da vez.
    early: BTreeMap<u32, Vec<u8>>,
    /// Por UDP, os pacotes que o cliente ainda não confirmou, com o número de cada um.
    unacked: Vec<(u32, Vec<u8>)>,
    resend_at: Instant,
    guard: Option<Guard>,
    noisy: bool,
    /// O último pacote de controle mandado, como saiu.
    last: Vec<u8>,
}

impl Peer {
    /// O próximo pacote; None quando o cliente fecha. Pode ser cancelado. Por UDP, enquanto espera, manda de novo
    /// o que falta confirmar.
    async fn recv(&mut self) -> Option<Vec<u8>> {
        loop {
            tokio::select! {
                packet = self.wire.recv() => return packet,
                _ = tokio::time::sleep_until(self.resend_at), if !self.unacked.is_empty() => {
                    self.resend_at = Instant::now() + RESEND;
                    for (_, packet) in self.unacked.clone() {
                        self.send_control(packet).await;
                    }
                }
            }
        }
    }

    /// Manda um pacote numerado, que por UDP é repetido até o cliente o confirmar.
    async fn send_reliable(&mut self, id: u32, packet: Vec<u8>) {
        if self.wire.is_udp() {
            self.resend_at = Instant::now() + RESEND;
            self.unacked.push((id, packet.clone()));
        }
        self.send_control(packet).await;
    }

    /// Protege e manda um pacote de controle.
    async fn send_control(&mut self, packet: Vec<u8>) {
        self.last = self.guard.as_mut().map_or(packet.clone(), |g| g.seal(&packet));
        let packet = self.last.clone();
        if self.noisy {
            self.wire.send(&forged(&packet)).await;
            self.wire.send(&packet).await;
        }
        self.wire.send(&packet).await;
    }

    /// Tira a proteção de um pacote de controle; None se ele não confere.
    fn open(&mut self, packet: Vec<u8>) -> Option<Vec<u8>> {
        match &mut self.guard {
            Some(guard) => guard.open(&packet),
            None => Some(packet),
        }
    }

    /// Manda bytes do TLS em pacotes de controle.
    async fn control(&mut self, tls: &[u8]) {
        for payload in tls.chunks(1000) {
            let packet = [&[4 << 3 | self.key_id][..], &SESSION, &[0], &self.next_id.to_be_bytes(), payload].concat();
            let id = self.next_id;
            self.next_id += 1;
            self.send_reliable(id, packet).await;
        }
    }

    async fn flush(&mut self) {
        let mut out = Vec::new();
        while self.tls.wants_write() {
            self.tls.write_tls(&mut out).unwrap();
        }
        self.control(&out).await;
    }

    async fn say(&mut self, message: &[u8]) {
        self.tls.writer().write_all(message).unwrap();
        self.flush().await;
    }

    /// Confirma o que chegou.
    async fn acknowledge(&mut self) {
        if std::mem::take(&mut self.owes_ack) {
            // O openvpn 2.7 repete as confirmações anteriores, da mais nova para a mais velha; o número 0 é o do reset.
            let numbers: Vec<u8> = self.received.iter().flat_map(|id| id.to_be_bytes()).collect();
            let client = self.client;
            self.send_control([&[5 << 3 | self.key_id][..], &SESSION, &[self.received.len() as u8], &numbers, &client].concat()).await;
        }
    }

    /// Lê um pacote de controle do cliente, a confirmar por `acknowledge`, e devolve os bytes do TLS; vazio se é só confirmação.
    fn accept(&mut self, packet: Vec<u8>) -> Vec<u8> {
        assert!(packet.len() <= 1250, "control packet of {} bytes", packet.len());
        let Some(packet) = self.open(packet) else { return Vec::new() };
        assert_eq!(packet[1..9], self.client, "packet from another session");
        let acks = usize::from(packet[9]);
        assert!(acks <= 8, "{} acks in a packet", acks);
        let mut at = 10 + 4 * acks;
        let numbers: Vec<u32> = packet[10..at].chunks(4).map(|n| u32::from_be_bytes(n.try_into().unwrap())).collect();
        // Cada chave tem os seus números: a confirmação atrasada da anterior não vale para os da nova.
        if packet[0] & 7 == self.key_id {
            self.unacked.retain(|(id, _)| !numbers.contains(id));
        }
        if acks > 0 {
            assert_eq!(packet[at..at + 8], SESSION, "acks for another session");
            at += 8;
        }
        if packet[0] & 7 != self.key_id {
            // Do canal da chave anterior só interessa que não venha nada novo; por UDP, o que foi perdido volta.
            assert!(self.wire.is_udp() || packet[0] >> 3 == 5, "control packet of another key");
            return Vec::new();
        }
        match packet[0] >> 3 {
            // ACK_V1
            5 => {
                assert!(acks > 0 && packet.len() == at, "malformed ack");
                Vec::new()
            }
            // CONTROL_V1, ou CONTROL_WKC_V1 no lugar do primeiro, se o gateway o pediu
            4 | 11 | 3 => {
                let id = u32::from_be_bytes(packet[at..at + 4].try_into().unwrap());
                assert_eq!(packet[0] >> 3 == 3, id == 0, "the first packet of a new key is the reset");
                let resend = self.key_id == 0 && id == 1 && self.guard.as_ref().is_some_and(|g| g.key.resend);
                assert_eq!(packet[0] >> 3 == 11, resend, "wrapped key not asked for, or missing");
                // Por UDP, o openvpn só cria a sessão com a prova de que o cliente recebeu o reset dele.
                if self.key_id == 0 && self.expected == 1 && self.wire.is_udp() && !(id == 1 && numbers.contains(&0)) {
                    return Vec::new();
                }
                assert!(!resend || numbers.contains(&0), "the wrapped key came without the ack");
                if self.wire.is_udp() {
                    assert!(id < self.expected + 4, "more than 4 packets without an ack");
                } else {
                    // O reset pode vir de novo, se o nosso cruzou com ele.
                    assert!(id == self.expected || id == 0, "packet out of order");
                }
                if id >= self.expected {
                    self.early.insert(id, packet[at + 4..].to_vec());
                }
                let mut tls = Vec::new();
                while let Some(payload) = self.early.remove(&self.expected) {
                    tls.extend(payload);
                    self.expected += 1;
                }
                self.received.retain(|seen| *seen != id);
                self.received.push_front(id);
                self.received.truncate(8);
                self.owes_ack = true;
                tls
            }
            // O reset de novo, por UDP: a resposta a ele já é repetida até a confirmação.
            7 | 10 if self.wire.is_udp() => Vec::new(),
            other => panic!("unexpected packet type {}", other),
        }
    }

    /// Passa à chave seguinte, com os números do zero, e manda o reset dela: o pedido ou a resposta ao do cliente.
    async fn renew(&mut self, tls: Arc<ServerConfig>) {
        self.key_id = self.key_id % 7 + 1;
        self.tls = ServerConnection::new(tls).unwrap();
        (self.next_id, self.expected, self.owes_ack) = (1, 0, false);
        self.received.clear();
        self.early.clear();
        self.unacked.clear();
        self.send_reliable(0, [&[3 << 3 | self.key_id][..], &SESSION, &[0], &[0; 4]].concat()).await;
    }

    /// Lê um pacote de controle e devolve a mensagem que ele completou, vazia se nenhuma; None se o TLS falhou. Aí,
    /// como no openvpn, o pacote não ganha uma confirmação à parte: por TCP vai só o alerta; por UDP, nada.
    async fn read(&mut self, packet: Vec<u8>) -> Option<Vec<u8>> {
        let bytes = self.accept(packet);
        let mut unread = &bytes[..];
        let mut message = Vec::new();
        while !unread.is_empty() {
            self.tls.read_tls(&mut unread).unwrap();
            let processed = self.tls.process_new_packets();
            if processed.is_err() {
                if !self.wire.is_udp() {
                    self.flush().await;
                }
                return None;
            }
            self.acknowledge().await;
            self.flush().await;
            let _ = self.tls.reader().read_to_end(&mut message);
        }
        self.acknowledge().await;
        Some(message)
    }

    /// Espera a próxima mensagem do cliente no canal de controle.
    async fn message(&mut self) -> Option<Vec<u8>> {
        loop {
            let packet = self.recv().await?;
            let message = self.read(packet).await?;
            if !message.is_empty() {
                return Some(message);
            }
        }
    }

    /// Lê sem responder até o cliente fechar.
    async fn stay_mute(&mut self) -> Option<()> {
        while self.wire.recv().await.is_some() {}
        None
    }
}

/// Um texto da mensagem de chaves: o tamanho, que conta o NUL do fim, e os bytes.
fn take_text(rest: &mut &[u8]) -> String {
    let len = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
    let text = &rest[2..2 + len];
    *rest = &rest[2 + len..];
    assert!(text.is_empty() || text.last() == Some(&0), "text without the final NUL");
    String::from_utf8(text.strip_suffix(b"\0").unwrap_or_default().to_vec()).unwrap()
}

/// Lê a mensagem de chaves do cliente, guarda o login dela e devolve a fonte de chaves, com se o login é aceito e a
/// resposta marcada para ele.
fn take_keys(message: &[u8], peer: &Peer, shared: &Shared) -> (KeySource, bool, Option<Answer>) {
    assert_eq!(message[..5], [0, 0, 0, 0, 2], "unknown key method");
    let source = KeySource {
        pre_master: message[5..53].try_into().unwrap(),
        random1: message[53..85].try_into().unwrap(),
        random2: message[85..117].try_into().unwrap(),
    };
    let mut rest = &message[117..];
    let login = ClientLogin {
        options: take_text(&mut rest),
        username: take_text(&mut rest),
        password: take_text(&mut rest),
        peer_info: take_text(&mut rest),
        certificate: peer.tls.peer_certificates().is_some(),
    };
    assert!(rest.is_empty(), "bytes after the key message");
    let accepted = !shared.options.password || (login.username == USERNAME && login.password == PASSWORD);
    let mut logins = shared.logins.lock().unwrap();
    logins.push(login);
    (source, accepted, shared.options.answers.get(logins.len() - 1).copied())
}

const OURS: KeySource = KeySource { pre_master: [0; 48], random1: [0x51; 32], random2: [0x52; 32] };

/// A mensagem de chaves do gateway.
fn our_keys(options: &OpenVpnOptions) -> Vec<u8> {
    let cipher = if options.line_cipher.is_empty() { String::new() } else { format!(",cipher {}", options.line_cipher) };
    let line = format!("V4,dev-type tun{},keysize 128\0", cipher);
    [&[0, 0, 0, 0, 2][..], &OURS.random1, &OURS.random2, &[0, line.len() as u8], line.as_bytes()].concat()
}

/// O canal de dados da chave que o canal de controle acabou de negociar.
fn data_channel(peer: &Peer, source: &KeySource, push: &str, options: &OpenVpnOptions) -> Data {
    let material = if push.contains("tls-ekm") {
        peer.tls.export_keying_material([0; 256], b"EXPORTER-OpenVPN-datakeys", None).unwrap()
    } else {
        keys::from_sources(source, &OURS, &peer.client, &SESSION)
    };
    Data::new(push, &material, options, peer.key_id)
}

async fn serve(wire: Wire, shared: Arc<Shared>) -> Option<()> {
    let options = &shared.options;
    let mut peer = Peer {
        key_id: 0,
        deaf_renewals: options.deaf_renewals,
        tls: ServerConnection::new(shared.tls.clone()).unwrap(),
        client: [0; 8],
        next_id: 1,
        expected: 1,
        received: VecDeque::from([0]),
        owes_ack: false,
        early: BTreeMap::new(),
        unacked: Vec::new(),
        resend_at: Instant::now(),
        guard: options.control_key.clone().map(|key| Guard::new(key, wire.is_udp())),
        wire,
        noisy: options.noisy,
        last: Vec::new(),
    };
    // Pedido de sessão nova: tipo 7, ou 10 no `tls-crypt-v2`, sem confirmação, número 0.
    let reset = peer.recv().await?;
    let Some(reset) = peer.open(reset) else {
        // Com a chave errada, o openvpn fecha a conexão por TCP; por UDP, ele se cala.
        return if options.udp || options.mute == Some(Mute::Reset) { peer.stay_mute().await } else { None };
    };
    let key = options.control_key.as_ref();
    let op = if key.is_some_and(|k| k.kind == "tls-crypt-v2") { 10 } else { 7 };
    assert_eq!((reset.len(), reset[0], &reset[9..]), (14, op << 3, &[0; 5][..]), "malformed reset");
    peer.client.copy_from_slice(&reset[1..9]);
    if options.mute == Some(Mute::Reset) {
        return peer.stay_mute().await;
    }
    let client = peer.client;
    // A resposta, tipo 8, confirma o pedido e é a de número 0.
    // O conteúdo, só no `tls-crypt-v2`: tipo 1, 2 bytes, e o bit que pede a chave de novo.
    let flags: &[u8] = if key.is_some_and(|k| k.resend) { &[0, 1, 0, 2, 0, 1] } else { &[] };
    peer.send_reliable(0, [&[8 << 3][..], &SESSION, &[1], &[0; 4], &client, &[0; 4], flags].concat()).await;
    if options.mute == Some(Mute::Tls) {
        return peer.stay_mute().await;
    }
    if let Some(answer) = options.raw_tls {
        loop {
            let packet = peer.recv().await?;
            let tls = peer.accept(packet);
            peer.acknowledge().await;
            if !tls.is_empty() {
                peer.control(answer).await;
            }
        }
    }

    let message = peer.message().await?;
    let (source, accepted, answer) = take_keys(&message, &peer, &shared);
    if options.hang_up {
        peer.wire.hang_up().await;
        return peer.stay_mute().await;
    }
    if options.mute == Some(Mute::Keys) {
        return peer.stay_mute().await;
    }
    peer.say(&our_keys(options)).await;

    let refused_at_once = !accepted && options.refuse_at_once;
    while !refused_at_once && peer.message().await? != b"PUSH_REQUEST\0" {}
    if options.mute == Some(Mute::Push) {
        return peer.stay_mute().await;
    }
    match answer {
        Some(Answer::Say(message)) => {
            peer.say(&[message.as_bytes(), b"\0"].concat()).await;
            return peer.stay_mute().await;
        }
        Some(Answer::Silence) => return peer.stay_mute().await,
        Some(Answer::HangUp) => {
            peer.wire.hang_up().await;
            return peer.stay_mute().await;
        }
        Some(Answer::AcceptLate) => while peer.message().await? != b"PUSH_REQUEST\0" {},
        Some(Answer::Accept) | None => {}
    }
    if !accepted {
        peer.say(b"AUTH_FAILED\0").await;
        if options.slam {
            return None;
        }
        return peer.stay_mute().await;
    }
    for part in &options.push {
        peer.say(&[part.as_bytes(), b"\0"].concat()).await;
    }

    let push = options.push.join(",");
    // O da última chave e o da anterior.
    let mut data = data_channel(&peer, &source, &push, options);
    let mut old: Option<Data> = None;
    shared.tunnels.send_modify(|n| *n += 1);
    let mut newer = shared.tunnels.subscribe();
    let mut orders = shared.orders.lock().await;
    loop {
        tokio::select! {
            _ = newer.changed() => {
                drop(orders);
                return peer.stay_mute().await;
            }
            packet = peer.recv() => {
                let packet = packet?;
                if is_data(&packet) {
                    let id = packet[0] & 7;
                    let data = if id == data.key_id { &mut data } else { old.as_mut().filter(|old| old.key_id == id).expect("data with a forgotten key") };
                    shared.data_keys.lock().unwrap().push(id);
                    let _ = shared.from_client.send(data.open(packet, options.udp));
                    continue;
                }
                // O pedido de chaves novas do cliente, salvo se ele cruzou com o nosso ou é o mesmo de novo.
                if packet[0] == 3 << 3 | (data.key_id % 7 + 1) && peer.key_id == data.key_id {
                    if peer.deaf_renewals > 0 {
                        // Sem conferir nada, e por isso só sem a proteção de uma chave.
                        peer.deaf_renewals -= 1;
                        continue;
                    }
                    // Como no openvpn, a chave anterior sai quando outra começa.
                    old = None;
                    peer.renew(shared.renewal_tls.clone()).await;
                }
                let message = peer.read(packet).await?;
                if message.starts_with(&[0; 4]) {
                    let (source, accepted, answer) = take_keys(&message, &peer, &shared);
                    match answer {
                        Some(Answer::Silence) => continue,
                        Some(Answer::HangUp) => {
                            drop(orders);
                            peer.wire.hang_up().await;
                            return peer.stay_mute().await;
                        }
                        _ => {}
                    }
                    peer.say(&our_keys(options)).await;
                    match answer {
                        Some(Answer::Say(message)) => peer.say(&[message.as_bytes(), b"\0"].concat()).await,
                        _ if !accepted => peer.say(b"AUTH_FAILED\0").await,
                        _ => old = Some(std::mem::replace(&mut data, data_channel(&peer, &source, &push, options))),
                    }
                    continue;
                }
                // O `PUSH_REQUEST` repetido antes da resposta ainda pode chegar.
                if !message.is_empty() && message != b"PUSH_REQUEST\0" {
                    let _ = shared.from_client.send(message);
                }
            }
            Some(order) = orders.recv() => match order {
                Order::Ip(ip) => {
                    // Por UDP, o cliente só tem a chave nova depois de confirmar o que a trouxe.
                    let data = old.as_mut().filter(|_| !peer.unacked.is_empty()).unwrap_or(&mut data);
                    peer.wire.send(&data.seal(&ip)).await;
                }
                Order::Twice(ip) => {
                    let packet = data.seal(&ip);
                    peer.wire.send(&packet).await;
                    peer.wire.send(&packet).await;
                }
                Order::Unframed(content) => peer.wire.send(&data.seal_raw(&content)).await,
                Order::BadCbc => {
                    for packet in data.bad_cbc() {
                        peer.wire.send(&packet).await;
                    }
                }
                Order::Say(message) => peer.say(&[message.as_bytes(), b"\0"].concat()).await,
                Order::OldKeyIp(ip) => peer.wire.send(&old.as_mut().expect("no old key").seal(&ip)).await,
                // Com a do cliente já em curso, é a mesma.
                Order::Renew if peer.key_id != data.key_id => {}
                Order::Renew => {
                    old = None;
                    peer.renew(shared.renewal_tls.clone()).await;
                }
                Order::Stale => {
                    let (forged, sent) = (forged(&peer.last), peer.last.clone());
                    peer.wire.send(&forged).await;
                    peer.wire.send(&sent).await;
                    if let Some(guard) = &mut peer.guard {
                        // Uma confirmação do reset, com número que o cliente ainda não viu.
                        guard.time -= 1;
                        let old = guard.seal(&[&[5 << 3][..], &SESSION, &[1], &[0; 4], &peer.client].concat());
                        guard.time += 1;
                        peer.wire.send(&old).await;
                    }
                },
                Order::RestartNumbers => {
                    let guard = peer.guard.as_mut().unwrap();
                    (guard.time, guard.sent) = (guard.time + 1, 0);
                }
                Order::GoSilent => {
                    drop(orders);
                    // Sem nem ler: por TCP, a fila do cliente enche.
                    return std::future::pending().await;
                }
                Order::HangUp => {
                    drop(orders);
                    peer.wire.hang_up().await;
                    return peer.stay_mute().await;
                }
            }
        }
    }
}

/// O canal de dados do lado do gateway.
struct Data {
    key_id: u8,
    cipher: String,
    digest: hmac::Algorithm,
    framing: &'static str,
    /// O material de cada sentido: 64 bytes de cifra e 64 de autenticação.
    from_client: Vec<u8>,
    to_client: Vec<u8>,
    /// Tipo 9 com o id que o gateway deu ao cliente, ou o tipo 6, sem ele.
    header: Vec<u8>,
    received: u32,
    sent: u32,
    /// Em CBC, o vetor inicial do último pacote do cliente, que nunca se repete.
    last_iv: Vec<u8>,
}

impl Data {
    fn new(push: &str, material: &[u8; 256], options: &OpenVpnOptions, key_id: u8) -> Self {
        let cipher = push.split(',').find_map(|o| o.strip_prefix("cipher ")).unwrap_or(options.cipher).to_string();
        let digest = match options.digest {
            "SHA1" => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            "SHA256" => hmac::HMAC_SHA256,
            "SHA384" => hmac::HMAC_SHA384,
            "SHA512" => hmac::HMAC_SHA512,
            other => panic!("unknown digest {}", other),
        };
        assert!(["", "lzo", "stub", "stub-v2"].contains(&options.framing), "unknown framing {}", options.framing);
        let header = if push.contains("peer-id 7") { vec![9 << 3 | key_id, 0, 0, 7] } else { vec![6 << 3 | key_id] };
        let (from_client, to_client) = (material[..128].to_vec(), material[128..].to_vec());
        Self { key_id, cipher, digest, framing: options.framing, from_client, to_client, header, received: 0, sent: 0, last_iv: Vec::new() }
    }

    fn is_cbc(&self) -> bool {
        self.cipher.ends_with("-CBC")
    }

    /// O HMAC só usa o começo do material de autenticação, do tamanho do digest.
    fn mac(&self, half: &[u8]) -> hmac::Key {
        hmac::Key::new(self.digest, &half[64..64 + self.digest.digest_algorithm().output_len()])
    }

    fn open(&mut self, packet: Vec<u8>, may_lose: bool) -> Vec<u8> {
        let rest = packet.strip_prefix(&self.header[..]).expect("unexpected data header");
        let (id, content) = if self.is_cbc() { self.open_cbc(rest) } else { self.open_aead(rest) };
        let number = u32::from_be_bytes(id);
        assert!(if may_lose { number > self.received } else { number == self.received + 1 }, "packet number out of order");
        self.received = number;
        match self.framing {
            // Um byte na frente.
            "lzo" => content.strip_prefix(&[0xfa]).expect("no comp-lzo framing").to_vec(),
            // Um byte no lugar do primeiro, que vai para o fim.
            "stub" => {
                let rest = content.strip_prefix(&[0xfb]).expect("no compress framing");
                [&rest[rest.len() - 1..], &rest[..rest.len() - 1]].concat()
            }
            // Nada, salvo se o conteúdo começasse com a marca dele.
            _ => {
                assert!(content[0] != 0x50, "compressed");
                content
            }
        }
    }

    fn seal(&mut self, content: &[u8]) -> Vec<u8> {
        let framed = match self.framing {
            "lzo" => [&[0xfa], content].concat(),
            "stub" => [&[0xfb], &content[1..], &content[..1]].concat(),
            _ => content.to_vec(),
        };
        self.seal_raw(&framed)
    }

    fn seal_raw(&mut self, content: &[u8]) -> Vec<u8> {
        self.sent += 1;
        let id = self.sent.to_be_bytes();
        if self.is_cbc() {
            return self.seal_cbc(&self.encrypt_cbc(&[&id[..], content].concat()));
        }
        let (tag, sealed) = self.aead(&self.to_client, id, content, None);
        [&self.header[..], &id, &tag, &sealed].concat()
    }

    /// O IV, sempre o mesmo, e o texto cifrado.
    fn encrypt_cbc(&self, text: &[u8]) -> Vec<u8> {
        let iv = [0x3c; 16];
        [&iv[..], &aes_cbc(&self.cipher, &self.to_client, &iv, text, true)].concat()
    }

    /// Autenticação, IV e o texto cifrado, nesta ordem; o cabeçalho não é autenticado.
    fn seal_cbc(&self, iv_and_text: &[u8]) -> Vec<u8> {
        [&self.header[..], hmac::sign(&self.mac(&self.to_client), iv_and_text).as_ref(), iv_and_text].concat()
    }

    /// O número vem dentro do texto claro.
    fn open_cbc(&mut self, rest: &[u8]) -> ([u8; 4], Vec<u8>) {
        let (tag, body) = rest.split_at(self.digest.digest_algorithm().output_len());
        hmac::verify(&self.mac(&self.from_client), body, tag).expect("forged packet");
        let (iv, text) = body.split_at(16);
        assert_ne!(std::mem::replace(&mut self.last_iv, iv.to_vec()), iv, "repeated IV");
        let text = aes_cbc(&self.cipher, &self.from_client, iv, text, false);
        (text[..4].try_into().unwrap(), text[4..].to_vec())
    }

    /// Número, autenticação e o conteúdo cifrado, nesta ordem.
    fn open_aead(&self, rest: &[u8]) -> ([u8; 4], Vec<u8>) {
        let id = rest[..4].try_into().unwrap();
        (id, self.aead(&self.from_client, id, &rest[20..], Some(&rest[4..20])).1)
    }

    /// Cifra ou, com `tag`, decifra; devolve a autenticação e o resultado. Com o id do par, o cabeçalho também é autenticado.
    fn aead(&self, half: &[u8], id: [u8; 4], text: &[u8], tag: Option<&[u8]>) -> (Vec<u8>, Vec<u8>) {
        let nonce: [u8; 12] = [&id[..], &half[64..72]].concat().try_into().unwrap();
        let aad = if self.header.len() == 4 { [&self.header[..], &id].concat() } else { id.to_vec() };
        let mut text = text.to_vec();
        let algorithm = match &self.cipher[..] {
            "AES-256-GCM" => &AES_256_GCM,
            "AES-128-GCM" => &AES_128_GCM,
            "CHACHA20-POLY1305" => &CHACHA20_POLY1305,
            // O ring não tem esta.
            "AES-192-GCM" => {
                let key = aes_gcm::AesGcm::<aes::Aes192, aes_gcm::aead::consts::U12>::new_from_slice(&half[..24]).unwrap();
                let tag = match tag {
                    Some(tag) => {
                        key.decrypt_in_place_detached(&nonce.into(), &aad, &mut text, tag.into()).expect("forged packet");
                        tag.to_vec()
                    }
                    None => key.encrypt_in_place_detached(&nonce.into(), &aad, &mut text).unwrap().to_vec(),
                };
                return (tag, text);
            }
            other => panic!("unknown cipher {}", other),
        };
        let key = LessSafeKey::new(UnboundKey::new(algorithm, &half[..algorithm.key_len()]).unwrap());
        let nonce = Nonce::assume_unique_for_key(nonce);
        let Some(tag) = tag else {
            let tag = key.seal_in_place_separate_tag(nonce, Aad::from(aad), &mut text).unwrap();
            return (tag.as_ref().to_vec(), text);
        };
        // O ring espera a autenticação no fim.
        let mut sealed = [&text, tag].concat();
        (tag.to_vec(), key.open_in_place(nonce, Aad::from(aad), &mut sealed).expect("forged packet").to_vec())
    }

    fn bad_cbc(&mut self) -> Vec<Vec<u8>> {
        let good = self.encrypt_cbc(b"0123 a content that is long enough");
        let sealed = self.seal_cbc(&good);
        // O corpo intacto: só a conferência do HMAC o pega, e não o preenchimento.
        let mut other_mac = sealed.clone();
        other_mac[self.header.len()] ^= 1;
        vec![
            // Autênticos: cortado no meio de um bloco, sem nenhum bloco, sem o IV, e sem o último bloco, o do preenchimento.
            self.seal_cbc(&good[..good.len() - 1]),
            self.seal_cbc(&good[..16]),
            self.seal_cbc(&good[..3]),
            self.seal_cbc(&good[..good.len() - 16]),
            // Autêntico, mas curto demais para ter um número.
            self.seal_cbc(&self.encrypt_cbc(b"abc")),
            // Com a autenticação errada, e cortados antes do fim dela.
            forged(&sealed),
            other_mac,
            sealed[..self.header.len() + 5].to_vec(),
            self.header.clone(),
        ]
    }
}

/// Cifra ou decifra com o começo do material.
fn aes_cbc(cipher: &str, key: &[u8], iv: &[u8], text: &[u8], encrypt: bool) -> Vec<u8> {
    fn run<C: BlockCipher + BlockEncrypt + BlockDecrypt + KeyInit>(key: &[u8], iv: &[u8], text: &[u8], encrypt: bool) -> Vec<u8> {
        if encrypt {
            return cbc::Encryptor::<C>::new_from_slices(key, iv).unwrap().encrypt_padded_vec_mut::<Pkcs7>(text);
        }
        cbc::Decryptor::<C>::new_from_slices(key, iv).unwrap().decrypt_padded_vec_mut::<Pkcs7>(text).expect("bad padding")
    }
    match cipher {
        "AES-128-CBC" => run::<aes::Aes128>(&key[..16], iv, text, encrypt),
        "AES-192-CBC" => run::<aes::Aes192>(&key[..24], iv, text, encrypt),
        "AES-256-CBC" => run::<aes::Aes256>(&key[..32], iv, text, encrypt),
        other => panic!("unknown cipher {}", other),
    }
}

/// O gateway da Sessão do `windows/network-drop.sh openvpn`, como o `gateway_for_the_vm` do Fortinet. Aceita qualquer login,
/// porque a senha que o teste de dentro da VM manda é a do Fortinet.
#[tokio::test]
#[ignore = "started by windows/network-drop.sh"]
async fn gateway_for_the_vm() {
    serve_the_vm(true).await;
}

/// O do `windows/network-drop.sh openvpn-tcp`. Renova as chaves sem parar e nunca usa as novas: se a queda da rede passasse por
/// conexão fechada pelo gateway, contaria como senha recusada, e a Sessão não voltaria.
#[tokio::test]
#[ignore = "started by windows/network-drop.sh"]
async fn tcp_gateway_for_the_vm() {
    serve_the_vm(false).await;
}

async fn serve_the_vm(udp: bool) {
    let Some(file) = std::env::var_os(super::fake_gateway::VM_PROFILE_ENV) else { return };
    // Com o `ping` curto, as duas quedas cabem no prazo do script.
    let push = vec![PUSH.replace("ping 10,", "ping 3,")];
    let gw = FakeOpenVpn::start(OpenVpnOptions { udp, floats: udp, push, ..Default::default() }).await;
    let mut profile = gw.profile();
    // O loopback do Mac, visto da VM.
    profile["host"] = json!("10.0.2.2");
    profile["openvpn"]["remotes"][0]["host"] = json!("10.0.2.2");
    std::fs::write(file, profile.to_string()).unwrap();
    for _ in 0..3000 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if !udp {
            gw.renew_keys();
        }
    }
}
