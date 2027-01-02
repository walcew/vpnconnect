//! O Engine diante do servidor openvpn da comunidade, que não saiu da nossa leitura do protocolo. Cada teste sobe
//! os servidores dele em contêineres, com certificados feitos na hora, e fala com eles pela sessão do Helper, com o
//! `FakeOs`. Pede só um docker; `interop/Dockerfile` tem a receita da imagem.

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use rcgen::ExtendedKeyUsagePurpose;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::*;
use crate::net::Packets;

const LABEL: &str = "vpnconnect=openvpn-interop";
/// O endereço do servidor dentro do túnel.
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 8, 0, 1);
/// O que o contêiner põe no log se o servidor sair, como numa configuração inválida.
const EXITED: &str = "openvpn-exited";
/// O que toda configuração tem; o `verb 6` põe no log cada pacote, com o tipo dele.
const BASE: &str = "port 1194\ndev tun\nserver 10.8.0.0 255.255.255.0\ndh none\nkeepalive 10 60\nverb 6\n";

/// O maior datagrama que uma rede física de 1492, a do PPPoE, leva inteiro.
const MAX_DATAGRAM: usize = 1464;
/// O lado de dentro do contêiner do `relay`: datagramas pela stdin e pela stdout, cada um atrás do tamanho dele.
const RELAY: &str = r#"
import socket, sys, threading
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.connect(("127.0.0.1", 1194))
def back():
    while True:
        packet = server.recv(65535)
        sys.stdout.buffer.write(len(packet).to_bytes(2, "big") + packet)
        sys.stdout.buffer.flush()
threading.Thread(target=back, daemon=True).start()
while size := sys.stdin.buffer.read(2):
    server.send(sys.stdin.buffer.read(int.from_bytes(size, "big")))
"#;

/// O código que o servidor espera nos cenários que o pedem.
const CODE: &str = "482913";
/// Decide os logins pela interface de gerência do servidor, que existe nas duas versões. À senha, responde com o `FIRST`; o
/// código certo, com o usuário do pedido, entra, e qualquer outra coisa é recusada. Numa renovação, leva 2 s para decidir.
const MANAGER: &str = r#"
import socket, time
while True:
    try:
        server = socket.create_connection(("127.0.0.1", 7505))
        break
    except OSError:
        time.sleep(0.05)
for line in server.makefile(encoding="utf-8"):
    kind, _, rest = line.strip().partition(",")
    if kind in (">CLIENT:CONNECT", ">CLIENT:REAUTH"):
        login, env, wait = rest.replace(",", " "), {}, 2 if kind == ">CLIENT:REAUTH" else 0
    elif rest == "END" and login:
        answer = {
            ("ana.souza", "T0ken do t\u00fanel!"): "FIRST",
            ("ana.code", "CRV1::St4te::482913"): "client-auth-nt LOGIN",
        }.get((env["username"], env["password"]), 'client-deny LOGIN "wrong"')
        time.sleep(wait)
        server.sendall((answer.replace("LOGIN", login) + "\n").encode())
        login = None
    elif kind == ">CLIENT:ENV":
        name, _, value = rest.partition("=")
        env[name] = value
"#;
/// Encerra o cliente pela interface de gerência; o argumento é o que vem depois do id dele no `client-kill`.
const KILLER: &str = r#"
import socket, sys
server = socket.create_connection(("127.0.0.1", 7505))
lines = server.makefile(encoding="utf-8")
server.sendall(b"status 2\n")
for line in lines:
    fields = line.strip().split(",")
    if fields[:2] == ["HEADER", "CLIENT_LIST"]:
        at = fields.index("Client ID") - 1
    elif fields[0] == "CLIENT_LIST":
        client = fields[at]
    elif fields[0] == "END":
        break
server.sendall(f"client-kill {client} {sys.argv[1]}\n".encode())
assert lines.readline().startswith("SUCCESS")
"#;
/// As linhas do servidor que deixam o login com o `MANAGER`.
const MANAGED: &str = "management 127.0.0.1 7505\nmanagement-client-auth";
/// O pedido do código, como o `FIRST` do `MANAGER`; `YW5hLmNvZGU=` é `ana.code`.
const ASK_CODE: &str = "client-deny LOGIN \"code\" \"CRV1:R,E:St4te:YW5hLmNvZGU=:Enter the code\"";

/// Uma versão do servidor.
struct Version {
    number: &'static str,
    /// O SHA-256 do tarball oficial.
    sha256: &'static str,
    /// Um Alpine com um OpenSSL que esta versão aceita.
    alpine: &'static str,
    /// Tira as chaves do exportador do TLS; sem isso, saem da PRF.
    exporter: bool,
    built: OnceLock<()>,
}

/// A estável de hoje.
static STABLE: Version = Version {
    number: "2.7.10",
    sha256: "0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63",
    alpine: "3.25",
    exporter: true,
    built: OnceLock::new(),
};
/// A última 2.4, das que ainda existem em firewalls.
static OLD: Version = Version {
    number: "2.4.12",
    sha256: "66952d9c95490e5875f04c9f8fa313b5e816d1b7b4d6cda3fb2ff749ad405dee",
    alpine: "3.16",
    exporter: false,
    built: OnceLock::new(),
};

impl Version {
    /// A imagem desta versão, montada na primeira vez e depois tirada do cache do docker.
    fn image(&self) -> String {
        let image = format!("vpnconnect-openvpn-interop:{}", self.number);
        self.built.get_or_init(|| {
            let args = [("VERSION", self.number), ("SHA256", self.sha256), ("ALPINE", self.alpine)].map(|(k, v)| format!("--build-arg={}={}", k, v));
            let mut build = docker(&["build", "--label", LABEL, "--tag", &image]).args(args).arg("-").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("docker is needed");
            build.stdin.take().unwrap().write_all(include_bytes!("interop/Dockerfile")).unwrap();
            let output = build.wait_with_output().unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        });
        image
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Login {
    Certificate,
    Password,
    Both,
}

/// Uma configuração do servidor e o que o Profile tem de diferente para ela.
#[derive(Clone, Copy)]
struct Scenario {
    name: &'static str,
    versions: &'static [&'static Version],
    login: Login,
    /// A senha que o servidor espera na mensagem de chaves.
    password: &'static str,
    /// O `FIRST` do `MANAGER`, quando é ele quem decide o login.
    first: &'static str,
    /// Linhas da configuração do servidor, depois do que todas têm.
    server: &'static str,
    /// Muda o corpo do `connect`.
    client: fn(&mut Value),
    /// A cifra que o servidor tem de registrar.
    cipher: Option<&'static str>,
    /// Textos de uma mesma linha que o log dele tem de ter.
    logs: &'static [&'static str],
    /// Um que não pode ter.
    never_logs: Option<&'static str>,
}

impl Scenario {
    /// Cada versão por TCP e por UDP.
    fn runs(&self) -> impl Iterator<Item = (&'static Version, bool)> {
        self.versions.iter().flat_map(|version| [(*version, false), (*version, true)])
    }
}

const PLAIN: Scenario = Scenario { name: "certificate", versions: &[&STABLE, &OLD], login: Login::Certificate, password: PASSWORD, first: "", server: "", client: |_| {}, cipher: None, logs: &[], never_logs: None };

/// O login por senha que o `MANAGER` decide, e que pede o código.
const CODE_LOGIN: Scenario = Scenario { name: "code during the login", server: MANAGED, first: ASK_CODE, client: |cmd| cmd["profile"]["auth"] = json!("password"), ..PLAIN };

/// Os cenários em que só importa conectar, trocar pacotes e desconectar. Os que conferem mais têm um teste próprio.
const SCENARIOS: &[Scenario] = &[
    PLAIN,
    Scenario { name: "password", login: Login::Password, ..PLAIN },
    Scenario { name: "certificate and password", login: Login::Both, ..PLAIN },
    // `base64` da senha e do código.
    Scenario {
        name: "static-challenge",
        login: Login::Password,
        password: "SCRV1:VDBrZW4gZG8gdMO6bmVsIQ==:NDgyOTEz",
        client: |cmd| {
            set(cmd, "static_challenge", json!({"text": "Code", "echo": true}));
            cmd["otp"] = json!(CODE);
        },
        ..PLAIN
    },
    CODE_LOGIN,
    Scenario { name: "TLS 1.2", server: "tls-version-max 1.2", ..PLAIN },
    Scenario { name: "AES-128-GCM", cipher: Some("AES-128-GCM"), server: "ncp-ciphers AES-128-GCM", ..PLAIN },
    Scenario {
        name: "no cipher negotiation",
        cipher: Some("AES-128-GCM"),
        versions: ONLY_OLD,
        server: "ncp-disable\ncipher AES-128-GCM\ntopology subnet",
        client: |cmd| cmd["profile"]["openvpn"]["cipher"] = json!("AES-128-GCM"),
        ..PLAIN
    },
    // As outras cifras: cada uma, e cada digest do CBC.
    Scenario { name: "CHACHA20-POLY1305", cipher: Some("CHACHA20-POLY1305"), versions: ONLY_STABLE, server: "data-ciphers CHACHA20-POLY1305", ..PLAIN },
    Scenario { name: "AES-192-GCM", cipher: Some("AES-192-GCM"), server: "ncp-ciphers AES-192-GCM", client: |cmd| set_cipher(cmd, "AES-192-GCM", "SHA1"), ..PLAIN },
    Scenario {
        name: "AES-128-CBC with SHA-1",
        cipher: Some("AES-128-CBC"),
        server: "ncp-ciphers AES-128-CBC\ncipher AES-128-CBC",
        client: |cmd| set_cipher(cmd, "AES-128-CBC", "SHA1"),
        ..PLAIN
    },
    Scenario {
        name: "AES-192-CBC with SHA-256",
        cipher: Some("AES-192-CBC"),
        server: "ncp-ciphers AES-192-CBC\ncipher AES-192-CBC\nauth SHA256",
        client: |cmd| set_cipher(cmd, "AES-192-CBC", "SHA256"),
        ..PLAIN
    },
    Scenario {
        name: "AES-256-CBC with SHA-384",
        cipher: Some("AES-256-CBC"),
        server: "ncp-ciphers AES-256-CBC\ncipher AES-256-CBC\nauth SHA384",
        client: |cmd| set_cipher(cmd, "AES-256-CBC", "SHA384"),
        ..PLAIN
    },
    Scenario {
        name: "AES-256-CBC with SHA-512",
        cipher: Some("AES-256-CBC"),
        server: "ncp-ciphers AES-256-CBC\ncipher AES-256-CBC\nauth SHA512",
        client: |cmd| set_cipher(cmd, "AES-256-CBC", "SHA512"),
        ..PLAIN
    },
    // O servidor escolhe o CBC de um cliente que também oferece as AES-GCM.
    Scenario {
        name: "AES-256-CBC picked by the server",
        cipher: Some("AES-256-CBC"),
        server: "ncp-ciphers AES-256-CBC\ncipher AES-256-CBC",
        client: |cmd| set(cmd, "cipher", json!("AES-256-CBC")),
        ..PLAIN
    },
    Scenario {
        name: "AES-256-CBC, no cipher negotiation",
        cipher: Some("AES-256-CBC"),
        versions: ONLY_OLD,
        server: "ncp-disable\ncipher AES-256-CBC\nauth SHA256",
        client: |cmd| {
            set(cmd, "cipher", json!("AES-256-CBC"));
            set(cmd, "auth", json!("SHA256"));
        },
        ..PLAIN
    },
    // Os arquivos sem `cipher` nem `data-ciphers-fallback`: o 2.4 usa a dele, que aqui é a do arquivo.
    Scenario {
        name: "AES-256-CBC, no cipher negotiation and no fallback",
        cipher: Some("AES-256-CBC"),
        versions: ONLY_OLD,
        server: "ncp-disable\ncipher AES-256-CBC",
        client: |cmd| set(cmd, "data_ciphers", json!(["AES-256-CBC"])),
        ..PLAIN
    },
    // Ele passa à da nossa linha, diga a dele uma cifra fora do arquivo (BF-CBC) ou uma dele.
    Scenario { name: "AES-256-GCM, no fallback", cipher: Some("AES-256-GCM"), versions: ONLY_OLD, client: |cmd| set(cmd, "data_ciphers", json!(["AES-256-GCM"])), ..PLAIN },
    Scenario {
        name: "AES-256-GCM instead of the AES-256-CBC of the server, no fallback",
        cipher: Some("AES-256-GCM"),
        versions: ONLY_OLD,
        server: "cipher AES-256-CBC",
        client: |cmd| set(cmd, "data_ciphers", json!(["AES-256-GCM", "AES-256-CBC"])),
        ..PLAIN
    },
    // A da nossa linha, o ChaCha20, não está na lista padrão do 2.4: ele fica com a dele.
    Scenario {
        name: "AES-192-GCM of the server, no fallback",
        cipher: Some("AES-192-GCM"),
        versions: ONLY_OLD,
        server: "cipher AES-192-GCM",
        client: |cmd| set(cmd, "data_ciphers", json!(["CHACHA20-POLY1305", "AES-192-GCM"])),
        ..PLAIN
    },
    // A de reserva do arquivo ficou para trás: o 2.4 usa a dele, que o arquivo também lista.
    Scenario {
        name: "AES-256-GCM of the server instead of the fallback",
        cipher: Some("AES-256-GCM"),
        versions: ONLY_OLD,
        server: "cipher AES-256-GCM",
        client: |cmd| {
            set(cmd, "data_ciphers", json!(["AES-256-GCM"]));
            set(cmd, "cipher", json!("AES-256-CBC"));
        },
        ..PLAIN
    },
    Scenario {
        name: "AES-128-GCM of the server instead of the fallback",
        cipher: Some("AES-128-GCM"),
        versions: ONLY_OLD,
        server: "cipher AES-128-GCM",
        client: |cmd| {
            set(cmd, "data_ciphers", json!(["AES-128-GCM"]));
            set(cmd, "cipher", json!("AES-128-CBC"));
        },
        ..PLAIN
    },
];

/// Muda um campo do bloco do OpenVPN no corpo do `connect`.
fn set(cmd: &mut Value, field: &str, value: Value) {
    cmd["profile"]["openvpn"][field] = value;
}

/// O cliente só com esta cifra, também para o 2.4, que não lê a lista dele e usa a da linha de opções.
fn set_cipher(cmd: &mut Value, cipher: &str, digest: &str) {
    set(cmd, "data_ciphers", json!([cipher]));
    set(cmd, "cipher", json!(cipher));
    set(cmd, "auth", json!(digest));
}

/// Os do enquadramento de compressão, mandado pelo servidor ou só escrito dos dois lados, em GCM e em CBC.
fn framing_scenarios() -> Vec<Scenario> {
    let framings: [(&str, fn(&mut Value)); 3] = [
        ("comp-lzo no", |cmd| set(cmd, "compress", json!("lzo"))),
        ("compress", |cmd| set(cmd, "compress", json!("stub"))),
        ("compress stub-v2", |cmd| set(cmd, "compress", json!("stub-v2"))),
    ];
    let ciphers: [(&str, fn(&mut Value)); 2] =
        [("AES-256-GCM", |_| {}), ("AES-256-CBC", |cmd| set_cipher(cmd, "AES-256-CBC", "SHA1"))];
    let mut scenarios = Vec::new();
    for (framing, _) in framings {
        for (cipher, client) in ciphers {
            let server = format!("{0}\npush \"{0}\"\nncp-ciphers {1}\ncipher {1}", framing, cipher);
            scenarios.push(Scenario { name: format!("{}, pushed, {}", framing, cipher).leak(), server: server.leak(), client, cipher: Some(cipher), ..PLAIN });
        }
    }
    for (framing, client) in framings {
        // O que está também no cliente tem de aparecer na linha de opções dele.
        let never_logs = Some("'comp-lzo' is present in local config");
        scenarios.push(Scenario { name: format!("{}, in both files", framing).leak(), server: framing, client, never_logs, ..PLAIN });
    }
    // Pela linha de opções o servidor sabe que o cliente tem enquadramento, e manda o formato 2.
    scenarios.push(Scenario { name: "compress migrate", versions: ONLY_STABLE, server: "compress migrate", client: framings[0].1, logs: &["PUSH_REPLY", ",compress stub-v2"], ..PLAIN });
    scenarios
}

/// Um bloco da configuração com a chave do canal de controle do servidor.
fn key_block(kind: &str) -> String {
    let key = if kind == "tls-crypt-v2" {
        pem("OpenVPN tls-crypt-v2 server key", &server_key())
    } else {
        let lines: Vec<_> = static_key().chunks(16).map(|l| data_encoding::HEXLOWER.encode(l)).collect();
        format!("-----BEGIN OpenVPN Static key V1-----\n{}\n-----END OpenVPN Static key V1-----\n", lines.join("\n"))
    };
    format!("<{0}>\n{1}</{0}>\n", kind, key)
}

/// Muda o corpo do `connect` para levar a chave do canal de controle.
fn set_key(cmd: &mut Value, kind: &str, direction: Option<u8>, digest: Option<&str>) {
    cmd["profile"]["openvpn"]["control_key"] = json!({"kind": kind, "direction": direction});
    cmd["profile"]["openvpn"]["auth"] = json!(digest);
    cmd["control_key"] = json!(BASE64.encode(&if kind == "tls-crypt-v2" { client_key_v2() } else { static_key() }));
}

/// O 2.4 não conhece o `tls-crypt-v2`.
const ONLY_STABLE: &[&Version] = &[&STABLE];
const ONLY_OLD: &[&Version] = &[&OLD];

/// Os cenários das chaves do canal de controle.
fn control_key_scenarios() -> Vec<Scenario> {
    let scenario = |name, kind, options: &str, client| Scenario { name, server: format!("{}{}", key_block(kind), options).leak(), client, ..PLAIN };
    vec![
        scenario("tls-auth", "tls-auth", "", |cmd| set_key(cmd, "tls-auth", None, None)),
        scenario("tls-auth, client direction 1", "tls-auth", "key-direction 0\nauth SHA1", |cmd| set_key(cmd, "tls-auth", Some(1), Some("SHA1"))),
        scenario("tls-auth, client direction 0", "tls-auth", "key-direction 1\nauth SHA256", |cmd| set_key(cmd, "tls-auth", Some(0), Some("SHA256"))),
        scenario("tls-auth with SHA-384", "tls-auth", "key-direction 0\nauth SHA384", |cmd| set_key(cmd, "tls-auth", Some(1), Some("SHA384"))),
        scenario("tls-auth with SHA-512", "tls-auth", "key-direction 0\nauth SHA512", |cmd| set_key(cmd, "tls-auth", Some(1), Some("SHA512"))),
        scenario("tls-crypt", "tls-crypt", "auth SHA512", |cmd| set_key(cmd, "tls-crypt", None, Some("SHA512"))),
        Scenario { versions: ONLY_STABLE, ..scenario("tls-crypt-v2", "tls-crypt-v2", "", |cmd| set_key(cmd, "tls-crypt-v2", None, None)) },
        Scenario {
            name: "tls-crypt-v2 with force-cookie",
            versions: ONLY_STABLE,
            server: "tls-crypt-v2 /run/tls-crypt-v2.key force-cookie",
            client: |cmd| set_key(cmd, "tls-crypt-v2", None, None),
            ..PLAIN
        },
    ]
}

fn docker(args: &[&str]) -> Command {
    let mut docker = Command::new("docker");
    docker.args(args);
    docker
}

fn pem(kind: &str, der: &[u8]) -> String {
    let text = BASE64.encode(der);
    let lines: Vec<_> = text.as_bytes().chunks(64).map(|l| std::str::from_utf8(l).unwrap()).collect();
    format!("-----BEGIN {0}-----\n{1}\n-----END {0}-----\n", kind, lines.join("\n"))
}

/// Abre em loopback uma porta UDP que leva ao servidor deste contêiner. Os datagramas vão pela stdin e pela stdout de
/// um processo dentro dele, um por cliente, porque o docker que roda numa VM nem sempre encaminha UDP. `largest`
/// guarda o tamanho do maior.
async fn relay(container: String, largest: Arc<AtomicUsize>) -> u16 {
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut clients = HashMap::new();
        let mut buf = vec![0; 65536];
        loop {
            // No Windows, o erro é de um cliente que já fechou a porta dele.
            let Ok((len, from)) = socket.recv_from(&mut buf).await else { continue };
            largest.fetch_max(len, Ordering::Relaxed);
            let child = clients.entry(from).or_insert_with(|| {
                let mut child = tokio::process::Command::new("docker")
                    .args(["exec", "--interactive", &container, "python3", "-c", RELAY])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .expect("docker is needed");
                let (mut replies, socket, largest) = (child.stdout.take().unwrap(), socket.clone(), largest.clone());
                tokio::spawn(async move {
                    while let Ok(len) = replies.read_u16().await {
                        let mut packet = vec![0; len.into()];
                        replies.read_exact(&mut packet).await.unwrap();
                        largest.fetch_max(packet.len(), Ordering::Relaxed);
                        let _ = socket.send_to(&packet, from).await;
                    }
                });
                child
            });
            let _ = child.stdin.as_mut().unwrap().write_all(&[&(len as u16).to_be_bytes()[..], &buf[..len]].concat()).await;
        }
    });
    port
}

/// Um servidor num contêiner próprio, que some com ele.
struct Server {
    /// O `docker run`, preso ao contêiner. A stdin aberta é o que o mantém de pé: se este processo morrer, ele some.
    container: Child,
    name: String,
    /// O que o servidor registra quando o cliente sai: por TCP, a conexão fechada; por UDP, o aviso de saída, que o 2.7
    /// recebe pelo canal de controle e o 2.4, pelo de dados.
    goodbye: &'static str,
    /// O tamanho do maior datagrama, nos dois sentidos.
    largest: Arc<AtomicUsize>,
    log: Arc<Mutex<String>>,
    /// O `connect` deste cenário.
    cmd: Value,
}

impl Server {
    async fn start(scenario: &Scenario, version: &Version, udp: bool) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        println!("{} on openvpn {} by {}", scenario.name, version.number, if udp { "UDP" } else { "TCP" });
        let name = format!("vpnconnect-openvpn-interop-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let image = version.image();
        // Só IPv4 em loopback, numa porta livre. O NET_ADMIN e o tun valem dentro do contêiner.
        let mut container = docker(&["run", "--rm", "--interactive", "--name", &name, "--label", LABEL, "--publish", "127.0.0.1::1194"])
            .args(["--cap-add", "NET_ADMIN", "--device", "/dev/net/tun", &image])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("docker is needed");

        let authority = Authority::new();
        let (cert, key) = authority.issue(GATEWAY_NAME, Some(ExtendedKeyUsagePurpose::ServerAuth));
        let login = match scenario.login {
            Login::Certificate => "",
            // O `cmp` compara com o arquivo que o servidor faz, de duas linhas: usuário e senha.
            Login::Both => "script-security 2\nauth-user-pass-verify \"/usr/bin/cmp -s /run/login\" via-file\n",
            Login::Password => "script-security 2\nauth-user-pass-verify \"/usr/bin/cmp -s /run/login\" via-file\nverify-client-cert none\nusername-as-common-name\n",
        };
        // Com `force-cookie`, a chave do `tls-crypt-v2` não pode vir embutida na configuração.
        let script = format!(
            "cat > /run/login <<'EOF'\n{}\n{}\nEOF\ncat > /run/tls-crypt-v2.key <<'EOF'\n{}EOF\ncat > /run/manager.py <<'EOF'\n{}\nEOF\ncat > /run/server.conf <<'EOF'\n{}proto {}\n{}{}\n<ca>\n{}</ca>\n<cert>\n{}</cert>\n<key>\n{}</key>\nEOF\n\
             {}(openvpn --config /run/server.conf 2>&1 </dev/null; echo {}) &\n",
            USERNAME,
            scenario.password,
            pem("OpenVPN tls-crypt-v2 server key", &server_key()),
            MANAGER.replace("\"FIRST\"", &format!("{:?}", scenario.first)),
            BASE,
            if udp { "udp" } else { "tcp-server" },
            login,
            scenario.server,
            pem("CERTIFICATE", authority.cert.der()),
            pem("CERTIFICATE", &cert),
            pem("PRIVATE KEY", key.secret_der()),
            if scenario.first.is_empty() { "" } else { "python3 /run/manager.py &\n" },
            EXITED,
        );
        container.stdin.as_mut().unwrap().write_all(script.as_bytes()).unwrap();

        let log = Arc::new(Mutex::new(String::new()));
        let (lines, writing) = (BufReader::new(container.stdout.take().unwrap()).lines(), log.clone());
        std::thread::spawn(move || lines.map_while(Result::ok).for_each(|line| *writing.lock().unwrap() += &format!("{}\n", line)));
        let goodbye = match (udp, version.exporter) {
            (false, _) => "client-instance restarting",
            (true, true) => "exit message received by peer",
            (true, false) => "SIGTERM[soft,remote-exit] received",
        };
        let mut server = Self { container, name, goodbye, largest: Arc::default(), log, cmd: Value::Null };
        server.logged(&["Initialization Sequence Completed"]).await;
        let port = if udp { relay(server.name.clone(), server.largest.clone()).await } else { server.port().await };

        let mut profile = json!({
            "id": PROFILE_ID, "engine": "openvpn", "host": "127.0.0.1", "port": port, "auth": "password", "username": USERNAME,
            "openvpn": {
                "remotes": [{"host": "127.0.0.1", "port": port, "proto": if udp { "udp" } else { "tcp" }}],
                "ca": [BASE64.encode(authority.cert.der())],
                "remote_cert_tls": true,
            }
        });
        let (cert, key) = authority.issue(USERNAME, Some(ExtendedKeyUsagePurpose::ClientAuth));
        if scenario.login != Login::Password {
            profile["openvpn"]["cert"] = json!([BASE64.encode(&cert)]);
        }
        if scenario.login == Login::Certificate {
            profile["auth"] = json!("certificate");
        }
        server.cmd = connect_cmd(profile, PASSWORD, &BASE64.encode(key.secret_der()));
        (scenario.client)(&mut server.cmd);
        server
    }

    /// A porta que o docker deu em loopback. Numa VM, o encaminhamento até ela pode demorar um pouco.
    async fn port(&self) -> u16 {
        let output = docker(&["port", &self.name, "1194/tcp"]).output().unwrap();
        let address = String::from_utf8(output.stdout).unwrap();
        let port = address.trim().rsplit(':').next().unwrap().parse().expect("the container has no port");
        for _ in 0..100 {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok() {
                return port;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the port of the container is not reachable");
    }

    /// Roda um comando no contêiner.
    fn exec(&self, command: &[&str]) {
        let status = docker(&["exec", &self.name]).args(command).status().unwrap();
        assert!(status.success(), "{:?}", command);
    }

    /// Manda um sinal ao servidor: com o HUP, ele recomeça do zero, sem nenhum cliente; com o TERM, sai.
    fn signal(&self, signal: &str) {
        self.exec(&["sh", "-c", &format!("kill -{} $(pidof openvpn)", signal)]);
    }

    fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    /// Espera o servidor registrar uma linha com todos estes textos.
    async fn logged(&self, texts: &[&str]) {
        // Com a máquina carregada, um contêiner já levou mais de 10 s para subir.
        for _ in 0..1200 {
            if self.log().lines().any(|line| texts.iter().all(|t| line.contains(t))) {
                return;
            }
            assert!(!self.log().contains(EXITED), "the server exited");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the server never logged {:?}", texts);
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = docker(&["rm", "--force", &self.name]).output();
        // O `docker run` só volta depois que o contêiner some.
        let _ = self.container.wait();
        if std::thread::panicking() {
            println!("{}", self.log());
        }
    }
}

/// Uma Sessão no ar contra um servidor.
struct Tunnel {
    server: Server,
    client: Client,
    os: Arc<FakeOs>,
    iface: Packets,
    ip: Ipv4Addr,
}

impl Tunnel {
    async fn open(scenario: &Scenario, version: &Version, udp: bool) -> Self {
        let server = Server::start(scenario, version, udp).await;
        let (path, _session, os) = start_with_os(FakeOs::default()).await;
        let mut client = client(&path).await;
        let (mut state, mut frames) = connect(&mut client, server.cmd.clone()).await;
        if asked(&state) == ("waiting-otp", "Enter the code") {
            (state, frames) = answer(&mut client, CODE).await;
        }
        assert_eq!(state["state"], "connected", "{:?}", lines(&frames));
        Self { server, client, iface: os.take_packets(), os, ip: state["ip"].as_str().unwrap().parse().unwrap() }
    }

    /// O kernel do servidor responde a um ICMP echo mandado pelo túnel.
    async fn echo(&mut self, content: &[u8]) {
        self.iface.tx.send(icmp(8, self.ip, SERVER_IP, content)).await.unwrap();
        let reply = inbound(&mut self.iface).await;
        // O cabeçalho do IP da resposta é do kernel; daqui importam os endereços e o que vem depois.
        assert_eq!(reply[12..], icmp(0, SERVER_IP, self.ip, content)[12..]);
    }

    /// Desconecta, espera o servidor encerrar este cliente e devolve o log dele, que antes disso pode estar incompleto.
    async fn close(mut self) -> String {
        assert_eq!(disconnect(&mut self.client).await["reason"], Value::Null);
        assert!(self.os.applied().is_empty(), "{:?}", self.os.applied());
        // O nome do cliente na linha separa esta conexão da que só conferiu a porta.
        self.server.logged(&[&format!("{}/", USERNAME), self.server.goodbye]).await;
        self.server.log()
    }
}

/// Um ICMP echo em IPv4: tipo 8 no pedido e 0 na resposta.
fn icmp(kind: u8, from: Ipv4Addr, to: Ipv4Addr, content: &[u8]) -> Vec<u8> {
    let checksum = |bytes: &[u8]| {
        let sum: u32 = bytes.chunks(2).map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]))).sum();
        let sum = (sum & 0xffff) + (sum >> 16);
        (!(sum + (sum >> 16)) as u16).to_be_bytes()
    };
    let mut icmp = [&[kind, 0, 0, 0, 0, 1, 0, 1][..], content].concat();
    let sum = checksum(&icmp);
    icmp[2..4].copy_from_slice(&sum);
    let len = (20 + icmp.len() as u16).to_be_bytes();
    let mut ip = [&[0x45, 0, len[0], len[1], 0, 1, 0, 0, 64, 1, 0, 0][..], &from.octets(), &to.octets()].concat();
    let sum = checksum(&ip);
    ip[10..12].copy_from_slice(&sum);
    [ip, icmp].concat()
}

#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn every_scenario_connects_and_exchanges_packets_both_ways() {
    for scenario in SCENARIOS.iter().copied().chain(control_key_scenarios()).chain(framing_scenarios()) {
        for (version, udp) in scenario.runs() {
            let mut tunnel = Tunnel::open(&scenario, version, udp).await;
            tunnel.echo(b"first").await;
            // O maior pacote que o MTU deixa passar, e que por UDP enche um datagrama sem passar da rede de 1492.
            let mtu = super::tunnel(&tunnel.os.calls()).2;
            tunnel.echo(&vec![7; usize::from(mtu) - 28]).await;
            let largest = tunnel.server.largest.clone();
            let log = tunnel.close().await;
            let largest = largest.load(Ordering::Relaxed);
            // Em CBC sobra espaço no fim quando mais um bloco não cabe; o MTU de cada caso está nos testes do gateway falso.
            let cbc = scenario.cipher.is_some_and(|c| c.ends_with("-CBC"));
            assert!(if cbc && udp { largest <= MAX_DATAGRAM && largest > MAX_DATAGRAM - 16 } else { largest == if udp { MAX_DATAGRAM } else { 0 } });
            // Por UDP, o 2.7 pede a chave embrulhada de novo mesmo sem o `force-cookie`.
            assert_eq!(log.contains("P_CONTROL_WKC_V1"), udp && scenario.name.starts_with("tls-crypt-v2"));
            assert_eq!(log.contains("tls-ekm"), version.exporter);
            let tls = if scenario.server.contains("tls-version-max 1.2") { "TLSv1.2" } else { "TLSv1.3" };
            assert!(log.lines().any(|l| l.contains(&format!("Control Channel: {}", tls))), "not {}", tls);
            assert!(scenario.cipher.is_none_or(|cipher| log.contains(&format!("Cipher '{}' initialized", cipher))));
            // Com a mesma cifra na configuração dos dois lados, a linha de opções não pode ter diferença.
            if cbc || scenario.server.contains("ncp-disable") {
                assert!(!["cipher", "auth", "keysize"].iter().any(|o| log.contains(&format!("'{}' is used inconsistently", o))));
            }
            assert!(log.lines().any(|l| scenario.logs.iter().all(|t| l.contains(t))), "{}", log);
            assert!(scenario.never_logs.is_none_or(|t| !log.contains(t)), "{}", log);
            for direction in ["READ", "WRITE"] {
                let data: Vec<_> = log.lines().filter(|l| l.contains(direction) && l.contains(" P_DATA_")).collect();
                assert!(!data.is_empty() && data.iter().all(|l| l.contains(" P_DATA_V2 ")), "{} {:?}", direction, data);
            }
        }
    }
}

#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn configuration_in_several_parts_reaches_the_network() {
    let push: String = (100..160).map(|n| format!("push \"route 10.{}.0.0 255.255.0.0\"\n", n)).collect();
    let scenario = Scenario { name: "60 routes", server: format!("topology subnet\n{}", push).leak(), ..PLAIN };
    let expected: Vec<Route> = [route(TUNNEL_NET)].into_iter().chain((100..160).map(|n| route(&format!("10.{}.0.0/16", n)))).collect();
    for (version, udp) in scenario.runs() {
        let tunnel = Tunnel::open(&scenario, version, udp).await;
        assert_eq!(routes(&tunnel.os.calls()), expected);
        assert!(tunnel.close().await.contains("push-continuation 2"));
    }
}

/// Cada lado derruba o outro se não ouvir nada: o Engine em 4 s e o servidor, que dobra o prazo, em 8.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn idle_session_stays_up_by_the_pings_of_both_sides() {
    let plain = Scenario { name: "keepalive", server: "keepalive 1 4\nverb 7", ..PLAIN };
    // O enquadramento de compressão vale também para a sondagem.
    let framed = Scenario { name: "keepalive with comp-lzo no", server: "keepalive 1 4\nverb 7\ncomp-lzo no", client: |cmd| set(cmd, "compress", json!("lzo")), ..PLAIN };
    for (scenario, (version, udp)) in [plain, framed].iter().flat_map(|s| s.runs().map(move |run| (s, run))) {
        let mut tunnel = Tunnel::open(scenario, version, udp).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
        tunnel.echo(b"still up").await;
        // Qualquer pacote conta como vida; o servidor diz se reconheceu a sondagem.
        assert!(tunnel.close().await.contains("RECEIVED PING PACKET"));
    }
}

#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn wrong_password_ends_with_login_failed() {
    for login in [Login::Password, Login::Both] {
        let scenario = Scenario { name: "wrong password", login, client: |cmd| cmd["password"] = json!("wrong"), ..PLAIN };
        for (version, udp) in scenario.runs() {
            let server = Server::start(&scenario, version, udp).await;
            let (path, _session, os) = start_with_os(FakeOs::default()).await;
            let (state, _) = connect(&mut client(&path).await, server.cmd.clone()).await;
            assert_eq!((&state["state"], &state["cause"]), (&json!("disconnected"), &json!("login-failed")), "{}", state);
            assert_eq!(state["reason"], "The gateway refused the login");
            assert!(os.calls().is_empty(), "{:?}", os.calls());
        }
    }
}

#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn wrong_code_ends_with_login_failed() {
    for (version, udp) in CODE_LOGIN.runs() {
        let server = Server::start(&CODE_LOGIN, version, udp).await;
        let (path, _session, _os) = start_with_os(FakeOs::default()).await;
        let mut client = client(&path).await;
        assert_eq!(asked(&connect(&mut client, server.cmd.clone()).await.0), ("waiting-otp", "Enter the code"));
        let (state, _) = answer(&mut client, "000000").await;
        assert_eq!((&state["cause"], &state["reason"]), (&json!("login-failed"), &json!("The gateway refused the login")));
    }
}

/// O servidor manda o cliente ao navegador, mesmo sem ele se dizer capaz. O 2.4 não sabe fazer isso.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn browser_login_ends_at_once_with_a_clear_reason() {
    let first = "client-pending-auth LOGIN \"WEB_AUTH::https://idp.example/\" 60";
    let scenario = Scenario { name: "browser login", versions: ONLY_STABLE, first, ..CODE_LOGIN };
    for (version, udp) in scenario.runs() {
        let server = Server::start(&scenario, version, udp).await;
        // O prazo daqui é de 1 s, e o do servidor, de 60.
        let (state, _, _) = connect_soon(server.cmd.clone()).await;
        let reason = "The gateway requires another login step, such as signing in through the browser, which is not supported";
        assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)));
        server.logged(&["SENT CONTROL", "AUTH_PENDING"]).await;
    }
}

/// Só o 2.7 por TCP diz que recusou o certificado. O 2.4 fecha a conexão, e por UDP os dois se calam, o que não se
/// distingue de uma falha de rede.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn client_certificate_of_another_authority_ends_the_login() {
    let other_certificate: fn(&mut Value) = |cmd| {
        let (cert, key) = Authority::new().issue(USERNAME, Some(ExtendedKeyUsagePurpose::ClientAuth));
        cmd["profile"]["openvpn"]["cert"] = json!([BASE64.encode(&cert)]);
        cmd["private_key"] = json!(BASE64.encode(key.secret_der()));
    };
    let scenario = Scenario { name: "client certificate of another authority", client: other_certificate, ..PLAIN };
    for (version, udp) in scenario.runs() {
        let server = Server::start(&scenario, version, udp).await;
        let (state, _, _) = connect_soon(server.cmd.clone()).await;
        let reason = match (udp, version.exporter) {
            (true, _) => "The gateway did not answer in time: it may have refused the certificate in the .ovpn file",
            // A outra autoridade tem o mesmo nome: é a assinatura que não confere.
            (false, true) => "The gateway refused the TLS session (DecryptError)",
            (false, false) => "Connection closed by the gateway",
        };
        assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)));
    }
}

/// O servidor não diz nada sobre a chave: por TCP, só fecha a conexão; por UDP, se cala.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn wrong_control_key_is_refused_by_the_server_and_mentioned_in_the_reason() {
    let other_key: fn(&mut Value) = |cmd| {
        let mut key = BASE64.decode(cmd["control_key"].as_str().unwrap().as_bytes()).unwrap();
        key[..256].iter_mut().for_each(|b| *b ^= 1);
        cmd["control_key"] = json!(BASE64.encode(&key));
    };
    let other_direction: fn(&mut Value) = |cmd| cmd["profile"]["openvpn"]["control_key"]["direction"] = json!(0);
    for scenario in control_key_scenarios() {
        let changes: &[fn(&mut Value)] = match scenario.name {
            "tls-auth, client direction 1" => &[other_key, other_direction],
            "tls-crypt" | "tls-crypt-v2" => &[other_key],
            _ => continue,
        };
        for (version, udp) in scenario.runs() {
            let server = Server::start(&scenario, version, udp).await;
            for change in changes {
                let mut cmd = server.cmd.clone();
                change(&mut cmd);
                let (state, _, _) = connect_soon(cmd).await;
                let reason = state["reason"].as_str().unwrap();
                let end = if udp { "The gateway did not answer in time" } else { "Connection closed by the gateway" };
                assert!(reason.starts_with(&format!("{}: the tls-", end)) && reason.ends_with("may be wrong"), "{}", reason);
            }
            server.logged(&[if udp { "TLS Error: " } else { "Fatal TLS error" }]).await;
        }
    }
}

/// O servidor pede compressão de verdade, e o login termina antes de haver interface.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn real_compression_pushed_by_the_server_ends_the_login() {
    for option in ["comp-lzo yes", "compress lz4"] {
        let scenario = Scenario { name: option, server: format!("push \"{}\"", option).leak(), ..PLAIN };
        for (version, udp) in scenario.runs() {
            let server = Server::start(&scenario, version, udp).await;
            let (state, _, os) = connect_soon(server.cmd.clone()).await;
            let reason = format!("The gateway requires compression ({}), which is not supported", option);
            assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)));
            assert!(os.calls().is_empty(), "{:?}", os.calls());
        }
    }
}

/// O 2.4 comprime o que é grande e se repete sem avisar o cliente, que tem só o enquadramento. O 2.7 nunca comprime.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn packets_the_server_compresses_end_the_session() {
    for (server, client) in [
        ("comp-lzo yes", (|cmd| set(cmd, "compress", json!("lzo"))) as fn(&mut Value)),
        ("compress lz4", |cmd| set(cmd, "compress", json!("stub"))),
    ] {
        let scenario = Scenario { name: server, versions: ONLY_OLD, server, client, ..PLAIN };
        for (version, udp) in scenario.runs() {
            let mut tunnel = Tunnel::open(&scenario, version, udp).await;
            tunnel.echo(b"small").await;
            tunnel.iface.tx.send(icmp(8, tunnel.ip, SERVER_IP, &[7; 1000])).await.unwrap();
            let state = next_state(&mut tunnel.client).await;
            assert_eq!(state["reason"], "Tunnel dropped: The gateway compresses packets, which is not supported");
        }
    }
}

/// O servidor tem a compressão, não a manda, e o arquivo também não a tem. Ele descarta os nossos pacotes, e a sondagem
/// dele já vem com o enquadramento.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn compression_missing_from_the_file_ends_the_session() {
    let scenario = Scenario { name: "comp-lzo adaptive, only in the server", server: "comp-lzo adaptive\nkeepalive 1 4", ..PLAIN };
    for (version, udp) in scenario.runs() {
        let mut tunnel = Tunnel::open(&scenario, version, udp).await;
        let state = next_state(&mut tunnel.client).await;
        assert_eq!(state["reason"], "Tunnel dropped: The gateway's compression setting does not match the .ovpn file");
    }
}

/// O servidor só fala uma cifra que o arquivo não tem: o 2.7 recusa as do cliente, e o 2.4 manda a dele ou, sem
/// negociar, só a diz na linha de opções.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn cipher_outside_the_file_ends_the_login_with_its_name() {
    let gcm: fn(&mut Value) = |cmd| set(cmd, "data_ciphers", json!(["AES-256-GCM", "AES-128-GCM"]));
    let gcm_fallback: fn(&mut Value) = |cmd| set(cmd, "cipher", json!("AES-256-GCM"));
    for (versions, server, client, reason) in [
        (ONLY_STABLE, "data-ciphers AES-256-CBC\ncipher AES-256-CBC", gcm, "The gateway accepts none of the Profile's ciphers (AES-256-GCM, AES-128-GCM); the gateway's own is AES-256-CBC"),
        // Sem `cipher`, o 2.7 não diz nenhuma.
        (ONLY_STABLE, "data-ciphers AES-256-CBC", gcm, "The gateway accepts none of the Profile's ciphers (AES-256-GCM, AES-128-GCM)"),
        (ONLY_OLD, "ncp-ciphers AES-256-CBC", gcm, "The gateway picked the cipher AES-256-CBC, which is not one of the Profile's"),
        (ONLY_OLD, "ncp-disable", PLAIN.client, "The gateway picked the cipher BF-CBC, which is weak or not supported"),
        (ONLY_OLD, "ncp-disable\ncipher AES-256-CBC", gcm_fallback, "The gateway picked the cipher AES-256-CBC, which is not one of the Profile's"),
    ] {
        let scenario = Scenario { name: "cipher outside the file", versions, server, client, ..PLAIN };
        for (version, udp) in scenario.runs() {
            let server = Server::start(&scenario, version, udp).await;
            let (state, _, os) = connect_soon(server.cmd.clone()).await;
            assert_eq!((&state["cause"], &state["reason"]), (&Value::Null, &json!(reason)));
            assert!(os.calls().is_empty(), "{:?}", os.calls());
        }
    }
}

/// Um cliente sem as duas AES-GCM não sabe se o 2.4 passou à cifra da linha dele ou se não negocia: aqui, não negocia.
/// A primeira queda pode ser só da rede, e a Reconexão automática tenta outra vez.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn cipher_the_server_did_not_take_from_the_client_is_named_when_the_tunnel_drops() {
    let client: fn(&mut Value) = |cmd| {
        set_cipher(cmd, "AES-192-GCM", "SHA1");
        cmd["auto_reconnect"] = json!(true);
    };
    let server = "ncp-disable\ncipher AES-256-CBC\nkeepalive 1 4";
    let scenario = Scenario { name: "cipher not taken", versions: ONLY_OLD, server, client, ..PLAIN };
    for (login, (version, udp)) in [Login::Password, Login::Certificate].into_iter().flat_map(|login| scenario.runs().map(move |run| (login, run))) {
        let scenario = Scenario { login, ..scenario };
        let mut tunnel = Tunnel::open(&scenario, version, udp).await;
        tunnel.iface.tx.send(icmp(8, tunnel.ip, SERVER_IP, b"lost")).await.unwrap();
        assert_eq!(next_state(&mut tunnel.client).await["resuming"], true);
        assert_eq!(next_state(&mut tunnel.client).await["state"], "connected");
        tunnel.os.take_packets().tx.send(icmp(8, tunnel.ip, SERVER_IP, b"lost")).await.unwrap();
        let state = next_state(&mut tunnel.client).await;
        let reason = state["reason"].as_str().unwrap();
        assert!(reason.starts_with("Tunnel dropped: ") && reason.ends_with(": it may use the cipher AES-256-CBC instead of AES-192-GCM"), "{}", reason);
    }
}

/// Quantos ICMP echos podem esperar resposta. Depois de uma pausa da máquina, os atrasados saem juntos, e o 2.4 deixa só
/// 100 pacotes na fila da interface dele: o kernel do servidor perderia os outros, sem culpa de ninguém.
const MAX_UNANSWERED: usize = 64;

/// Manda um ICMP echo a cada 5 ms até o servidor ler e mandar com a chave de id `last`, e confere que cada um voltou, uma vez só.
async fn flood_until(tunnel: &mut Tunnel, last: u8) {
    let id = format!(" P_DATA_V2 kid={} ", last);
    let (mut ticker, mut look) = (tokio::time::interval(Duration::from_millis(5)), tokio::time::interval(Duration::from_millis(250)));
    let (mut sent, mut back, mut done) = (0u32, HashSet::new(), false);
    while !done || back.len() < sent as usize {
        tokio::select! {
            _ = ticker.tick(), if !done && sent as usize - back.len() < MAX_UNANSWERED => {
                tunnel.iface.tx.send(icmp(8, tunnel.ip, SERVER_IP, &sent.to_be_bytes())).await.unwrap();
                sent += 1;
            }
            reply = inbound(&mut tunnel.iface) => assert!(back.insert(reply[28..].to_vec()), "a packet came twice"),
            _ = look.tick(), if !done => {
                let log = tunnel.server.log.lock().unwrap();
                done = ["READ", "WRITE"].iter().all(|d| log.lines().any(|l| l.contains(d) && l.contains(&id)));
            }
        }
    }
}

/// O servidor pede as chaves novas de 90% a 100% do prazo dele, e só passa a mandar com elas no meio dele.
const RENEWS: &str = "reneg-sec 6\nhand-window 3\n";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs the openvpn server in docker"]
async fn keys_are_renewed_several_times_without_losing_a_packet() {
    let by_server = |name, server: &str, scenario| Scenario { name, server: format!("{}{}", RENEWS, server).leak(), ..scenario };
    let plain = by_server("keys renewed by the server", "", PLAIN);
    let password = Scenario { login: Login::Password, ..PLAIN };
    let code = *SCENARIOS.iter().find(|s| s.name == "static-challenge").unwrap();
    // O token do 2.7 anda com o `reneg-sec`. No começo de outra chave, ele esquece de mandar o que ficou por sair.
    let scenarios = [
        Scenario { cipher: Some("AES-256-GCM"), ..plain },
        by_server(
            "keys renewed by the server, AES-256-CBC",
            "ncp-ciphers AES-256-CBC\ncipher AES-256-CBC\nauth SHA256",
            Scenario { cipher: Some("AES-256-CBC"), client: |cmd| set_cipher(cmd, "AES-256-CBC", "SHA256"), ..PLAIN },
        ),
        by_server("keys renewed by the server, password", "", password),
        by_server("keys renewed by the server, token", "auth-gen-token", Scenario { logs: &["Username/auth-token authentication succeeded"], ..password }),
        by_server("keys renewed by the server, code and token", "auth-gen-token", Scenario { logs: &["Username/auth-token authentication succeeded"], ..code }),
        by_server("keys renewed by the server, tls-auth", key_block("tls-auth").leak(), Scenario { client: |cmd| set_key(cmd, "tls-auth", None, None), ..PLAIN }),
        by_server("keys renewed by the server, tls-crypt-v2", key_block("tls-crypt-v2").leak(), Scenario { versions: ONLY_STABLE, client: |cmd| set_key(cmd, "tls-crypt-v2", None, None), ..PLAIN }),
        // O 2.7 ignora o pedido do cliente enquanto ele mesmo não passou à chave em uso, o que sem o `hand-window` leva 60 s.
        Scenario { name: "keys renewed by the client", server: "reneg-sec 0\nhand-window 2", client: |cmd| set(cmd, "reneg_sec", json!(3)), ..PLAIN },
        // Com o mesmo prazo nos dois lados, um não atrapalha o outro.
        by_server("keys renewed by both sides", "", Scenario { client: |cmd| set(cmd, "reneg_sec", json!(5)), ..password }),
        // O 2.7 ignora o pedido do cliente, cedo demais, e pede ele mesmo com essa tentativa ainda aberta.
        Scenario { name: "keys renewed by both sides, the client too early", server: "reneg-sec 12\nhand-window 5", client: |cmd| set(cmd, "reneg_sec", json!(3)), ..PLAIN },
    ];
    for scenario in scenarios {
        // Cada um leva uns 25 s, e o último, o dobro, quase todos de espera.
        let mut runs = tokio::task::JoinSet::new();
        for (version, udp) in scenario.runs() {
            runs.spawn(async move {
                let mut tunnel = Tunnel::open(&scenario, version, udp).await;
                flood_until(&mut tunnel, 4).await;
                let log = tunnel.close().await;
                assert!(log.lines().any(|l| scenario.logs.iter().all(|t| l.contains(t))), "{}", log);
                for (direction, key) in ["READ", "WRITE"].into_iter().flat_map(|d| (0..=4).map(move |key| (d, key))) {
                    let id = format!(" P_DATA_V2 kid={} ", key);
                    assert!(log.lines().any(|l| l.contains(direction) && l.contains(&id)), "no {} with the key {}", direction, key);
                }
            });
        }
        runs.join_all().await;
    }
}

/// O Engine renova pela conta de pacotes, e o servidor leva 2 s para decidir cada login: até lá, descarta a chave nova. O
/// 2.4, com estes prazos curtos, só a aceita quando a renovação seguinte começa.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs the openvpn server in docker"]
async fn keys_renewed_by_the_packet_count_wait_for_a_slow_login_decision() {
    let client: fn(&mut Value) = |cmd| cmd["profile"]["auth"] = json!("password");
    let server = format!("{}\nreneg-sec 0\nhand-window 3", MANAGED).leak();
    let scenario = Scenario { name: "keys renewed by the packet count, slow login", server, first: "client-auth-nt LOGIN", client, ..PLAIN };
    for (version, udp) in scenario.runs() {
        let server = Server::start(&scenario, version, udp).await;
        let (client, iface, os) = up_with(server.cmd.clone(), Tuning { max_packets: Some(600), ..Default::default() }).await;
        let ip = tunnel(&os.calls()).0.parse().unwrap();
        flood_until(&mut Tunnel { server, client, os, iface, ip }, 2).await;
    }
}

/// A senha muda no servidor com a Sessão no ar. O 2.7 recusa a renovação na hora; o 2.4 não diz nada, segue com a chave
/// anterior e fecha a conexão na renovação seguinte, o que por UDP é só silêncio.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn password_refused_at_the_renewal_ends_the_session_with_the_reason() {
    let code = *SCENARIOS.iter().find(|s| s.name == "static-challenge").unwrap();
    let server = "reneg-sec 12\nkeepalive 1 4";
    for (scenario, end) in [
        (Scenario { name: "password changed", login: Login::Password, server, ..PLAIN }, "; connect again"),
        // O código não se repete, e a senha sozinha não serve a este servidor.
        (Scenario { name: "code without a token", server, ..code }, "; connect again with a new code"),
    ] {
        for (version, udp) in scenario.runs() {
            let server = Server::start(&scenario, version, udp).await;
            // O prazo curto antecipa a conta de que o servidor já devia estar com a chave nova.
            let tuning = Tuning { login_timeout: Some(Duration::from_secs(5)), ..Default::default() };
            let mut cmd = server.cmd.clone();
            cmd["auto_reconnect"] = json!(true);
            let (mut client, _iface, _os) = up_with(cmd, tuning).await;
            let change = docker(&["exec", &server.name, "sh", "-c", "echo other > /run/login"]).status().unwrap();
            assert!(change.success());
            let state = next_state(&mut client).await;
            assert_eq!((&state["state"], &state["cause"]), (&json!("disconnected"), &json!("expired")), "{}", state);
            let reason = state["reason"].as_str().unwrap();
            if version.exporter {
                assert_eq!(reason, format!("Could not renew the keys: The gateway refused the login{}", end));
            } else {
                let drop = if udp { "No response from the gateway" } else { "Connection closed by the gateway" };
                assert_eq!(reason, format!("Tunnel dropped: {}: it may have refused the login when the keys were renewed{}", drop, end));
            }
        }
    }
}

/// Uma Sessão no ar com a Reconexão automática, nos prazos de produção, e tudo o que ela disse. Cada troca de rede muda o
/// endereço dela.
struct Resumable {
    session: Arc<Session>,
    events: tokio::sync::broadcast::Receiver<Event>,
    os: Arc<FakeOs>,
    lines: Vec<String>,
}

impl Resumable {
    async fn open(cmd: &Value, login_timeout: Option<Duration>) -> Self {
        let os = Arc::new(FakeOs::default());
        let session = Session::new(os.clone()).with_tuning(Tuning { roams: true, login_timeout, ..Default::default() });
        let (path, session) = start_session(allow_all(), session).await;
        let events = session.subscribe();
        let mut c = client(&path).await;
        c.send(resumable(cmd.clone())).await;
        let mut resumable = Self { session, events, os, lines: Vec::new() };
        assert!(matches!(resumable.next_end().await, State::Connected { .. }), "{:?}", resumable.lines);
        resumable
    }

    /// O próximo estado que não é o da espera.
    async fn next_end(&mut self) -> State {
        let end = async {
            loop {
                match self.events.recv().await.unwrap() {
                    Event::Log { line } => self.lines.push(line),
                    Event::State(state @ (State::Connected { .. } | State::Disconnected { .. })) => return state,
                    _ => {}
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(120), end).await.expect("the session neither came back nor ended")
    }

    /// Espera a Sessão voltar sozinha e leva um pacote ao servidor e de volta.
    async fn comes_back(&mut self) {
        self.lines.clear();
        let state = self.next_end().await;
        assert!(matches!(state, State::Connected { .. }), "{:?} {:?}", state, self.lines);
        self.echo().await;
    }

    /// Um ICMP echo, repetido enquanto o servidor não responde: o que sai antes de ele estar pronto se perde.
    async fn echo(&mut self) {
        let State::Connected { ip, .. } = self.session.state() else { panic!("{:?}", self.session.state()) };
        let mut iface = self.os.take_packets();
        self.echo_by(&mut iface, ip).await;
    }

    async fn echo_by(&self, iface: &mut Packets, ip: Ipv4Addr) {
        for _ in 0..20 {
            iface.tx.send(icmp(8, ip, SERVER_IP, b"back")).await.unwrap();
            if let Ok(Some(reply)) = tokio::time::timeout(Duration::from_millis(500), iface.rx.recv()).await {
                assert_eq!(reply[12..], icmp(0, SERVER_IP, ip, b"back")[12..]);
                return;
            }
        }
        panic!("no echo from the server");
    }
}

/// A chave com que o 2.7 assina os tokens, que assim valem depois que ele recomeça.
fn token_key() -> String {
    format!("auth-gen-token\n<auth-gen-token-secret>\n{}</auth-gen-token-secret>", pem("OpenVPN auth-token server key", &server_key()))
}

/// O servidor recomeça e não conhece mais ninguém. Por TCP, a conexão fecha; por UDP, ele só se cala.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "runs the openvpn server in docker"]
async fn session_comes_back_after_the_server_restarts() {
    let code = *SCENARIOS.iter().find(|s| s.name == "static-challenge").unwrap();
    let password = Scenario { login: Login::Password, ..PLAIN };
    let server = |lines: &str| -> &'static str { format!("keepalive 1 4\n{}", lines).leak() };
    let refused = "AUTH_FAILED";
    for (scenario, token_is_refused) in [
        (Scenario { name: "restarted, certificate", server: server(""), ..PLAIN }, false),
        (Scenario { name: "restarted, password", server: server(""), ..password }, false),
        // O token é do servidor que o deu: o que recomeça o recusa, e vai a senha.
        (Scenario { name: "restarted, old token", server: server("auth-gen-token"), ..password }, true),
        (Scenario { name: "restarted, token", versions: ONLY_STABLE, server: server(&token_key()), ..password }, false),
        // Com um código no login, só o token traz a Sessão de volta.
        (Scenario { name: "restarted, code and token", versions: ONLY_STABLE, server: server(&token_key()), ..code }, false),
    ] {
        for (version, udp) in scenario.runs() {
            let server = Server::start(&scenario, version, udp).await;
            let mut session = Resumable::open(&server.cmd, None).await;
            server.signal("HUP");
            session.comes_back().await;
            let silent_login = session.lines.iter().any(|l| l == "logged in again with the saved password");
            assert_eq!(silent_login, scenario.name.ends_with("password") || token_is_refused, "{:?}", session.lines);
            assert_eq!(server.log().contains(refused), token_is_refused);
            session.session.shutdown().await;
        }
    }
    let scenario = Scenario { name: "restarted, code and old token", server: server("auth-gen-token"), ..code };
    for (version, udp) in scenario.runs() {
        let server = Server::start(&scenario, version, udp).await;
        let mut session = Resumable::open(&server.cmd, None).await;
        server.signal("HUP");
        let end = json!(session.next_end().await);
        assert_eq!((&end["cause"], &end["reason"]), (&json!("expired"), &json!(SESSION_ENDED)), "{:?}", session.lines);
    }
}

/// O token vence com a Sessão no ar. O 2.7 diz; o 2.4 só deixa de usar a chave nova e encerra o cliente na renovação seguinte.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn token_that_expires_gives_way_to_the_password() {
    let server = "reneg-sec 12\nhand-window 5\nkeepalive 1 4\nauth-gen-token 5";
    let scenario = Scenario { name: "token expired", login: Login::Password, server, ..PLAIN };
    for (version, udp) in scenario.runs() {
        let server = Server::start(&scenario, version, udp).await;
        // O prazo curto antecipa a conta de que o servidor já devia estar com a chave nova.
        let mut session = Resumable::open(&server.cmd, Some(Duration::from_secs(5))).await;
        session.comes_back().await;
        assert!(session.lines.iter().any(|l| l == "logged in again with the saved password"), "{:?}", session.lines);
        assert!(!session.lines.iter().any(|l| l.contains("gave no token")), "{:?}", session.lines);
        session.session.shutdown().await;
    }
}

/// O administrador derruba o cliente pela interface de gerência: o servidor manda o `RESTART`, ou o `HALT`, que não quer a
/// volta.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn client_killed_by_the_administrator_comes_back_unless_told_to_stop() {
    let scenario = Scenario { name: "killed", server: "management 127.0.0.1 7505", ..PLAIN };
    for (version, udp) in scenario.runs() {
        let server = Server::start(&scenario, version, udp).await;
        let mut session = Resumable::open(&server.cmd, None).await;
        server.exec(&["python3", "-c", KILLER, ""]);
        session.comes_back().await;
        assert!(session.lines.contains(&"reconnecting: Tunnel dropped: The gateway asked to reconnect".to_string()), "{:?}", session.lines);
        server.exec(&["python3", "-c", KILLER, "HALT"]);
        let end = json!(session.next_end().await);
        let reason = "Tunnel dropped: The gateway ended the session and does not want this client back";
        assert_eq!((&end["cause"], &end["reason"]), (&json!("tunnel-dropped"), &json!(reason)), "{:?}", session.lines);
    }
}

/// O primeiro gateway sai do ar e não volta. Por UDP, com o `explicit-exit-notify 2`, ele manda ir ao seguinte.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn next_gateway_of_the_file_takes_over_when_the_first_one_leaves() {
    for (version, udp) in PLAIN.runs() {
        let notify = if udp { "explicit-exit-notify 2" } else { "" };
        let scenario = Scenario { name: "two gateways", login: Login::Password, server: notify, ..PLAIN };
        let (first, second) = (Server::start(&scenario, version, udp).await, Server::start(&scenario, version, udp).await);
        let mut cmd = first.cmd.clone();
        for list in ["remotes", "ca"] {
            let other = second.cmd["profile"]["openvpn"][list][0].clone();
            cmd["profile"]["openvpn"][list].as_array_mut().unwrap().push(other);
        }
        let mut session = Resumable::open(&cmd, None).await;
        first.signal("TERM");
        session.comes_back().await;
        let tried = |port: &Value| session.lines.iter().any(|l| l.starts_with(&format!("trying the gateway 127.0.0.1:{}/", port)));
        let port = |server: &Server| server.cmd["profile"]["port"].clone();
        assert_eq!((tried(&port(&first)), tried(&port(&second))), (!udp, true), "{:?}", session.lines);
        session.session.shutdown().await;
    }
}

/// O endereço do cliente muda com a Sessão no ar: outro socket é outra porta de origem para o servidor, que acha o cliente
/// pelo id do par. Por TCP, a rede muda e o endereço é o mesmo. Nos dois, ele confirma o pacote vazio do Engine.
#[tokio::test]
#[ignore = "runs the openvpn server in docker"]
async fn server_takes_the_new_address_of_the_client_and_answers_at_once() {
    let keyed = control_key_scenarios().into_iter().filter(|s| ["tls-auth", "tls-crypt", "tls-crypt-v2"].contains(&s.name));
    for scenario in [PLAIN].into_iter().chain(keyed) {
        for (version, udp) in scenario.runs() {
            let server = Server::start(&scenario, version, udp).await;
            let session = Resumable::open(&server.cmd, None).await;
            let State::Connected { ip, .. } = session.session.state() else { unreachable!() };
            let mut iface = session.os.take_packets();
            session.echo_by(&mut iface, ip).await;
            for _ in 0..2 {
                let acks = || server.log().lines().filter(|l| l.contains("WRITE") && l.contains("P_ACK_V1")).count();
                let before = acks();
                session.session.network_changed();
                // Longe dos 10 s da sondagem do servidor.
                let started = Instant::now();
                while acks() == before {
                    assert!(started.elapsed() < Duration::from_secs(5), "the server did not answer");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                session.echo_by(&mut iface, ip).await;
            }
            assert_eq!(server.log().contains("floated"), udp);
            session.session.shutdown().await;
        }
    }
}
