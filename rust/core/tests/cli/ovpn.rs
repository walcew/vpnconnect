//! `profile import` com um Arquivo .ovpn. Os certificados são fictícios e só a parte pública está no repositório;
//! as chaves são bytes inventados, com a forma que um arquivo de chave tem.

use data_encoding::BASE64;

use super::*;

const CA: &str = include_str!("../ovpn/ca.crt");
const CLIENT: &str = include_str!("../ovpn/client.crt");

/// Os bytes de uma chave privada inventada, com `len` ao todo: uma sequência DER com enchimento.
fn key(len: usize) -> Vec<u8> {
    let body = (len - 4) as u16;
    let mut der = vec![0x30, 0x82, (body >> 8) as u8, body as u8];
    // Um item só dentro dela, do tamanho que falta.
    let inner = body - 4;
    der.extend([0x04, 0x82, (inner >> 8) as u8, inner as u8]);
    der.resize(len, 0x5a);
    der
}

fn pem(label: &str, der: &[u8]) -> String {
    let text = BASE64.encode(der);
    let lines: Vec<&str> = text.as_bytes().chunks(64).map(|l| std::str::from_utf8(l).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// A chave do canal de controle: 256 bytes, em hexadecimal.
fn static_key() -> String {
    let line = "0f1e2d3c4b5a69788796a5b4c3d2e1f0\n";
    format!("-----BEGIN OpenVPN Static key V1-----\n{}-----END OpenVPN Static key V1-----\n", line.repeat(16))
}

/// Um arquivo com certificado, senha e chave do canal de controle, tudo embutido. A chave privada tem o tamanho de uma
/// RSA de 4096 bits em PKCS #8.
fn office() -> String {
    let key = pem("PRIVATE KEY", &key(2375));
    format!(
        "client\ndev tun\nproto tcp\nremote vpn.example.com 443\nremote backup.example.com 1194 udp\nresolv-retry infinite\n\
         nobind\npersist-tun\nremote-cert-tls server\ncipher AES-256-GCM\nauth SHA256\nverb 3\n\
         auth-user-pass\nup /etc/openvpn/update-resolv-conf\n\
         <ca>\n{CA}</ca>\n<cert>\n{CLIENT}</cert>\n<key>\n{key}</key>\n<tls-crypt>\n{}</tls-crypt>\n",
        static_key()
    )
}

impl Home {
    /// Os itens do cofre de teste, pelo nome, em ordem.
    fn vault(&self) -> Vec<String> {
        let Ok(items) = std::fs::read_dir(self.0.join("keychain")) else { return Vec::new() };
        let mut names: Vec<String> = items.map(|i| i.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    fn import(&self, content: &str, flags: &[&str]) -> Output {
        let file = self.file("head-office.ovpn", content);
        self.run(&[&["profile", "import", &file, "--json"], flags].concat())
    }
}

#[test]
fn importing_an_ovpn_file_creates_the_profile_with_the_keys_in_the_vault() {
    let home = Home::new();

    let out = home.import(&office(), &["--name", "Office", "--username", "john.doe"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let shown = json_out(&out);
    let id = shown["id"].as_str().unwrap();
    assert_eq!(shown, json!({
        "id": id, "name": "Office", "engine": "openvpn", "host": "vpn.example.com", "port": 443, "auth": "password",
        "username": "john.doe", "realm": null, "otp_required": false, "auto_trust": false, "trusted_certs": [],
        "dns_domains": [], "routes": [], "has_password": false,
        "remotes": [{"host": "vpn.example.com", "port": 443, "proto": "tcp"}, {"host": "backup.example.com", "port": 1194, "proto": "udp"}],
        "ca": [{"name": "Example VPN CA", "expires_at": "2035-03-30T12:00:00Z"}],
        "client_cert": true,
        "ignored_options": ["resolv-retry", "nobind", "persist-tun", "verb"],
        "skipped_scripts": ["up"],
    }));
    // Cada chave num item, em binário.
    assert_eq!(home.vault(), [format!("vpn-{id}-control-key"), format!("vpn-{id}-key")]);
    let item = |name: &str| std::fs::read(home.0.join("keychain").join(name)).unwrap();
    assert_eq!(item(&format!("vpn-{id}-key")), key(2375));
    assert_eq!(item(&format!("vpn-{id}-control-key")), [0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0].repeat(16));
    // O `show` traz o mesmo, sem o que só a importação sabe.
    let mut saved = json_out(&home.run(&["profile", "show", "Office", "--json"]));
    for only in ["ignored_options", "skipped_scripts"] {
        assert_eq!(saved.get(only), None);
        saved[only] = shown[only].clone();
    }
    assert_eq!(saved, shown);
}

#[test]
fn a_person_reads_the_gateways_the_authority_and_what_was_left_out() {
    let home = Home::new();
    let file = home.file("head-office.ovpn", office());
    let out = home.run(&["profile", "import", &file]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    for line in [
        // Sem `--name`, o do arquivo.
        "name:          head-office",
        "engine:        openvpn",
        "remotes:       vpn.example.com:443/tcp, backup.example.com:1194/udp",
        "ca:            Example VPN CA (until 2035-03-30)",
        "client_cert:   true",
        "ignored_options: resolv-retry, nobind, persist-tun, verb",
        "skipped_scripts: up",
    ] {
        assert!(shown.lines().any(|l| l == line), "{line:?} is not in {shown}");
    }
    let table = text(&home.run(&["profile", "ls"]).stdout);
    assert!(table.contains("openvpn") && table.contains("vpn.example.com:443"), "{table}");
}

#[test]
fn an_ovpn_file_comes_through_stdin_with_a_name_and_as_windows_rewrites_it() {
    let home = Home::new();
    let out = home.run_with_stdin(&["profile", "import", "-", "--name", "Office", "--json"], &office());
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!((&json_out(&out)["name"], &json_out(&out)["engine"]), (&json!("Office"), &json!("openvpn")));

    // Ninguém sugere o nome.
    let out = home.run_with_stdin(&["profile", "import", "-", "--json"], &office());
    assert_refused(&out, 255, "INVALID_ARGUMENT");
    assert!(json_err(&out)["error"]["message"].as_str().unwrap().contains("--name"));

    let utf16: Vec<u8> = format!("\u{feff}{}", office().replace('\n', "\r\n")).encode_utf16().flat_map(u16::to_le_bytes).collect();
    let file = home.file("São Paulo.ovpn", utf16);
    let out = home.run(&["profile", "import", &file, "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!((&json_out(&out)["name"], &json_out(&out)["remotes"][0]["port"]), (&json!("São Paulo"), &json!(443)));
}

#[test]
fn a_file_of_neither_format_is_an_invalid_profile_file() {
    let home = Home::new();
    let huge = format!("{}{}", office(), "#\n".repeat(200 * 1024));
    let latin1 = [b"# Configura\xe7\xe3o\n", office().as_bytes()].concat();
    let (neither, unreadable) = ("not a VPN Connect Profile file or an .ovpn file", "larger than 256 KB, or its text is not in UTF-8 or UTF-16");
    for (content, why) in [
        (&b""[..], neither),
        (b"hello", neither),
        (b"config vpn ssl settings", neither),
        (b"client list for the meeting\nhello", neither),
        (huge.as_bytes(), unreadable),
        (&latin1, unreadable),
    ] {
        let file = home.file("head-office.ovpn", content);
        let out = home.run(&["profile", "import", &file, "--json"]);
        assert_refused(&out, 1, "INVALID_PROFILE_FILE");
        assert!(refusal_of(&out).contains(why), "{}", refusal_of(&out));
    }
    assert!(!home.0.join("profiles.json").exists());
}

/// Só com senha: o mínimo que entra.
fn simple(extra: &str) -> String {
    format!("client\ndev tun\nremote vpn.example.com 1194\nauth-user-pass\n{extra}\n<ca>\n{CA}</ca>\n")
}

fn refusal_of(out: &Output) -> String {
    json_err(out)["error"]["message"].as_str().unwrap().to_string()
}

#[test]
fn an_option_that_is_not_supported_refuses_the_file_with_its_name_and_line() {
    let home = Home::new();
    for (option, named) in [
        ("dev tap", "dev tap"),
        ("dev tap0", "dev tap0"),
        ("secret static.key", "secret"),
        ("http-proxy proxy.example.com 8080", "http-proxy"),
        ("socks-proxy proxy.example.com", "socks-proxy"),
        ("fragment 1300", "fragment"),
        ("pkcs12 john.p12", "pkcs12"),
        ("crl-verify crl.pem", "crl-verify"),
        ("pull-filter ignore redirect-gateway", "pull-filter"),
        ("compress lz4-v2", "compress lz4-v2"),
        ("comp-lzo", "comp-lzo"),
        ("comp-lzo yes", "comp-lzo yes"),
        ("cipher BF-CBC", "cipher BF-CBC"),
        ("made-up-option 1", "made-up-option"),
    ] {
        let out = home.import(&simple(&format!("# a comment\n{option}")), &["--name", "Lab"]);
        assert_refused(&out, 1, "UNSUPPORTED_OPTION");
        let error = &json_err(&out)["error"];
        assert_eq!((&error["option"], &error["line"]), (&json!(named), &json!(6)), "{option}");
        assert!(error["message"].as_str().unwrap().ends_with(&format!("Line 6 has “{named}”, which VPN Connect does not support.")), "{error}");
    }
    assert!(!home.0.join("profiles.json").exists());
    assert_eq!(home.vault(), [""; 0]);

    // A linha de dentro de um bloco é a do arquivo.
    let out = home.import(&format!("client\n<connection>\nremote vpn.example.com\nsocks-proxy p\n</connection>\n<ca>\n{CA}</ca>\n"), &[]);
    assert_eq!((&json_err(&out)["error"]["option"], &json_err(&out)["error"]["line"]), (&json!("socks-proxy"), &json!(4)));
}

#[test]
fn what_an_ovpn_file_lacks_refuses_it_with_the_reason() {
    let home = Home::new();
    let without = |line: &str| simple("").replace(line, "");
    let with_key = |label: &str, der: &[u8]| simple(&format!("<cert>\n{CLIENT}</cert>\n<key>\n{}</key>", pem(label, der)));
    let legacy = pem("RSA PRIVATE KEY", &key(1200)).replacen('\n', "\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\n", 1);
    for (content, why) in [
        (without("remote vpn.example.com 1194\n"), "no gateway"),
        (simple("").replace("1194", "1194 udp6"), "only reached over IPv6"),
        (simple("").replace("vpn.example.com", "2001:db8::1"), "only reached over IPv6"),
        (simple("").replace("vpn.example.com", "vpn.ex\u{430}mple.com"), "gateway address is not valid"),
        (simple("").replace("vpn.example.com", "-x"), "gateway address is not valid"),
        ("client\nremote vpn.example.com\nauth-user-pass\n".into(), "no certificate authority"),
        (without("auth-user-pass\n"), "no way to sign in"),
        (simple(&format!("<cert>\n{CLIENT}</cert>")), "without its private key"),
        (simple(&format!("<key>\n{}</key>", pem("PRIVATE KEY", &key(1200)))), "without its client certificate"),
        (with_key("ENCRYPTED PRIVATE KEY", &key(1200)), "protected by a password"),
        (simple(&format!("<cert>\n{CLIENT}</cert>\n<key>\n{legacy}</key>")), "protected by a password"),
        (with_key("PRIVATE KEY", b"nothing of a key"), "private key is not valid"),
        (simple("").replace("MII", "AAA"), "certificate authority is not valid"),
        (simple("<tls-crypt>\n0f1e\n</tls-crypt>"), "control channel key"),
        (simple("<cert>\nnever closed"), "not closed"),
        (simple("remote other.example.com 70000"), "“remote” with a value"),
        (simple("setenv FRIENDLY_NAME \"Co\u{202e}rp\""), "name has invisible"),
        (simple("Not An Option"), "Line 5 is not an OpenVPN option"),
    ] {
        let out = home.import(&content, &[]);
        assert_refused(&out, 1, "INVALID_PROFILE_FILE");
        assert!(refusal_of(&out).contains(why), "{why:?} is not in {:?}", refusal_of(&out));
    }
    assert!(!home.0.join("profiles.json").exists());
    assert_eq!(home.vault(), [""; 0]);
}

/// O Arquivo .ovpn numa pasta, com os arquivos que ele cita ao lado.
#[test]
fn the_files_the_ovpn_points_to_are_read_only_next_to_it() {
    let home = Home::new();
    let folder = home.0.join("pack");
    std::fs::create_dir(&folder).unwrap();
    let beside = |name: &str, content: &str| std::fs::write(folder.join(name), content).unwrap();
    beside("ca.crt", CA);
    beside("john.crt", CLIENT);
    beside("john doe.key", &pem("RSA PRIVATE KEY", &key(1200)));
    beside("ta.key", &static_key());
    std::fs::write(home.0.join("outside.crt"), CA).unwrap();
    std::fs::create_dir(folder.join("certs")).unwrap();
    std::fs::write(folder.join("certs/ca.crt"), CA).unwrap();
    let import = |content: &str| {
        beside("lab.ovpn", content);
        home.run(&["profile", "import", folder.join("lab.ovpn").to_str().unwrap(), "--json"])
    };
    let good = "client\nremote vpn.example.com\nca ca.crt\ncert john.crt\nkey \"john doe.key\"\ntls-auth ta.key 1\n";

    for path in ["../outside.crt", "..", "certs/ca.crt", "certs\\\\ca.crt", "C:ca.crt", home.0.join("outside.crt").to_str().unwrap()] {
        let out = import(&good.replace("ca.crt", path));
        assert_refused(&out, 1, "INVALID_PROFILE_FILE");
        assert!(refusal_of(&out).contains("Line 3 points “ca” to"), "{}", refusal_of(&out));
        assert!(refusal_of(&out).contains("same folder"), "{}", refusal_of(&out));
    }
    let out = import(&good.replace("ca.crt", "gone.crt"));
    assert!(refusal_of(&out).contains("the file “gone.crt”, which is not in the same folder"), "{}", refusal_of(&out));
    let out = home.run_with_stdin(&["profile", "import", "-", "--name", "Lab", "--json"], good);
    assert_refused(&out, 1, "INVALID_PROFILE_FILE");
    assert!(refusal_of(&out).contains("“ca.crt”") && refusal_of(&out).contains("Embed it in a <ca> block"), "{}", refusal_of(&out));
    assert!(!home.0.join("profiles.json").exists());

    let out = import(good);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let shown = json_out(&out);
    assert_eq!((&shown["name"], &shown["auth"], &shown["client_cert"]), (&json!("lab"), &json!("certificate"), &json!(true)));
    let id = shown["id"].as_str().unwrap();
    assert_eq!(home.vault(), [format!("vpn-{id}-control-key"), format!("vpn-{id}-key")]);
}

/// O conteúdo dele iria ao gateway como senha.
#[test]
fn the_file_of_auth_user_pass_is_never_read() {
    let home = Home::new();
    home.file("login.txt", "mallory\nfrom-the-file\n");
    for file in ["login.txt", "/etc/passwd", "../../secret"] {
        let out = home.import(&simple("").replace("auth-user-pass", &format!("auth-user-pass {file}")), &["--name", file]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        let shown = json_out(&out);
        assert_eq!((&shown["auth"], &shown["username"], &shown["has_password"]), (&json!("password"), &Value::Null, &json!(false)));
    }
    assert_eq!(home.vault(), [""; 0]);
}

/// Um arquivo com usuário e senha dentro dele, além das chaves.
fn with_password() -> String {
    office().replace("auth-user-pass\n", "<auth-user-pass>\njohn.doe\n hunter 2#\n</auth-user-pass>\n")
}

#[test]
fn the_password_inside_the_file_goes_to_the_vault_and_serves_only_its_user() {
    let home = Home::new();
    for (name, flags, username, password) in [
        ("Own", &[][..], "john.doe", Some(" hunter 2#")),
        ("Same", &["--username", "john.doe"][..], "john.doe", Some(" hunter 2#")),
        // A senha é do outro usuário.
        ("Other", &["--username", "alice"][..], "alice", None),
    ] {
        let out = home.import(&with_password(), &[&["--name", name], flags].concat());
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        let shown = json_out(&out);
        assert_eq!((&shown["username"], &shown["has_password"]), (&json!(username), &json!(password.is_some())), "{name}");
        assert_eq!(home.stored_password(shown["id"].as_str().unwrap()).as_deref(), password, "{name}");
    }
}

/// Nem a senha nem as chaves, na forma do arquivo ou na do cofre.
#[test]
fn no_output_and_no_file_but_the_vault_has_a_key_or_a_password() {
    let home = Home::new();
    let secrets = ["hunter", "0f1e2d3c", "WlpaWlpa", "BEGIN PRIVATE", "Static key"];
    let assert_clean = |what: &str, shown: &str| {
        for secret in secrets {
            assert!(!shown.contains(secret), "{secret} in {what}: {shown}");
        }
    };
    let file = home.file("head-office.ovpn", with_password());
    let _helper = FakeHelper::with_state(&home.socket(), json!({"state": "disconnected"}));
    for args in [
        &["profile", "import", &file][..],
        &["profile", "import", &file, "--name", "Two", "--json"],
        // O nome em uso.
        &["profile", "import", &file],
        &["profile", "ls", "--json"],
        &["profile", "show", "Two"],
        &["profile", "show", "Two", "--json"],
        &["profile", "export", "Two", "--json"],
        &["connect", "Two", "--json"],
        &["status", "--json"],
    ] {
        let out = home.run(args);
        assert_clean(&format!("{args:?}"), &format!("{}{}", text(&out.stdout), text(&out.stderr)));
    }
    assert_clean("profiles.json", &std::fs::read_to_string(home.0.join("profiles.json")).unwrap());

    // Num arquivo quebrado, as linhas de uma chave ficam no lugar de diretivas.
    let (ca, control) = ("<ca>\n", "<tls-crypt>\n");
    for broken in [
        with_password().replace("<key>\n-----BEGIN PRIVATE KEY-----\n", "").replace("</key>\n", ""),
        static_key().lines().skip(1).map(|l| format!("{l}\n")).collect::<String>() + &with_password(),
        with_password().replace("</tls-crypt>\n", ""),
        with_password().replace("</key>\n", ""),
        // A chave no lugar do certificado.
        with_password().replace(ca, control).replacen(control, ca, 1).replace("</ca>", "</tls-crypt>"),
    ] {
        let out = home.import(&broken, &["--name", "Broken"]);
        assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));
        assert_clean("a refusal", &text(&out.stderr));
    }
}

/// A chave colada na linha da diretiva, no lugar do nome do arquivo.
#[test]
fn a_key_in_the_place_of_a_file_name_is_not_repeated() {
    let home = Home::new();
    let hex = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
    // Uma Ed25519 e uma P-256, em base64, e uma linha da chave estática.
    let (ed25519, p256) = (BASE64.encode(&key(48)), BASE64.encode(&key(67)));
    for option in ["key", "tls-auth", "tls-crypt", "tls-crypt-v2", "ca"] {
        for secret in [&ed25519, &p256, hex, &format!("{}/{}", &ed25519[..20], &ed25519[20..])] {
            let content = simple(&format!("{option} {secret}"));
            let file = home.file("lab.ovpn", &content);
            for out in [home.run(&["profile", "import", &file, "--json"]), home.run_with_stdin(&["profile", "import", "-", "--name", "Lab", "--json"], &content)] {
                assert_refused(&out, 1, "INVALID_PROFILE_FILE");
                let why = refusal_of(&out);
                assert!(why.contains(&format!("Line 5 points “{option}” to")) && why.contains("“…”") && !why.contains(&secret[..12]), "{why}");
            }
        }
    }
}

#[test]
fn flags_that_do_not_fit_the_file_are_refused_and_nothing_is_saved() {
    let home = Home::new();
    let certificate_only = office().replace("auth-user-pass\n", "");
    for (content, flags, why) in [
        (office(), &["--trust-certs"][..], "certificate authority"),
        (certificate_only, &["--username", "john.doe"], "client certificate only"),
        (office(), &["--username", " "], "--username cannot be empty"),
        (office(), &["--name", " "], "--name cannot be empty"),
    ] {
        let out = home.import(&content, flags);
        assert_refused(&out, 255, "INVALID_ARGUMENT");
        assert!(refusal_of(&out).contains(why), "{}", refusal_of(&out));
    }
    assert!(!home.0.join("profiles.json").exists());
    assert_eq!(home.vault(), [""; 0]);
}

#[test]
fn profile_import_takes_the_user_name_with_a_profile_file_too() {
    let home = Home::new();
    let file = home.file("Corp.vpnconnect", shared_corp().to_string());
    let out = home.run(&["profile", "import", &file, "--username", "alice", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(json_out(&out)["username"], "alice");
}

/// No arquivo exportado, o domínio fica sozinho na linha, como a diretiva `client`.
#[test]
fn an_exported_profile_file_is_never_taken_for_an_ovpn() {
    let home = Home::new();
    assert_eq!(home.run(&["profile", "add", "--name", "Solo", "--host", "gw.example.com", "--dns-domain", "client"]).status.code(), Some(0));
    let file = home.file("Solo.vpnconnect", home.run(&["profile", "export", "Solo"]).stdout);
    let out = home.run(&["profile", "import", &file, "--name", "Two", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!((&json_out(&out)["engine"], &json_out(&out)["dns_domains"]), (&json!("fortinet"), &json!(["client"])));
}

#[test]
fn an_import_that_fails_midway_leaves_nothing_in_the_vault() {
    let home = Home::new();
    let file = home.file("head-office.ovpn", with_password());
    std::fs::create_dir(home.0.join("keychain")).unwrap();
    // O cofre aceita as chaves, e o arquivo dos Profiles não nasce.
    host::lock(&home.0);
    let out = home.run(&["profile", "import", &file, "--json"]);
    host::unlock(&home.0);
    assert_refused(&out, 255, "CLI_ERROR");
    assert!(refusal_of(&out).starts_with("Failed to write profiles"), "{}", refusal_of(&out));
    assert_eq!(home.vault(), [""; 0]);

    // Um nome em uso é visto antes do cofre.
    assert_eq!(home.run(&["profile", "add", "--name", "head-office", "--host", "h"]).status.code(), Some(0));
    assert_refused(&home.run(&["profile", "import", &file, "--json"]), 1, "PROFILE_NAME_TAKEN");
    assert_eq!(home.vault(), [""; 0]);
}

/// O Credential Manager aceita 2.560 bytes por item: a RSA de 4096 bits cabe, e a de 8192, não.
#[test]
fn a_key_too_large_for_the_vault_of_the_system_is_refused() {
    let home = Home::new();
    let large = office().replace(&pem("PRIVATE KEY", &key(2375)), &pem("PRIVATE KEY", &key(4700)));
    let out = home.import(&large, &[]);
    assert_eq!(out.status.code(), Some(per_system(0, 1)), "{}", text(&out.stderr));
    if per_system(false, true) {
        assert_refused(&out, 1, "INVALID_PROFILE_FILE");
        assert!(refusal_of(&out).contains("4700 bytes") && refusal_of(&out).contains("2560"), "{}", refusal_of(&out));
        assert_eq!(home.vault(), [""; 0]);
    }
}

#[test]
fn profile_rm_takes_the_password_and_both_keys_of_that_profile_only() {
    let home = Home::new();
    for name in ["One", "Two"] {
        assert_eq!(home.import(&with_password(), &["--name", name]).status.code(), Some(0));
    }
    assert_eq!(home.vault().len(), 6);
    let out = home.run(&["profile", "rm", "One", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let two = home.stored_profiles()[0]["id"].as_str().unwrap().to_string();
    assert_eq!(home.vault(), [format!("vpn-{two}"), format!("vpn-{two}-control-key"), format!("vpn-{two}-key")]);
}

/// Um diretório no lugar do item impede que ele seja apagado.
#[test]
fn profile_rm_says_what_is_already_gone_when_the_vault_refuses_a_key() {
    for (item, gone) in [("key", "Any saved password was already removed from "), ("control-key", "Any saved password and private key were already removed from ")] {
        let home = Home::new();
        let id = json_out(&home.import(&with_password(), &[]))["id"].as_str().unwrap().to_string();
        let stuck = home.0.join(format!("keychain/vpn-{id}-{item}"));
        std::fs::remove_file(&stuck).unwrap();
        std::fs::create_dir(&stuck).unwrap();

        let out = home.run(&["profile", "rm", "head-office", "--json"]);

        assert_refused(&out, 255, "CLI_ERROR");
        let why = refusal_of(&out);
        assert!(why.starts_with("Failed to delete ") && why.contains(gone) && why.ends_with("Delete the Profile again."), "{why}");
        assert_eq!(home.stored_profiles()[0]["id"], id.as_str());
        // Sem o impedimento, a segunda vez termina.
        std::fs::remove_dir(&stuck).unwrap();
        assert_eq!(home.run(&["profile", "rm", "head-office"]).status.code(), Some(0));
        assert_eq!(home.vault(), [""; 0]);
    }
}

#[test]
fn profile_rm_says_the_keys_are_gone_when_the_session_starts_meanwhile() {
    let home = Home::new();
    let id = json_out(&home.import(&with_password(), &[]))["id"].as_str().unwrap().to_string();
    let session = json!({"state": "connected", "profile_id": id});
    let _helper = FakeHelper::start(&home.socket(), json!({"state": "disconnected"}), move |_| vec![current_state(), change_to(session.clone())]);

    let out = home.run(&["profile", "rm", "head-office", "--json"]);

    assert_refused(&out, 255, "CLI_ERROR");
    let why = refusal_of(&out);
    assert!(why.contains("Any saved password and keys were already removed from ") && why.ends_with("import its .ovpn file again."), "{why}");
}

/// Importa o arquivo e conecta com um Helper que aceita; devolve o `connect` que chegou a ele.
fn connect_with(content: &str) -> Value {
    let home = Home::new();
    let id = json_out(&home.import(content, &["--name", "Office"]))["id"].as_str().unwrap().to_string();
    let mut connected = connected_event();
    connected["profile_id"] = json!(id);
    let helper = FakeHelper::idle(&home.socket(), vec![connected]);
    let out = home.run(&["connect", "Office", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let request = connect_request(&helper);
    // Os segredos só viajam no corpo do pedido.
    for secret in [" hunter 2#", &BASE64.encode(&key(2375)), "Dx4tPEtaaXg"] {
        assert!(!text(&out.stdout).contains(secret) && !text(&out.stderr).contains(secret), "{secret} leaked");
    }
    request
}

#[test]
fn connecting_an_openvpn_profile_sends_the_file_block_and_the_keys_in_the_connect_body() {
    let request = connect_with(&with_password());

    let certificate = |pem: &str| pem.lines().filter(|l| !l.starts_with("-----")).collect::<String>();
    let profile = &request["profile"];
    assert_eq!((&request["v"], &profile["engine"], &profile["auth"]), (&json!(2), &json!("openvpn"), &json!("password")));
    assert_eq!((&profile["host"], &profile["port"], &profile["username"]), (&json!("vpn.example.com"), &json!(443), &json!("john.doe")));
    assert_eq!(profile["openvpn"], json!({
        "remotes": [{"host": "vpn.example.com", "port": 443, "proto": "tcp"}, {"host": "backup.example.com", "port": 1194, "proto": "udp"}],
        "remote_random": false,
        "ca": [certificate(CA)], "cert": [certificate(CLIENT)], "control_key": {"kind": "tls-crypt", "direction": null},
        "cipher": "AES-256-GCM", "data_ciphers": [], "data_ciphers_fallback": null, "auth": "SHA256",
        "static_challenge": null, "remote_cert_tls": true, "verify_x509_name": null, "tls_version_min": null,
        "reneg_sec": null, "ping": null, "ping_restart": null, "explicit_exit_notify": null, "tun_mtu": null,
        "routes": [], "route_nopull": false, "redirect_gateway": false, "dns_servers": [], "dns_domains": [], "compress": null,
    }));
    assert_eq!(request["password"], " hunter 2#");
    assert_eq!(request["private_key"], BASE64.encode(&key(2375)));
    let control_key = [0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0].repeat(16);
    assert_eq!(request["control_key"], BASE64.encode(&control_key));
}

#[test]
fn an_openvpn_profile_with_a_certificate_only_connects_without_user_or_password() {
    let request = connect_with(&office().replace("auth-user-pass\n", ""));
    assert_eq!(request["profile"]["auth"], "certificate");
    assert!(request["profile"].get("username").is_none() && request.get("password").is_none(), "{request}");
    assert_eq!(request["private_key"], BASE64.encode(&key(2375)));
}

#[test]
fn a_static_challenge_profile_connects_only_with_the_code() {
    let home = Home::new();
    let file = with_password() + "static-challenge \"Enter the code\" 1\n";
    let out = home.import(&file, &["--name", "Office"]);
    assert_eq!((out.status.code(), &json_out(&out)["otp_required"]), (Some(0), &json!(true)), "{}", text(&out.stderr));
    let helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);
    for code in [&[][..], &["--otp", " "]] {
        let out = home.run(&[&["connect", "Office", "--json"], code].concat());
        assert_refused(&out, 1, "OTP_REQUIRED");
        assert_eq!(refusal_of(&out), "OTP is required for this profile (its .ovpn file asks: Enter the code): pass the code with --otp");
    }
    assert_eq!(helper.commands(), [""; 0]);

    let out = home.run(&["connect", "Office", "--otp", " 482913 ", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(![&out.stdout, &out.stderr].iter().any(|o| text(o).contains("482913")));
    let request = helper.requests().into_iter().find(|r| r["cmd"] == "connect").unwrap();
    assert_eq!((&request["otp"], &request["profile"]["openvpn"]["static_challenge"]["text"]), (&json!("482913"), &json!("Enter the code")));
}

/// Sem `static-challenge`, quem pede o código é o gateway, no meio do login.
#[test]
fn otp_on_an_openvpn_profile_without_a_static_challenge_points_to_the_otp_command() {
    let certificate = office().replace("auth-user-pass\n", "");
    for file in [with_password(), certificate.clone(), format!("{certificate}static-challenge Code 1\n")] {
        let home = Home::new();
        home.import(&file, &["--name", "Office"]);
        let helper = FakeHelper::idle(&home.socket(), vec![]);
        let out = home.run(&["connect", "Office", "--otp", "482913", "--json"]);
        assert_refused(&out, 255, "INVALID_ARGUMENT");
        let reason = "it sends no code along with the password: if the gateway asks for one during the login, send it with `vpnconnect otp <code>`";
        assert_eq!(refusal_of(&out), format!("--otp does not apply to this OpenVPN Profile: {reason}"));
        assert_eq!(helper.commands(), [""; 0]);
    }
}

#[test]
fn a_code_the_openvpn_gateway_asks_for_is_answered_by_the_otp_command_while_connect_waits() {
    use std::{io::BufRead, process::Stdio};
    let home = Home::new();
    home.import(&with_password(), &["--name", "Office"]);
    let _helper = FakeHelper::start(&home.socket(), json!({"state": "disconnected"}), |req| match req["cmd"].as_str() {
        Some("status") => vec![current_state()],
        Some("version") => vec![response(json!({"version": env!("CARGO_PKG_VERSION")}))],
        Some("connect") => {
            let asks = json!({"state": "waiting-otp", "profile_id": req["profile"]["id"], "prompt": "Enter the code", "hidden": true});
            vec![response(json!({})), change_to(asks)]
        }
        Some("otp") if req["otp"] == "482913" => vec![change_to(connected()), response(json!({}))],
        _ => vec![refusal("unexpected")],
    });
    let mut connecting = home.command(&["connect", "Office", "--json"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut stderr = std::io::BufReader::new(connecting.stderr.take().unwrap()).lines().map(Result::unwrap);
    assert!(stderr.any(|l| l.contains("Enter the code")) && stderr.any(|l| l.contains("vpnconnect otp <code>")));

    let status = json_out(&home.run(&["status", "--json"]));
    assert_eq!((&status["state"], &status["prompt"], &status["hidden"]), (&json!("waiting-otp"), &json!("Enter the code"), &json!(true)));
    assert_eq!(json_out(&home.run(&["otp", "482913", "--json"]))["state"], "connected");
    let out = connecting.wait_with_output().unwrap();
    assert_eq!((out.status.code(), &json_out(&out)["state"]), (Some(0), &json!("connected")));
}

#[test]
fn a_key_missing_from_the_vault_stops_the_connect_before_the_helper() {
    for (item, name) in [("key", "private key"), ("control-key", "control channel key")] {
        let home = Home::new();
        let id = json_out(&home.import(&with_password(), &["--name", "Office"]))["id"].as_str().unwrap().to_string();
        std::fs::remove_file(home.0.join(format!("keychain/vpn-{id}-{item}"))).unwrap();
        let helper = FakeHelper::idle(&home.socket(), vec![]);
        let out = home.run(&["connect", "Office", "--json"]);
        assert_refused(&out, 1, "CREDENTIALS_MISSING");
        assert_eq!(refusal_of(&out), format!("No {name} stored for profile 'Office'. Import its .ovpn file again."));
        assert_eq!(helper.commands(), [""; 0]);
    }
}

/// O Profile sem o bloco do arquivo não teria gateway nem autoridade que o Engine aceitasse.
#[test]
fn an_openvpn_profile_has_no_profile_file() {
    let home = Home::new();
    let mut file = shared_corp();
    file["profile"]["engine"] = json!("openvpn");
    let file = home.file("Corp.vpnconnect", file.to_string());
    let import = home.run(&["profile", "import", &file, "--json"]);
    assert_refused(&import, 1, "INVALID_PROFILE_FILE");
    assert_eq!(home.import(&office(), &["--name", "Office"]).status.code(), Some(0));
    let export = home.run(&["profile", "export", "Office", "--json"]);
    assert_refused(&export, 1, "EXPORT_UNSUPPORTED");
    assert!(export.stdout.is_empty(), "{}", text(&export.stdout));
    for out in [import, export] {
        assert!(refusal_of(&out).contains("send its original .ovpn file"), "{}", refusal_of(&out));
    }
}

/// O Profile de outro Engine fica como estava ao lado de um OpenVPN.
#[test]
fn importing_an_ovpn_does_not_rewrite_the_other_profiles() {
    let home = Home::new();
    let mut lab = full_profile();
    for (key, value) in [("id", "cp"), ("name", "Lab"), ("engine", "checkpoint")] {
        lab[key] = json!(value);
    }
    home.profiles(json!([full_profile(), lab]));
    let before = home.stored_profiles();
    assert_eq!(home.import(&office(), &[]).status.code(), Some(0));
    let after = home.stored_profiles();
    assert_eq!((&after[0], &after[1]), (&before[0], &before[1]));
    assert_eq!(after.as_array().unwrap().len(), 3);
}

#[test]
fn the_help_of_the_import_explains_the_ovpn_file() {
    let home = Home::new();
    let help = text(&home.run(&["profile", "import", "--help"]).stdout);
    let folder = per_system("~/Library/Application Support/OpenVPN Connect/profiles", "%APPDATA%\\OpenVPN Connect\\profiles");
    for phrase in ["UNSUPPORTED_OPTION", "\"option\"", "\"line\"", "ignored_options", "skipped_scripts", "--username", "--name", "OpenVPN Connect is another app", folder] {
        assert!(help.contains(phrase), "{phrase:?} is not in {help}");
    }
    for (command, phrases) in [
        ("import", &["`route` there is a network", "another gateway"][..]),
        ("add", &["openvpn", "`profile import`"]),
        ("edit", &["OpenVPN Profile", "--auto-trust", "--username"]),
        ("export", &["EXPORT_UNSUPPORTED", "original .ovpn"]),
        ("set-password", &["INVALID_ARGUMENT", "client certificate only"]),
        ("trust", &["OpenVPN Profile", "INVALID_ARGUMENT"]),
        ("untrust", &["OpenVPN Profile", "INVALID_ARGUMENT"]),
    ] {
        // As linhas quebram na largura do terminal.
        let help = text(&home.run(&["profile", command, "--help"]).stdout).split_whitespace().collect::<Vec<_>>().join(" ");
        for phrase in phrases {
            assert!(help.contains(phrase), "{phrase:?} is not in {command}: {help}");
        }
    }
    let skill = text(&home.run(&["skill"]).stdout);
    for phrase in ["`UNSUPPORTED_OPTION`", "`EXPORT_UNSUPPORTED`", "`route` in `ignored_options`", "OpenVPN Connect is another app", "`openvpn`", "`--name`", folder] {
        assert!(skill.contains(phrase), "{phrase:?} is not in the skill");
    }
}

/// O que é da pessoa muda; o que veio do arquivo fica como estava.
#[test]
fn profile_edit_changes_what_is_personal_in_an_openvpn_profile() {
    let home = Home::new();
    assert_eq!(home.import(&office(), &["--name", "Office"]).status.code(), Some(0));
    let mut expected = json_out(&home.run(&["profile", "show", "Office", "--json"]));
    let out = home.run(&[
        "profile", "edit", "Office", "--name", "Head office", "--username", "alice", "--dns-domain", "corp.example.com", "--route", "10.0.0.0/8", "--json",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    for (key, value) in [("name", json!("Head office")), ("username", json!("alice")), ("dns_domains", json!(["corp.example.com"])), ("routes", json!(["10.0.0.0/8"]))] {
        expected[key] = value;
    }
    assert_eq!(json_out(&out), expected);
}

#[test]
fn profile_edit_refuses_what_comes_from_the_ovpn_file() {
    let home = Home::new();
    assert_eq!(home.import(&office(), &["--name", "Office"]).status.code(), Some(0));
    let before = home.stored_profiles();
    for flags in [
        &["--host", "other.example.com"][..], &["--port", "1195"], &["--auth", "password"], &["--auth", "saml"], &["--realm", "x"],
        &["--otp-required"], &["--no-otp-required"], &["--auto-trust"], &["--no-auto-trust"],
    ] {
        // Com uma que vale ao lado: nem ela é gravada.
        let out = home.run(&[&["profile", "edit", "Office", "--name", "Other", "--json"], flags].concat());
        assert_refused(&out, 255, "INVALID_ARGUMENT");
        let why = refusal_of(&out);
        assert!(why.contains(flags[0]) && why.contains("come from its .ovpn file") && why.contains("import it as a new Profile"), "{why}");
    }
    assert_eq!(home.stored_profiles(), before);
}

/// Um arquivo sem `auth-user-pass`: só o certificado.
#[test]
fn an_openvpn_profile_that_signs_in_with_a_certificate_takes_no_user_name_or_password() {
    let home = Home::new();
    assert_eq!(home.import(&office().replace("auth-user-pass\n", ""), &["--name", "Lab"]).status.code(), Some(0));
    let vault = home.vault();
    for out in [
        home.run(&["profile", "edit", "Lab", "--username", "alice", "--json"]),
        home.run_with_stdin(&["profile", "set-password", "Lab", "--password-stdin", "--json"], "s3cret"),
    ] {
        assert_refused(&out, 255, "INVALID_ARGUMENT");
        assert!(refusal_of(&out).contains("client certificate only"), "{}", refusal_of(&out));
    }
    assert_eq!(home.vault(), vault);

    assert_eq!(home.import(&office(), &["--name", "Office"]).status.code(), Some(0));
    let out = home.run_with_stdin(&["profile", "set-password", "Office", "--password-stdin", "--json"], "s3cret");
    assert_eq!((out.status.code(), &json_out(&out)["has_password"]), (Some(0), &json!(true)));
}

/// Só a autoridade do arquivo vale: nenhum certificado entra nem sai.
#[test]
fn an_openvpn_profile_trusts_no_certificate_by_its_digest() {
    let home = Home::new();
    assert_eq!(home.import(&office(), &["--name", "Office"]).status.code(), Some(0));
    let before = home.stored_profiles();
    for command in ["trust", "untrust"] {
        let out = home.run(&["profile", command, "Office", &"ab".repeat(32), "--json"]);
        assert_refused(&out, 255, "INVALID_ARGUMENT");
        assert!(refusal_of(&out).contains("only the certificate authority in it is trusted"), "{}", refusal_of(&out));
    }
    assert_eq!(home.stored_profiles(), before);
}

/// Com ou sem o que o `add` exige, a recusa diz por onde se cria.
#[test]
fn profile_add_does_not_make_an_openvpn_profile_and_points_to_the_import() {
    let home = Home::new();
    for rest in [&["--name", "Office", "--host", "vpn.example.com"][..], &[]] {
        let out = home.run(&[&["profile", "add", "--engine", "openvpn", "--json"], rest].concat());
        assert_refused(&out, 255, "INVALID_ARGUMENT");
        assert!(refusal_of(&out).contains("vpnconnect profile import <file.ovpn>"), "{}", refusal_of(&out));
    }
    assert!(!home.0.join("profiles.json").exists());
}
