//! A CLI `vpnconnect` de ponta a ponta: roda o `src/bin/vpnconnect.rs`, com a entrada do app, e
//! `VPNCONNECT_TEST_HOME` (só no build de debug), que troca o diretório de config, o Keychain
//! e o socket do Helper pelos de um diretório temporário, diante de um Helper falso. Confere
//! stdout, stderr, código de saída e os requests que chegaram ao socket.

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{json, Value};
use vpnconnect_fake_helper::host::per_system;
use vpnconnect_fake_helper::{change_to, current_state, event, hang_up, host, refusal, response, state, unauthorized, FakeHelper};

/// O import do Arquivo .ovpn.
#[path = "cli/ovpn.rs"]
mod ovpn;

const BIN: &str = env!("CARGO_BIN_EXE_vpnconnect");

/// O diretório de teste de um caso, apagado no fim.
struct Home(PathBuf);

impl Home {
    fn new() -> Self {
        // Curto: o caminho do socket do Unix tem limite de ~100 bytes.
        let dir = std::env::temp_dir().join(format!("vpnc-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("helper.sock")
    }

    fn profiles(&self, profiles: Value) {
        std::fs::write(self.0.join("profiles.json"), profiles.to_string()).unwrap();
    }

    fn settings(&self, settings: Value) {
        std::fs::write(self.0.join("settings.json"), settings.to_string()).unwrap();
    }

    /// A senha do Profile no Keychain em arquivo do test home.
    fn password(&self, id: &str, password: &str) {
        std::fs::create_dir_all(self.0.join("keychain")).unwrap();
        std::fs::write(self.0.join("keychain").join(format!("vpn-{id}")), password).unwrap();
    }

    /// As URLs que a CLI mandou abrir no navegador (no test home, o `open` só as registra).
    fn opened_urls(&self) -> Vec<String> {
        std::fs::read_to_string(self.0.join("opened-urls")).unwrap_or_default().lines().map(str::to_string).collect()
    }

    /// O que a CLI gravou em `profiles.json`; array vazio se o arquivo não existe.
    fn stored_profiles(&self) -> Value {
        std::fs::read_to_string(self.0.join("profiles.json")).map_or(json!([]), |s| serde_json::from_str(&s).unwrap())
    }

    fn stored_settings(&self) -> Value {
        serde_json::from_str(&std::fs::read_to_string(self.0.join("settings.json")).unwrap()).unwrap()
    }

    /// A senha do Profile no Keychain em arquivo, se houver.
    fn stored_password(&self, id: &str) -> Option<String> {
        std::fs::read_to_string(self.0.join("keychain").join(format!("vpn-{id}"))).ok()
    }

    /// Roda com `input` na stdin.
    fn run_with_stdin(&self, args: &[&str], input: &str) -> Output {
        use std::io::Write;
        let mut child = self.command(args).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.args(args).env("VPNCONNECT_TEST_HOME", &self.0);
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN).args(args).env("VPNCONNECT_TEST_HOME", &self.0).output().unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A stdout de um `--json`: exatamente uma linha de JSON.
fn json_out(out: &Output) -> Value {
    let stdout = text(&out.stdout);
    assert_eq!(stdout.lines().count(), 1, "stdout: {stdout}");
    serde_json::from_str(&stdout).unwrap()
}

fn profile(id: &str, name: &str) -> Value {
    json!({"id": id, "name": name, "host": "vpn.example.com", "port": 443, "auth_type": "Password",
           "username": "alice", "realm": null, "trusted_certs": [], "extra_args": []})
}

fn connected() -> Value {
    json!({"state": "connected", "profile_id": "p1", "ip": "10.0.0.2", "since": "2026-01-01T10:00:00Z",
           "dns_servers": ["10.0.0.1"], "dns_suffixes": ["corp.example.com"], "expires_at": "2026-01-01T18:00:00Z"})
}

#[test]
fn a_name_with_accents_and_an_ellipsis_arrives_whole() {
    let home = Home::new();
    let name = "Conexão São Paulo…";
    assert_eq!(home.run(&["profile", "add", "--name", name, "--host", "h"]).status.code(), Some(0));

    let json = home.run(&["profile", "ls", "--json"]);
    // No Windows o JSON sai só em ASCII, que o PowerShell lê igual em qualquer página de código.
    assert_eq!(json.stdout.is_ascii(), per_system(false, true), "{}", text(&json.stdout));
    assert_eq!(json_out(&json)[0]["name"], name);

    let table = home.run(&["profile", "ls"]);
    assert!(text(&table.stdout).contains(name), "{}", text(&table.stdout));
}

#[test]
fn version_shows_the_app_version() {
    let out = Home::new().run(&["--version"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(text(&out.stdout).trim(), format!("vpnconnect {}", env!("CARGO_PKG_VERSION")));
}

#[test]
fn help_exits_zero() {
    let out = Home::new().run(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).contains("status"), "{}", text(&out.stdout));
}

#[test]
fn no_arguments_print_the_same_as_help() {
    let home = Home::new();
    let out = home.run(&[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), text(&home.run(&["--help"]).stdout));
}

/// As frases da ajuda que citam o sistema.
#[test]
fn help_names_the_system() {
    let home = Home::new();
    let access = per_system(
        "Only root and the user logged in at the console can talk to the Helper.",
        "Access to the Helper is restricted: only the system",
    );
    let elevation = per_system(
        "On macOS, `install` and `uninstall` open the administrator dialog: the password is typed there, never in \
         the terminal, and cancelling it exits 1 with HELPER_INSTALL_CANCELLED. On Windows they open the administrator \
         permission prompt, or run directly in an elevated terminal; a refused prompt, or nobody there to answer it, exits \
         1 with ELEVATION_DENIED and changes nothing. Other failures exit 1 with HELPER_INSTALL_FAILED.",
        "The same installer as the app. `install` and `uninstall` open the administrator permission prompt, or run \
         directly in an elevated terminal; a refused prompt, or nobody there to answer it, exits 1 with ELEVATION_DENIED \
         and changes nothing. Other failures exit 1 with HELPER_INSTALL_FAILED.",
    );
    let install = per_system(
        "from the app. On macOS a Helper other than the one the app was built with is refused, and the installed one \
         stays. Prints the status after the install.",
        "from the app. Prints the status after the install.",
    );
    let phrases: &[(&[&str], &str)] = &[
        (&[], access),
        (&[], per_system("Helper, the root daemon the VPN runs in", "Helper, the Windows service the VPN runs in")),
        (&[], per_system("install it for the agents on this Mac", "install it for the agents on this PC")),
        (&["status"], per_system("no longer exists on this Mac.", "no longer exists on this PC.")),
        (&["connect"], per_system("the password comes from the Keychain (no prompt,", "the password comes from Windows Credential Manager (no prompt,")),
        (
            &["profile", "rm"],
            per_system(
                "If the Keychain refuses to delete the password, the Profile stays.",
                "If Windows Credential Manager refuses to delete the password, the Profile stays.",
            ),
        ),
        (
            &["profile", "set-password"],
            per_system("Save the Profile's password in the Keychain. It is read", "Save the Profile's password in Windows Credential Manager. It is read"),
        ),
        (&["skill"], per_system("and link it for the agents present", "and copy it for the agents present")),
        (&["skill"], per_system("and links it from the skills folder of Claude Code", "and copies it to the skills folder of Claude Code")),
        (
            &["profile", "set-password"],
            per_system(
                "Example: printf '%s' \"$PASSWORD\" | vpnconnect profile set-password Corp --password-stdin",
                "run `$OutputEncoding = [Text.UTF8Encoding]::new($false)` first, or accented characters are lost.\n\n\
                 Example: $env:PASSWORD | vpnconnect profile set-password Corp --password-stdin",
            ),
        ),
        (&["helper"], elevation),
        (&["helper", "install"], install),
    ];
    for (command, phrase) in phrases {
        let out = home.run(&[command, &["--help"][..]].concat());
        assert!(text(&out.stdout).contains(phrase), "{command:?}: {}", text(&out.stdout));
    }
}

/// No Windows, o help de nenhum comando cita o que é do macOS.
#[test]
fn no_help_names_another_system() {
    let home = Home::new();
    let others: &[&str] = per_system(&[], &["Mac", "macOS", "Keychain", "menu bar", "root"]);
    let mut commands = vec![Vec::new()];
    let mut seen = 0;
    while let Some(command) = commands.pop() {
        let args: Vec<&str> = command.iter().map(String::as_str).chain(["--help"]).collect();
        let out = home.run(&args);
        assert_eq!(out.status.code(), Some(0), "{command:?}: {}", text(&out.stderr));
        let help = text(&out.stdout);
        // Redirecionado pelo Windows PowerShell, o que não é ASCII chega trocado.
        assert!(help.is_ascii(), "{command:?}: {help}");
        for other in others {
            assert!(!help.contains(other), "{command:?} names {other}: {help}");
        }
        let subcommands = help.lines().skip_while(|line| *line != "Commands:").skip(1).take_while(|line| !line.is_empty());
        for name in subcommands.filter_map(|line| line.split_whitespace().next()) {
            commands.push(command.iter().cloned().chain([name.to_string()]).collect());
        }
        seen += 1;
    }
    assert!(seen > 20, "only {seen} commands read");
}

#[test]
fn password_failures_name_the_vault() {
    let home = home_with_corp(&[]);
    // Um diretório no lugar do item: ler e gravar a senha falham.
    let item = home.0.join("keychain/vpn-p1");
    std::fs::remove_file(&item).unwrap();
    std::fs::create_dir(&item).unwrap();
    let _helper = FakeHelper::with_state(&home.socket(), json!({"state": "disconnected"}));

    let set = home.run_with_stdin(&["profile", "set-password", "Corp", "--password-stdin", "--json"], "new");
    let get = home.run(&["connect", "Corp", "--json"]);

    let vault = per_system("Keychain", "Windows Credential Manager");
    for (out, start) in [(set, format!("Failed to save password to {vault}: ")), (get, format!("Failed to retrieve password from {vault}: "))] {
        let message = json_err(&out)["error"]["message"].as_str().unwrap().to_string();
        assert!(message.starts_with(&start), "{message}");
    }
}

#[test]
fn status_and_watch_help_list_the_login_failed_cause() {
    for cmd in ["status", "watch"] {
        let out = Home::new().run(&[cmd, "--help"]);
        assert!(text(&out.stdout).contains("login-failed"), "{cmd}: {}", text(&out.stdout));
    }
}

#[test]
fn status_json_is_the_helper_state_plus_the_profile() {
    let home = Home::new();
    home.profiles(json!([profile("p1", "Corp")]));
    let helper = FakeHelper::with_state(&home.socket(), connected());

    let out = home.run(&["status", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let mut expected = connected();
    expected["profile"] = json!({"id": "p1", "name": "Corp"});
    assert_eq!(json_out(&out), expected);
    assert_eq!(helper.requests(), [json!({"v": 2, "cmd": "status"})]);
}

#[test]
fn status_json_while_disconnected_has_no_profile() {
    let home = Home::new();
    let state = json!({"state": "disconnected", "reason": "Session expired", "cause": "expired"});
    let _helper = FakeHelper::with_state(&home.socket(), state.clone());

    let out = home.run(&["--json", "status"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let mut expected = state;
    expected["profile"] = Value::Null;
    assert_eq!(json_out(&out), expected);
}

#[test]
fn status_json_keeps_the_id_of_a_profile_that_no_longer_exists() {
    let home = Home::new();
    let _helper = FakeHelper::with_state(&home.socket(), connected());
    let out = home.run(&["status", "--json"]);
    assert_eq!(json_out(&out)["profile"], json!({"id": "p1", "name": null}));
}

#[test]
fn status_text_shows_state_ip_since_expiry_dns_and_profile() {
    let home = Home::new();
    home.profiles(json!([profile("p1", "Corp")]));
    let _helper = FakeHelper::with_state(&home.socket(), connected());

    let out = home.run(&["status"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    for expected in ["connected", "Corp", "10.0.0.2", "2026-01-01T10:00:00Z", "2026-01-01T18:00:00Z", "10.0.0.1", "corp.example.com"] {
        assert!(stdout.contains(expected), "missing {expected} in:\n{stdout}");
    }
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
}

#[test]
fn status_text_shows_why_the_session_went_down() {
    let home = Home::new();
    let _helper = FakeHelper::with_state(&home.socket(), json!({"state": "disconnected", "reason": "Tunnel dropped", "cause": "tunnel-dropped"}));
    let stdout = text(&home.run(&["status"]).stdout);
    for expected in ["disconnected", "Tunnel dropped", "tunnel-dropped"] {
        assert!(stdout.contains(expected), "missing {expected} in:\n{stdout}");
    }
}

#[test]
fn status_shows_the_login_failed_cause_as_it_comes() {
    let home = Home::new();
    let state = json!({"state": "disconnected", "reason": "Login failed: invalid username or password", "cause": "login-failed"});
    let _helper = FakeHelper::with_state(&home.socket(), state.clone());
    assert!(text(&home.run(&["status"]).stdout).contains("login-failed"));
    assert_eq!(json_out(&home.run(&["status", "--json"]))["cause"], "login-failed");
}

#[test]
fn status_without_a_helper_fails_with_255_and_a_structured_error() {
    let out = Home::new().run(&["status", "--json"]);
    assert_eq!(out.status.code(), Some(255));
    assert!(out.stdout.is_empty(), "{}", text(&out.stdout));
    let err: Value = serde_json::from_str(text(&out.stderr).trim()).unwrap();
    assert_eq!(err["error"]["code"], "HELPER_UNAVAILABLE");
    assert!(err["error"]["message"].as_str().unwrap().contains("Helper"), "{err}");
}

#[test]
fn status_without_a_helper_prints_only_the_message_without_json() {
    let out = Home::new().run(&["status"]);
    assert_eq!(out.status.code(), Some(255));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("Helper") && !stderr.contains("{"), "{stderr}");
}

#[test]
fn status_refused_by_the_helper_fails_with_255() {
    let home = Home::new();
    let _helper = FakeHelper::start(&home.socket(), json!({"state": "disconnected"}), |_| vec![unauthorized()]);
    let out = home.run(&["status", "--json"]);
    assert_eq!(out.status.code(), Some(255));
    let err: Value = serde_json::from_str(text(&out.stderr).trim()).unwrap();
    assert_eq!(err["error"]["code"], "HELPER_UNAUTHORIZED");
}

#[test]
fn unknown_argument_fails_with_255_and_the_envelope_under_json() {
    let out = Home::new().run(&["statu", "--json"]);
    assert_eq!(out.status.code(), Some(255));
    let err: Value = serde_json::from_str(text(&out.stderr).trim()).unwrap();
    assert_eq!(err["error"]["code"], "INVALID_ARGUMENT");
}

/// O erro `--json` da stderr.
fn json_err(out: &Output) -> Value {
    serde_json::from_str(text(&out.stderr).lines().last().unwrap_or_default()).unwrap_or_else(|_| panic!("stderr: {}", text(&out.stderr)))
}

fn connected_event() -> Value {
    state(connected())
}

/// Home com o Profile `p1` "Corp" (senha "s3cret") e o `profiles` extra.
fn home_with_corp(extra: &[Value]) -> Home {
    let home = Home::new();
    let mut profiles = vec![profile("p1", "Corp")];
    profiles.extend_from_slice(extra);
    home.profiles(json!(profiles));
    home.password("p1", "s3cret");
    home
}

#[test]
fn connect_with_password_waits_for_connected_and_prints_the_status() {
    let home = home_with_corp(&[]);
    home.settings(json!({"dns_fallback": false}));
    let helper = FakeHelper::idle(&home.socket(), vec![state(json!({"state": "connecting", "profile_id": "p1"})), connected_event()]);

    let out = home.run(&["connect", "Corp", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let mut expected = connected();
    expected["profile"] = json!({"id": "p1", "name": "Corp"});
    assert_eq!(json_out(&out), expected);
    let connect = helper.requests().into_iter().find(|r| r["cmd"] == "connect").unwrap();
    assert_eq!(connect["password"], "s3cret");
    assert_eq!(connect["profile"]["username"], "alice");
    assert_eq!(connect["profile"]["dns_fallback_servers"], json!([]));
    assert_eq!(connect["otp"], Value::Null);
    // Conectado, o fim do processo não derruba a sessão.
    assert!(!helper.commands().contains(&"disconnect".to_string()), "{:?}", helper.commands());
}

fn otp_profile(id: &str, name: &str) -> Value {
    let mut p = profile(id, name);
    p["otp_required"] = json!(true);
    p
}

fn saml_profile(id: &str, name: &str) -> Value {
    let mut p = profile(id, name);
    p["auth_type"] = json!("Saml");
    p["username"] = Value::Null;
    p
}

fn connect_request(helper: &FakeHelper) -> Value {
    helper.requests().into_iter().find(|r| r["cmd"] == "connect").expect("no connect request")
}

#[test]
fn connect_without_the_required_otp_fails_before_talking_to_the_helper() {
    let home = home_with_corp(&[otp_profile("p2", "Token")]);
    home.password("p2", "s3cret");
    let helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);

    let out = home.run(&["connect", "Token", "--json"]);

    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "{}", text(&out.stdout));
    assert_eq!(json_err(&out)["error"]["code"], "OTP_REQUIRED");
    assert!(helper.requests().is_empty(), "{:?}", helper.requests());
}

#[test]
fn connect_sends_the_otp() {
    let home = home_with_corp(&[otp_profile("p2", "Token")]);
    home.password("p2", "s3cret");
    let helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);

    let out = home.run(&["connect", "Token", "--otp", " 123456 "]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(connect_request(&helper)["otp"], "123456");
}

#[test]
fn connect_waiting_for_push_says_so_on_stderr() {
    let home = home_with_corp(&[]);
    let _helper = FakeHelper::idle(&home.socket(), vec![state(json!({"state": "waiting-push", "profile_id": "p1"})), connected_event()]);

    let out = home.run(&["connect", "Corp"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("approve the FortiToken push on your phone"), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("10.0.0.2"), "{}", text(&out.stdout));
}

const SAML_URL: &str = "https://vpn.example.com/remote/saml/start?redirect=1";

fn saml_helper(home: &Home) -> FakeHelper {
    FakeHelper::idle(&home.socket(), vec![state(json!({"state": "waiting-saml", "profile_id": "p3", "url": SAML_URL})), connected_event()])
}

#[test]
fn connect_saml_opens_the_browser_and_prints_the_url() {
    let home = home_with_corp(&[saml_profile("p3", "Sso")]);
    let helper = saml_helper(&home);

    let out = home.run(&["connect", "Sso", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains(SAML_URL), "{}", text(&out.stderr));
    assert_eq!(home.opened_urls(), [SAML_URL]);
    let connect = connect_request(&helper);
    assert_eq!(connect["profile"]["auth"], "saml");
    assert!(connect.get("password").is_none(), "{connect}");
}

#[test]
fn connect_saml_with_no_browser_only_prints_the_url() {
    let home = home_with_corp(&[saml_profile("p3", "Sso")]);
    let _helper = saml_helper(&home);

    let out = home.run(&["connect", "Sso", "--no-browser"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains(SAML_URL), "{}", text(&out.stderr));
    assert!(home.opened_urls().is_empty(), "{:?}", home.opened_urls());
}

/// Os argumentos que o falso navegador recebeu.
fn browser_args(dir: &std::path::Path) -> Vec<String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        // A CLI não espera o navegador: ele ainda pode estar escrevendo.
        let args = std::fs::read_to_string(dir.join("browser-args")).unwrap_or_default();
        if args.lines().count() == 2 || std::time::Instant::now() > deadline {
            return args.lines().map(|a| a.trim().to_string()).collect();
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn connect_saml_with_a_browser_command_runs_it_with_the_url_last() {
    let home = home_with_corp(&[saml_profile("p3", "Sso")]);
    let url = "https://idp.example.com/sso?SAMLRequest=a%2Bb%3D&RelayState=x&y=%PATH%";
    let _helper = FakeHelper::idle(&home.socket(), vec![state(json!({"state": "waiting-saml", "profile_id": "p3", "url": url})), connected_event()]);
    let dir = home.0.join("my tools");
    std::fs::create_dir_all(&dir).unwrap();
    let command = format!("\"{}\" 'my session'", host::fake_browser(&dir).display());

    let start = std::time::Instant::now();
    let out = home.run(&["connect", "Sso", "--json", "--browser", &command]);

    // Quem lê a CLI até o fim da saída não fica preso ao navegador, que segue aberto.
    assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}", start.elapsed());
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(json_out(&out)["state"], "connected");
    assert!(text(&out.stderr).contains(url), "{}", text(&out.stderr));
    assert!(!text(&out.stderr).contains("noise"), "{}", text(&out.stderr));
    assert_eq!(browser_args(&dir), ["my session", url]);
    // O navegador padrão fica de fora.
    assert!(home.opened_urls().is_empty(), "{:?}", home.opened_urls());
}

#[test]
fn connect_with_a_bad_browser_command_is_refused_before_talking_to_the_helper() {
    let home = home_with_corp(&[saml_profile("p3", "Sso")]);
    let helper = saml_helper(&home);
    for args in [&["--browser", ""][..], &["--browser", "  "], &["--browser", "''"], &["--browser", "\"my browser"], &["--browser", "firefox", "--no-browser"]] {
        assert_refused(&home.run(&[&["connect", "Sso", "--json"], args].concat()), 255, "INVALID_ARGUMENT");
    }
    assert!(helper.requests().is_empty(), "{:?}", helper.requests());
}

#[test]
fn connect_warns_when_the_browser_command_does_not_run_and_keeps_waiting() {
    let home = home_with_corp(&[saml_profile("p3", "Sso")]);
    let _helper = saml_helper(&home);

    let out = home.run(&["connect", "Sso", "--browser", "no-such-browser-here open"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("warning: could not open the browser: no-such-browser-here: "), "{}", text(&out.stderr));
}

#[test]
fn connect_warns_when_the_browser_command_fails_and_keeps_waiting() {
    let home = home_with_corp(&[saml_profile("p3", "Sso")]);
    let _helper = FakeHelper::idle(&home.socket(), vec![state(json!({"state": "waiting-saml", "profile_id": "p3", "url": SAML_URL}))]);
    // Um programa que existe nos dois sistemas e sai com erro: a própria CLI, com um comando que ela não tem.
    let failing = format!("\"{BIN}\" no-such-command");

    let out = home.run(&["connect", "Sso", "--json", "--timeout", "3", "--browser", &failing]);

    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("warning: the browser command failed (exit "), "{stderr}");
    assert!(stderr.contains("TIMEOUT"), "{stderr}");
}

/// Um Profile Check Point como a CLI o grava: SAML, sem usuário.
fn checkpoint_profile(id: &str, name: &str) -> Value {
    let mut p = saml_profile(id, name);
    p["engine"] = json!("checkpoint");
    p
}

fn checkpoint_helper(home: &Home) -> FakeHelper {
    FakeHelper::idle(&home.socket(), vec![state(json!({"state": "waiting-saml", "profile_id": "p4", "url": SAML_URL})), connected_event()])
}

#[test]
fn connect_sends_the_engine_of_a_fortinet_profile() {
    let home = home_with_corp(&[]);
    let helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);
    assert_eq!(home.run(&["connect", "Corp"]).status.code(), Some(0));
    assert_eq!(connect_request(&helper)["profile"]["engine"], "fortinet");
}

#[test]
fn connect_a_checkpoint_profile_sends_the_engine_without_password_or_otp() {
    let home = home_with_corp(&[checkpoint_profile("p4", "Cp")]);
    let helper = checkpoint_helper(&home);

    let out = home.run(&["connect", "Cp", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let connect = connect_request(&helper);
    assert_eq!(connect["profile"]["engine"], "checkpoint");
    assert_eq!(connect["profile"]["auth"], "saml");
    assert_eq!(connect["otp"], Value::Null);
    assert!(connect.get("password").is_none(), "{connect}");
    assert!(connect["profile"].get("username").is_none(), "{connect}");
}

#[test]
fn connect_a_checkpoint_profile_opens_the_waiting_saml_url_and_prints_it() {
    let home = home_with_corp(&[checkpoint_profile("p4", "Cp")]);
    let _helper = checkpoint_helper(&home);

    let out = home.run(&["connect", "Cp"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains(SAML_URL), "{}", text(&out.stderr));
    assert_eq!(home.opened_urls(), [SAML_URL]);
}

#[test]
fn connect_a_checkpoint_profile_with_no_browser_only_prints_the_url() {
    let home = home_with_corp(&[checkpoint_profile("p4", "Cp")]);
    let _helper = checkpoint_helper(&home);

    let out = home.run(&["connect", "Cp", "--no-browser"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains(SAML_URL), "{}", text(&out.stderr));
    assert!(home.opened_urls().is_empty(), "{:?}", home.opened_urls());
}

#[test]
fn connect_otp_on_a_checkpoint_profile_is_refused_before_talking_to_the_helper() {
    let home = home_with_corp(&[checkpoint_profile("p4", "Cp")]);
    let helper = checkpoint_helper(&home);
    assert_refused(&home.run(&["connect", "Cp", "--otp", "123456", "--json"]), 255, "INVALID_ARGUMENT");
    assert!(helper.requests().is_empty(), "{:?}", helper.requests());
}

/// Um Profile Check Point por senha, como a CLI o grava.
fn checkpoint_password_profile(id: &str, name: &str) -> Value {
    let mut p = profile(id, name);
    p["engine"] = json!("checkpoint");
    p["realm"] = json!("vpn");
    p
}

const OTP_PROMPT: &str = "Please enter the verification code sent to your email";

#[test]
fn connect_a_checkpoint_password_profile_sends_the_password_and_shows_the_otp_prompt() {
    let home = home_with_corp(&[checkpoint_password_profile("p5", "Pmdf")]);
    home.password("p5", "s3cret");
    let helper = FakeHelper::idle(
        &home.socket(),
        vec![state(json!({"state": "waiting-otp", "profile_id": "p5", "prompt": OTP_PROMPT})), state(json!({"state": "connecting", "profile_id": "p5"})), connected_event()],
    );

    let out = home.run(&["connect", "Pmdf", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(stderr.contains(OTP_PROMPT) && stderr.contains("vpnconnect otp <code>"), "{stderr}");
    let connect = connect_request(&helper);
    assert_eq!(
        (connect["profile"]["engine"].clone(), connect["profile"]["auth"].clone(), connect["profile"]["username"].clone(), connect["password"].clone()),
        (json!("checkpoint"), json!("password"), json!("alice"), json!("s3cret"))
    );
    assert_eq!(connect["profile"]["realm"], "vpn");
    assert_eq!(connect["otp"], Value::Null);
}

#[test]
fn otp_sends_the_code_to_the_helper_and_prints_the_state() {
    let home = Home::new();
    let helper = FakeHelper::start(&home.socket(), json!({"state": "waiting-otp", "profile_id": "p5", "prompt": OTP_PROMPT}), |req| match req["cmd"].as_str() {
        Some("status") => vec![response(json!({"state": "connecting", "profile_id": "p5"}))],
        _ => vec![response(json!({}))],
    });

    let out = home.run(&["otp", "482913", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(json_out(&out)["state"], "connecting");
    let otp = helper.requests().into_iter().find(|r| r["cmd"] == "otp").expect("no otp request");
    assert_eq!(otp, json!({"v": 2, "cmd": "otp", "otp": "482913"}));
}

#[test]
fn otp_without_a_login_waiting_for_one_fails_with_no_otp_pending() {
    let home = Home::new();
    let _helper = FakeHelper::start(&home.socket(), json!({"state": "disconnected"}), |req| match req["cmd"].as_str() {
        Some("otp") => vec![refusal("No login is waiting for an OTP")],
        _ => vec![response(json!({}))],
    });
    assert_refused(&home.run(&["otp", "482913", "--json"]), 1, "NO_OTP_PENDING");
}

#[test]
fn otp_refused_as_invalid_by_the_helper_is_invalid_argument() {
    let home = Home::new();
    let _helper = FakeHelper::start(&home.socket(), json!({"state": "waiting-otp", "profile_id": "p5", "prompt": OTP_PROMPT}), |req| match req["cmd"].as_str() {
        Some("otp") => vec![refusal("Invalid OTP")],
        _ => vec![response(json!({}))],
    });
    assert_refused(&home.run(&["otp", "12\u{7}", "--json"]), 255, "INVALID_ARGUMENT");
}

#[test]
fn connect_with_an_untrusted_certificate_fails_with_the_digest() {
    let home = home_with_corp(&[]);
    let digest = "ab".repeat(32);
    let reason = format!("TLS handshake failed: untrusted certificate (sha256 {digest})");
    let _helper = FakeHelper::idle(&home.socket(), vec![state(json!({"state": "disconnected", "reason": reason, "cert_digest": digest}))]);

    let out = home.run(&["connect", "Corp", "--json"]);

    assert_eq!(out.status.code(), Some(1));
    let err = json_err(&out);
    assert_eq!(err["error"]["code"], "CERT_UNTRUSTED");
    assert_eq!(err["error"]["cert_digest"], digest);
}

#[test]
fn connect_to_a_gateway_with_several_login_options_fails_with_the_list_and_the_command_to_save_one() {
    let home = home_with_corp(&[checkpoint_profile("p4", "Cp"), checkpoint_profile("p5", "Cp; lab")]);
    let reason = "The gateway offers several identity provider logins; set the login option to one of: vpn_Corp_SSO, vpn";
    let options = json!([{"id": "vpn_Corp_SSO", "name": "Corp SSO"}, {"id": "vpn", "name": "Standard"}]);
    let _helper = FakeHelper::idle(&home.socket(), vec![state(json!({"state": "disconnected", "reason": reason, "login_options": options}))]);

    let out = home.run(&["connect", "Cp", "--json"]);
    assert_refused(&out, 1, "LOGIN_OPTION_REQUIRED");
    assert_eq!(json_err(&out)["error"]["login_options"], options);

    let out = home.run(&["connect", "Cp"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stderr).trim_end(),
        "The gateway offers several identity provider logins. Save one in the Profile and connect again: vpnconnect profile edit Cp --realm <id>\n\
         \x20 vpn_Corp_SSO  Corp SSO\n\
         \x20 vpn           Standard"
    );
    // Um nome que o shell não leria inteiro dá lugar ao id.
    assert!(text(&home.run(&["connect", "Cp; lab"]).stderr).contains("vpnconnect profile edit p5 --realm <id>"));
    assert_eq!(home.stored_profiles()[1]["realm"], Value::Null);
}

#[test]
fn connect_with_a_wrong_password_fails_with_login_failed() {
    let home = home_with_corp(&[]);
    let _helper = FakeHelper::idle(&home.socket(), vec![state(json!({"state": "disconnected", "reason": "Login failed: invalid username or password", "cause": "login-failed"}))]);

    let out = home.run(&["connect", "Corp", "--json"]);

    assert_eq!(out.status.code(), Some(1));
    let err = json_err(&out);
    assert_eq!(err["error"]["code"], "LOGIN_FAILED");
    assert!(err["error"]["message"].as_str().unwrap().contains("invalid username or password"), "{err}");
}

#[test]
fn connect_with_cause_login_failed_fails_with_login_failed_whatever_the_reason() {
    let home = home_with_corp(&[]);
    let _helper = FakeHelper::idle(&home.socket(), vec![state(json!({"state": "disconnected", "reason": "The identity provider refused the login", "cause": "login-failed"}))]);

    let out = home.run(&["connect", "Corp", "--json"]);

    assert_eq!(out.status.code(), Some(1));
    let err = json_err(&out);
    assert_eq!(err["error"]["code"], "LOGIN_FAILED");
    assert!(err["error"]["message"].as_str().unwrap().contains("identity provider refused"), "{err}");
}

#[test]
fn connect_with_a_login_failed_text_but_no_cause_fails_with_connect_failed() {
    let home = home_with_corp(&[]);
    let _helper = FakeHelper::idle(&home.socket(), vec![state(json!({"state": "disconnected", "reason": "Login failed: invalid username or password"}))]);
    let out = home.run(&["connect", "Corp", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_err(&out)["error"]["code"], "CONNECT_FAILED");
}

#[test]
fn connect_failing_for_another_reason_fails_with_connect_failed() {
    let home = home_with_corp(&[]);
    let _helper = FakeHelper::idle(&home.socket(), vec![state(json!({"state": "disconnected", "reason": "Failed to apply route"}))]);
    let out = home.run(&["connect", "Corp", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_err(&out)["error"]["code"], "CONNECT_FAILED");
}

#[test]
fn connect_cancelled_by_another_client_fails_with_connect_cancelled() {
    let home = home_with_corp(&[]);
    let _helper = FakeHelper::idle(&home.socket(), vec![state(json!({"state": "connecting", "profile_id": "p1"})), state(json!({"state": "disconnected"}))]);
    let out = home.run(&["connect", "Corp", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_err(&out)["error"]["code"], "CONNECT_CANCELLED");
}

#[test]
fn connect_timeout_cancels_the_login() {
    let home = home_with_corp(&[]);
    let helper = FakeHelper::idle(&home.socket(), vec![state(json!({"state": "connecting", "profile_id": "p1"}))]);

    let out = home.run(&["connect", "Corp", "--timeout", "1", "--json"]);

    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_err(&out)["error"]["code"], "TIMEOUT");
    assert_eq!(helper.commands().last().map(String::as_str), Some("disconnect"), "{:?}", helper.commands());
}

#[test]
fn ctrl_c_during_connect_cancels_the_login_and_exits_130() {
    let home = home_with_corp(&[]);
    let helper = FakeHelper::idle(&home.socket(), vec![state(json!({"state": "connecting", "profile_id": "p1"}))]);
    let child = host::interruptible(&mut home.command(&["connect", "Corp"])).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();

    helper.wait_for("connect");
    host::interrupt(&child);
    let out = child.wait_with_output().unwrap();

    assert_eq!(out.status.code(), Some(130), "{}", text(&out.stderr));
    assert_eq!(helper.commands().last().map(String::as_str), Some("disconnect"), "{:?}", helper.commands());
}

/// O Helper avisa o fim da Sessão antes de responder ao `disconnect` da interrupção: a saída continua a dela.
#[test]
fn ctrl_c_during_connect_exits_130_when_the_end_arrives_before_the_answer() {
    ctrl_c_exits_130_despite(json!({"state": "disconnected"}));
}

/// A Sessão sobe enquanto a interrupção já pede o fim dela: o `connect` não a dá como conectada.
#[test]
fn ctrl_c_during_connect_exits_130_when_the_session_comes_up_before_the_answer() {
    ctrl_c_exits_130_despite(connected());
}

/// Ctrl-C com o login pendente; `late` chega antes de o Helper responder ao `disconnect`.
fn ctrl_c_exits_130_despite(late: Value) {
    let home = home_with_corp(&[]);
    let helper = FakeHelper::start(&home.socket(), json!({"state": "disconnected"}), |req| match req["cmd"].as_str() {
        Some("version") => vec![response(json!({"version": env!("CARGO_PKG_VERSION")}))],
        Some("disconnect") => {
            std::thread::sleep(std::time::Duration::from_secs(1));
            vec![response(json!({}))]
        }
        _ => vec![response(json!({"state": "disconnected"}))],
    });
    let child = host::interruptible(&mut home.command(&["connect", "Corp"])).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();

    helper.wait_for("connect");
    host::interrupt(&child);
    helper.wait_for("disconnect");
    helper.emit(late);
    let out = child.wait_with_output().unwrap();

    assert_eq!(out.status.code(), Some(130), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "");
}

#[test]
fn connect_with_a_session_already_active_is_refused() {
    let home = home_with_corp(&[]);
    let helper = FakeHelper::with_state(&home.socket(), connected());

    let out = home.run(&["connect", "Corp", "--json"]);

    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_err(&out)["error"]["code"], "SESSION_ACTIVE");
    assert!(!helper.commands().contains(&"connect".to_string()), "{:?}", helper.commands());
}

#[test]
fn connect_refused_by_the_helper_fails_with_1() {
    let home = home_with_corp(&[]);
    let idle = json!({"state": "disconnected"});
    let _helper = FakeHelper::start(&home.socket(), idle.clone(), move |req| match req["cmd"].as_str() {
        Some("status") => vec![response(idle.clone())],
        Some("version") => vec![response(json!({"version": env!("CARGO_PKG_VERSION")}))],
        _ => vec![refusal("Invalid profile: bad host")],
    });

    let out = home.run(&["connect", "Corp", "--json"]);

    assert_eq!(out.status.code(), Some(1));
    let err = json_err(&out);
    assert_eq!(err["error"]["code"], "HELPER_REFUSED");
    assert!(err["error"]["message"].as_str().unwrap().contains("bad host"), "{err}");
}

#[test]
fn connect_without_a_helper_fails_with_255_and_points_to_helper_install() {
    let out = home_with_corp(&[]).run(&["connect", "Corp", "--json"]);
    assert_eq!(out.status.code(), Some(255));
    let err = json_err(&out);
    assert_eq!(err["error"]["code"], "HELPER_NOT_INSTALLED");
    assert!(err["error"]["message"].as_str().unwrap().contains("vpnconnect helper install"), "{err}");
}

#[test]
fn connect_with_an_outdated_helper_fails_with_255_and_points_to_helper_install() {
    let home = home_with_corp(&[]);
    let helper = FakeHelper::start(&home.socket(), json!({"state": "disconnected"}), |_| vec![response(json!({"version": "0.3.0"}))]);

    let out = home.run(&["connect", "Corp", "--json"]);

    assert_eq!(out.status.code(), Some(255));
    let err = json_err(&out);
    assert_eq!(err["error"]["code"], "HELPER_OUTDATED");
    assert!(err["error"]["message"].as_str().unwrap().contains("vpnconnect helper install"), "{err}");
    assert_eq!(helper.commands(), ["version"]);
}

#[test]
fn connect_sends_the_system_dns_when_the_fallback_is_on() {
    let home = home_with_corp(&[]);
    home.settings(json!({"dns_fallback": true}));
    let helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);

    assert_eq!(home.run(&["connect", "Corp"]).status.code(), Some(0));

    // O DNS do sistema varia por máquina: confere que veio o que ele mostra.
    let shown = host::shown_dns();
    let servers = connect_request(&helper)["profile"]["dns_fallback_servers"].clone();
    for server in servers.as_array().unwrap() {
        assert!(shown.contains(server.as_str().unwrap()), "{server} not in {shown}");
    }
}

#[test]
fn connect_warns_about_extra_args_on_stderr() {
    let mut legacy = profile("p4", "Legacy");
    legacy["extra_args"] = json!(["--set-dns=0"]);
    let home = home_with_corp(&[legacy]);
    home.password("p4", "s3cret");
    let _helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);

    let out = home.run(&["connect", "Legacy", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("extra_args"), "{}", text(&out.stderr));
    json_out(&out);
}

#[test]
fn connect_without_a_stored_password_is_refused() {
    let home = Home::new();
    home.profiles(json!([profile("p1", "Corp")]));
    let helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);
    let out = home.run(&["connect", "Corp", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_err(&out)["error"]["code"], "CREDENTIALS_MISSING");
    assert!(helper.requests().is_empty());
}

#[test]
fn connect_targets_a_profile_by_id() {
    let home = home_with_corp(&[]);
    let helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);
    assert_eq!(home.run(&["connect", "p1"]).status.code(), Some(0));
    assert_eq!(connect_request(&helper)["profile"]["id"], "p1");
}

#[test]
fn connect_refuses_a_partial_name() {
    let home = home_with_corp(&[]);
    let _helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);
    let out = home.run(&["connect", "Cor", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_err(&out)["error"]["code"], "PROFILE_NOT_FOUND");
}

#[test]
fn connect_refuses_an_ambiguous_name() {
    let home = home_with_corp(&[profile("p5", "Corp")]);
    let helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);
    let out = home.run(&["connect", "Corp", "--json"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(json_err(&out)["error"]["code"], "PROFILE_AMBIGUOUS");
    assert!(helper.requests().is_empty());
}

#[test]
fn password_is_never_accepted_as_an_argument() {
    let home = home_with_corp(&[]);
    let out = home.run(&["connect", "Corp", "--password", "s3cret", "--json"]);
    assert_eq!(out.status.code(), Some(255));
    assert_eq!(json_err(&out)["error"]["code"], "INVALID_ARGUMENT");
}

/// Helper com a sessão em `current` que, no `disconnect`, responde e emite `disconnected`.
fn session_helper(home: &Home, current: Value) -> FakeHelper {
    FakeHelper::start(&home.socket(), current.clone(), move |req| match req["cmd"].as_str() {
        Some("status") => vec![response(current.clone())],
        Some("disconnect") => vec![response(json!({})), state(json!({"state": "disconnected"}))],
        _ => vec![response(json!({}))],
    })
}

#[test]
fn disconnect_ends_a_connected_session() {
    let home = Home::new();
    let helper = session_helper(&home, connected());

    let out = home.run(&["disconnect", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(json_out(&out), json!({"state": "disconnected", "profile": null}));
    assert_eq!(helper.commands(), ["status", "disconnect"]);
}

#[test]
fn disconnect_cancels_a_pending_login() {
    let home = Home::new();
    let helper = session_helper(&home, json!({"state": "waiting-saml", "profile_id": "p1", "url": SAML_URL}));

    let out = home.run(&["disconnect"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("disconnected"), "{}", text(&out.stdout));
    assert_eq!(helper.commands(), ["status", "disconnect"]);
}

#[test]
fn disconnect_without_a_session_exits_0_with_a_notice() {
    let home = Home::new();
    let helper = FakeHelper::with_state(&home.socket(), json!({"state": "disconnected"}));

    let out = home.run(&["disconnect", "--json"]);

    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_out(&out), json!({"state": "disconnected", "profile": null}));
    assert!(text(&out.stderr).contains("No active session"), "{}", text(&out.stderr));
    assert_eq!(helper.commands(), ["status"]);
}

#[test]
fn disconnect_without_a_helper_fails_with_255() {
    let out = Home::new().run(&["disconnect", "--json"]);
    assert_eq!(out.status.code(), Some(255));
    assert_eq!(json_err(&out)["error"]["code"], "HELPER_UNAVAILABLE");
}

/// Um `vpnconnect watch` em andamento: as linhas da stdout chegam por um canal, com prazo, para
/// um teste que falha não ficar preso. O filho morre junto com o teste.
struct Watch {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<String>,
}

impl Watch {
    fn spawn(home: &Home, args: &[&str]) -> Self {
        let mut child = host::interruptible(&mut home.command(args)).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
        let stdout = std::io::BufReader::new(child.stdout.take().unwrap());
        let (tx, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in stdout.lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self { child, lines }
    }

    /// A próxima linha da stdout, como JSON.
    fn next(&self) -> Value {
        let line = self.lines.recv_timeout(std::time::Duration::from_secs(10)).expect("no line on stdout in 10 s");
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("not JSON ({e}): {line}"))
    }

    /// Ctrl-C no filho e o código de saída dele.
    fn interrupt(mut self) -> Option<i32> {
        host::interrupt(&self.child);
        self.child.wait().unwrap().code()
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn watch_streams_each_helper_event_as_one_json_line_with_or_without_json() {
    for args in [&["watch"][..], &["watch", "--json"][..]] {
        let home = Home::new();
        home.profiles(json!([profile("p1", "Corp")]));
        let _helper = FakeHelper::start(&home.socket(), connected(), |req| match req["cmd"].as_str() {
            Some("status") => vec![
                response(connected()),
                event(json!({"event": "log", "line": "Tunnel is up"})),
                event(json!({"event": "bandwidth", "rx_bytes": 10, "tx_bytes": 20})),
                event(json!({"event": "expiring", "expires_at": "2026-01-01T18:00:00Z"})),
            ],
            _ => vec![response(json!({}))],
        });

        let watch = Watch::spawn(&home, args);

        let mut state = connected();
        state["event"] = json!("state");
        state["profile"] = json!({"id": "p1", "name": "Corp"});
        assert_eq!(watch.next(), state, "{args:?}");
        assert_eq!(watch.next(), json!({"event": "log", "line": "Tunnel is up"}));
        assert_eq!(watch.next(), json!({"event": "bandwidth", "rx_bytes": 10, "tx_bytes": 20}));
        assert_eq!(watch.next(), json!({"event": "expiring", "expires_at": "2026-01-01T18:00:00Z"}));
        assert_eq!(watch.interrupt(), Some(130));
    }
}

#[test]
fn watch_reconnects_when_the_helper_closes_the_socket_and_emits_the_current_state_again() {
    let home = Home::new();
    let sessions = std::sync::atomic::AtomicUsize::new(0);
    let _helper = FakeHelper::start(&home.socket(), json!({"state": "disconnected"}), move |req| {
        if req["cmd"] != "status" {
            return vec![response(json!({}))];
        }
        // A primeira conexão cai depois de um log; a segunda segue aberta.
        match sessions.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
            0 => vec![response(json!({})), event(json!({"event": "log", "line": "before"})), hang_up()],
            _ => vec![response(json!({})), event(json!({"event": "log", "line": "after"}))],
        }
    });

    let watch = Watch::spawn(&home, &["watch"]);

    assert_eq!(watch.next(), json!({"event": "state", "state": "disconnected", "profile": null}));
    assert_eq!(watch.next(), json!({"event": "log", "line": "before"}));
    assert_eq!(watch.next(), json!({"event": "reconnecting", "in_ms": 1000}));
    assert_eq!(watch.next(), json!({"event": "state", "state": "disconnected", "profile": null}));
    assert_eq!(watch.next(), json!({"event": "log", "line": "after"}));
}

#[test]
fn watch_without_a_helper_keeps_trying_and_streams_once_it_is_up() {
    let home = Home::new();
    let watch = Watch::spawn(&home, &["watch", "--json"]);

    assert_eq!(watch.next(), json!({"event": "reconnecting", "in_ms": 1000}));
    let _helper = FakeHelper::with_state(&home.socket(), json!({"state": "disconnected"}));

    assert_eq!(watch.next(), json!({"event": "state", "state": "disconnected", "profile": null}));
}

#[test]
fn watch_refused_by_the_helper_fails_with_255_without_retrying() {
    let home = Home::new();
    let _helper = FakeHelper::start(&home.socket(), json!({"state": "disconnected"}), |_| vec![unauthorized()]);

    let out = home.run(&["watch", "--json"]);

    assert_eq!(out.status.code(), Some(255));
    assert_eq!(json_err(&out)["error"]["code"], "HELPER_UNAUTHORIZED");
    assert!(!text(&out.stdout).contains("reconnecting"), "{}", text(&out.stdout));
}

// --- profile e settings ---

const DIGEST: &str = "aa11bb22cc33dd44ee55ff6600770088aa11bb22cc33dd44ee55ff6600770088";

fn assert_refused(out: &Output, exit: i32, code: &str) {
    assert_eq!(out.status.code(), Some(exit), "stderr: {}", text(&out.stderr));
    assert_eq!(json_err(out)["error"]["code"], code);
}

/// O Profile `p1` completo, como a GUI o grava, para conferir o que a CLI preserva.
fn full_profile() -> Value {
    json!({"id": "p1", "name": "Corp", "engine": "fortinet", "host": "vpn.example.com", "port": 443, "auth_type": "Password",
           "username": "alice", "otp_required": true, "realm": "corp", "trusted_certs": [DIGEST],
           "ignore_cert_errors": true, "dns_match_domains": ["corp.example.com"], "extra_args": ["--set-dns=0"]})
}

#[test]
fn profile_ls_lists_the_profiles_as_a_json_array_and_as_a_table() {
    let home = home_with_corp(&[profile("p2", "Other")]);

    let out = home.run(&["profile", "ls", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let list = json_out(&out);
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert_eq!(list[0]["id"], "p1");
    assert_eq!(list[0]["has_password"], true);
    assert_eq!(list[1]["has_password"], false);

    let out = home.run(&["profile", "ls"]);
    let table = text(&out.stdout);
    assert!(table.lines().next().unwrap().contains("NAME"), "{table}");
    assert!(table.contains("Corp") && table.contains("Other") && table.contains("vpn.example.com"), "{table}");
}

#[test]
fn profile_ls_without_profiles_is_an_empty_array() {
    let out = Home::new().run(&["profile", "ls", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json_out(&out), json!([]));
}

#[test]
fn profile_show_prints_every_field_but_never_the_password_or_extra_args() {
    let home = Home::new();
    home.profiles(json!([full_profile()]));
    home.password("p1", "s3cret");

    let out = home.run(&["profile", "show", "Corp", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(json_out(&out), json!({
        "id": "p1", "name": "Corp", "engine": "fortinet", "host": "vpn.example.com", "port": 443, "auth": "password",
        "username": "alice", "realm": "corp", "otp_required": true, "auto_trust": true,
        "trusted_certs": [DIGEST], "dns_domains": ["corp.example.com"], "routes": [], "has_password": true,
    }));
    let human = home.run(&["profile", "show", "p1"]);
    let human = text(&human.stdout);
    assert!(human.contains("vpn.example.com") && human.contains(DIGEST), "{human}");
    assert!(!human.contains("s3cret") && !human.contains("set-dns"), "{human}");
}

#[test]
fn profile_targets_by_id_or_exact_name_only() {
    let home = home_with_corp(&[profile("p2", "Corp")]);
    assert_refused(&home.run(&["profile", "show", "Corp", "--json"]), 1, "PROFILE_AMBIGUOUS");
    assert_refused(&home.run(&["profile", "show", "Cor", "--json"]), 1, "PROFILE_NOT_FOUND");
    assert_refused(&home.run(&["profile", "edit", "Cor", "--port", "1", "--json"]), 1, "PROFILE_NOT_FOUND");
    assert_refused(&home.run(&["profile", "rm", "Cor", "--json"]), 1, "PROFILE_NOT_FOUND");
    assert_eq!(home.run(&["profile", "show", "p2"]).status.code(), Some(0));
    assert_eq!(home.stored_profiles().as_array().unwrap().len(), 2);
}

#[test]
fn profile_add_creates_the_profile_the_gui_would() {
    let home = Home::new();

    let out = home.run(&[
        "profile", "add", "--name", "Corp", "--host", "vpn.example.com", "--port", "443", "--username", "alice",
        "--realm", "corp", "--otp-required", "--auto-trust", "--dns-domain", "*.Corp.Example.com", "--dns-domain", "intra.local", "--json",
    ]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let shown = json_out(&out);
    let stored = home.stored_profiles();
    assert_eq!(stored.as_array().unwrap().len(), 1);
    let id = stored[0]["id"].as_str().unwrap();
    assert!(!id.is_empty());
    assert_eq!(shown["id"], id);
    assert_eq!(shown["has_password"], false);
    assert_eq!(stored[0], json!({
        "id": id, "name": "Corp", "engine": "fortinet", "host": "vpn.example.com", "port": 443, "auth_type": "Password",
        "username": "alice", "otp_required": true, "realm": "corp", "trusted_certs": [],
        "ignore_cert_errors": true, "dns_match_domains": ["corp.example.com", "intra.local"], "extra_args": [],
    }));
}

#[test]
fn profile_add_defaults_to_the_gui_new_profile() {
    let home = Home::new();
    let out = home.run(&["profile", "add", "--name", "Plain", "--host", "h.example.com"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let p = &home.stored_profiles()[0];
    assert_eq!((p["port"].clone(), p["auth_type"].clone(), p["otp_required"].clone()), (json!(8443), json!("Password"), json!(false)));
    assert_eq!((p["username"].clone(), p["realm"].clone(), p["ignore_cert_errors"].clone()), (Value::Null, Value::Null, json!(false)));
}

/// O arquivo que o `export` escreve do [`full_profile`]: o que é do gateway, e nada que seja da pessoa.
fn shared_corp() -> Value {
    json!({"version": 1, "profile": {
        "name": "Corp", "engine": "fortinet", "host": "vpn.example.com", "port": 443, "auth": "password", "otp_required": true,
        "realm": "corp", "dns_domains": ["corp.example.com"], "routes": ["10.0.0.0/8"], "trusted_certs": [DIGEST],
    }})
}

#[test]
fn profile_export_writes_what_is_the_gateways_and_leaves_out_what_is_personal() {
    let home = Home::new();
    let mut corp = full_profile();
    corp["tunnel_routes"] = json!(["10.0.0.0/8"]);
    home.profiles(json!([corp]));
    home.password("p1", "s3cret");

    let out = home.run(&["profile", "export", "Corp"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    // Comparado inteiro: o usuário, a senha, o Auto-trust, o id e o `extra_args` não estão nele.
    assert_eq!(serde_json::from_slice::<Value>(&out.stdout).unwrap(), shared_corp());
    // Com `--json`, o mesmo numa linha.
    let line = home.run(&["profile", "export", "p1", "--json"]);
    assert_eq!((text(&line.stdout).trim().lines().count(), json_out(&line)), (1, shared_corp()));
}

impl Home {
    /// Um arquivo no test home, com o caminho dele.
    fn file(&self, name: &str, content: impl AsRef<[u8]>) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        path.to_str().unwrap().into()
    }
}

#[test]
fn profile_import_creates_the_profile_and_trusts_its_certificates_only_when_told_to() {
    let home = Home::new();
    let file = home.file("Corp.vpnconnect", shared_corp().to_string());

    let out = home.run(&["profile", "import", &file, "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stored = home.stored_profiles();
    let id = stored[0]["id"].as_str().unwrap();
    assert_eq!(stored, json!([{
        "id": id, "name": "Corp", "engine": "fortinet", "host": "vpn.example.com", "port": 443, "auth_type": "Password",
        "username": null, "otp_required": true, "realm": "corp", "trusted_certs": [], "ignore_cert_errors": false,
        "dns_match_domains": ["corp.example.com"], "tunnel_routes": ["10.0.0.0/8"], "extra_args": [],
    }]));
    let shown = json_out(&out);
    assert_eq!((&shown["id"], &shown["trusted_certs"], &shown["skipped_certs"]), (&json!(id), &json!([]), &json!([DIGEST])));

    let out = home.run(&["profile", "import", &file, "--name", "Corp 2", "--trust-certs", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let shown = json_out(&out);
    assert_eq!((&shown["name"], &shown["trusted_certs"], &shown["skipped_certs"]), (&json!("Corp 2"), &json!([DIGEST]), &json!([])));
    assert_eq!(home.stored_profiles()[1]["trusted_certs"], json!([DIGEST]));

    // A pessoa também lê o que ficou de fora.
    let out = home.run(&["profile", "import", &file, "--name", "Corp 3"]);
    assert!(text(&out.stdout).contains(&format!("skipped_certs: {DIGEST}")), "{}", text(&out.stdout));
}

#[test]
fn profile_import_never_changes_a_profile_that_exists() {
    let home = home_with_corp(&[]);
    let before = home.stored_profiles();
    let file = home.file("Corp.vpnconnect", shared_corp().to_string());
    assert_refused(&home.run(&["profile", "import", &file, "--json"]), 1, "PROFILE_NAME_TAKEN");
    assert_eq!(home.stored_profiles(), before);
}

#[test]
fn an_exported_profile_goes_through_a_pipe_to_the_import() {
    let home = Home::new();
    let mut cp = json!({"id": "cp", "name": "São Paulo", "engine": "checkpoint", "host": "ras.example.com", "port": 443, "auth_type": "Saml",
                        "username": null, "otp_required": false, "realm": "vpn_Azure", "trusted_certs": [], "ignore_cert_errors": false,
                        "dns_match_domains": ["intra.local"], "extra_args": []});
    home.profiles(json!([cp]));
    let exported = text(&home.run(&["profile", "export", "cp"]).stdout);

    let other = Home::new();
    let out = other.run_with_stdin(&["profile", "import", "-", "--json"], &exported);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    cp["id"] = json_out(&out)["id"].clone();
    assert_eq!(other.stored_profiles(), json!([cp]));
}

#[test]
fn profile_import_refuses_what_is_not_a_profile_file_and_saves_nothing() {
    let home = Home::new();
    let with = |key: &str, value: Value| {
        let mut file = shared_corp();
        file["profile"][key] = value;
        file.to_string()
    };
    let mut without_host = shared_corp();
    without_host["profile"].as_object_mut().unwrap().remove("host");
    let mut newer = shared_corp();
    newer["version"] = json!(2);
    newer["profile"] = json!({"something": "else"});
    let cases = [
        ("", "not a VPN Connect Profile file"),
        ("config vpn ssl settings", "not a VPN Connect Profile file"),
        (&json!([full_profile()]).to_string(), "not a VPN Connect Profile file"),
        (&without_host.to_string(), "not a VPN Connect Profile file"),
        (&format!("{}{}", shared_corp(), " ".repeat(300 * 1024)), "not a VPN Connect Profile file"),
        (&newer.to_string(), "newer version of VPN Connect"),
        (&with("port", json!(0)), "port"),
        (&with("name", json!("  ")), "name"),
        (&with("host", json!("")), "gateway"),
        // Um nome assim reescreveria o terminal de quem o lê.
        (&with("name", json!("Corp\u{1b}[2J")), "name"),
        (&with("host", json!("vpn.example.com\nevil")), "gateway"),
        (&with("realm", json!("a\u{7}")), "realm"),
        // O "a" é o cirílico, e a marca de direção inverte o que vem depois.
        (&with("host", json!("vpn.ex\u{430}mple.com")), "gateway"),
        (&with("name", json!("Corp\u{202e}x")), "name"),
        // Na lista, estes seriam iguais a "Corp".
        (&with("name", json!("Co\u{200b}rp")), "name has invisible"),
        (&with("name", json!("Corp\u{200d}")), "name has invisible"),
        (&with("name", json!("Corp\u{e0041}")), "name has invisible"),
        (&with("name", json!("x".repeat(70_000))), "name is too long"),
        (&with("realm", json!("x".repeat(70_000))), "realm is too long"),
        (&with("host", json!("-vpn.example.com")), "gateway"),
        (&with("host", json!(format!("{}.example.com", "x".repeat(250)))), "gateway"),
        (&json!({"version": 0, "profile": shared_corp()["profile"]}).to_string(), "not a VPN Connect Profile file"),
        (&with("dns_domains", json!(["bad_domain!"])), "Invalid DNS domain"),
        (&with("routes", json!(["0.0.0.0/0"])), "Invalid network"),
        (&with("trusted_certs", json!(["abc"])), "sha256"),
    ];
    for (content, why) in cases {
        let file = home.file("bad.vpnconnect", content);
        let out = home.run(&["profile", "import", &file, "--trust-certs", "--json"]);
        assert_refused(&out, 1, "INVALID_PROFILE_FILE");
        let message = json_err(&out)["error"]["message"].as_str().unwrap().to_string();
        assert!(message.contains(why), "{why:?} is not in {message:?}");
    }
    assert!(!home.0.join("profiles.json").exists());

    let missing = home.0.join("missing.vpnconnect");
    assert_refused(&home.run(&["profile", "import", missing.to_str().unwrap(), "--json"]), 255, "INVALID_ARGUMENT");
}

#[test]
fn a_refused_value_of_the_file_does_not_reach_the_terminal_as_it_came() {
    let home = Home::new();
    for key in ["dns_domains", "routes"] {
        let mut file = shared_corp();
        file["profile"][key] = json!(["\u{1b}[31mbad\u{202e}\nvalue"]);
        let file = home.file("bad.vpnconnect", file.to_string());
        let out = home.run(&["profile", "import", &file]);
        assert_eq!(out.status.code(), Some(1));
        let shown = text(&out.stderr);
        assert!(shown.contains("bad") && shown.trim_end().chars().all(|c| !c.is_control() && c != '\u{202e}'), "{shown:?}");
    }
}

#[test]
fn profile_import_keeps_an_emoji_in_the_name_and_a_repeated_certificate_once() {
    let home = Home::new();
    let mut file = shared_corp();
    file["profile"]["name"] = json!("\u{2601}\u{fe0f} Corp \u{1f468}\u{200d}\u{1f4bb}");
    file["profile"]["trusted_certs"] = json!([DIGEST, DIGEST.to_uppercase()]);
    let file = home.file("Corp.vpnconnect", file.to_string());
    let out = home.run(&["profile", "import", &file, "--trust-certs", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(home.stored_profiles()[0]["name"], "\u{2601}\u{fe0f} Corp \u{1f468}\u{200d}\u{1f4bb}");
    assert_eq!(home.stored_profiles()[0]["trusted_certs"], json!([DIGEST]));
}

/// O host é digitado livre, e este levaria o usuário dentro do arquivo.
#[test]
fn profile_export_refuses_what_the_import_would_not_take() {
    let home = Home::new();
    let mut corp = full_profile();
    corp["host"] = json!("https://alex@vpn.example.com");
    home.profiles(json!([corp]));
    let out = home.run(&["profile", "export", "Corp", "--json"]);
    assert_refused(&out, 1, "INVALID_PROFILE_FILE");
    assert!(out.stdout.is_empty());
}

#[test]
fn profile_import_ignores_what_a_profile_file_never_carries() {
    let home = Home::new();
    let mut file = shared_corp();
    for (key, value) in [("id", json!("p1")), ("username", json!("mallory")), ("password", json!("x")), ("auto_trust", json!(true)), ("ignore_cert_errors", json!(true))] {
        file["profile"][key] = value;
    }
    let file = home.file("Corp.vpnconnect", file.to_string());
    let out = home.run(&["profile", "import", &file, "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let shown = json_out(&out);
    assert_eq!((&shown["username"], &shown["auto_trust"], &shown["has_password"]), (&Value::Null, &json!(false), &json!(false)));
    assert_ne!(shown["id"], "p1");
}

/// O `>` do Windows PowerShell grava a saída em UTF-16, com a marca e `\r\n`, e um editor pode pôr a de UTF-8.
#[test]
fn profile_import_reads_the_file_as_windows_rewrites_it() {
    let pretty = format!("{:#}", shared_corp()).replace('\n', "\r\n").replace("Corp\"", "São Paulo\"");
    let marked = format!("\u{feff}{pretty}");
    let utf16 = |to: fn(u16) -> [u8; 2]| marked.encode_utf16().flat_map(to).collect::<Vec<u8>>();
    for content in [marked.clone().into_bytes(), utf16(u16::to_le_bytes), utf16(u16::to_be_bytes)] {
        let home = Home::new();
        let file = home.file("Corp.vpnconnect", content);
        let out = home.run(&["profile", "import", &file, "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert_eq!(home.stored_profiles()[0]["name"], "São Paulo");
    }
}

#[test]
fn profile_add_saml_never_requires_otp() {
    let home = Home::new();
    let out = home.run(&["profile", "add", "--name", "Sso", "--host", "h", "--auth", "saml", "--otp-required"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(home.stored_profiles()[0]["auth_type"], "Saml");
    assert_eq!(home.stored_profiles()[0]["otp_required"], false);
}

#[test]
fn profile_add_needs_name_and_host_and_refuses_blank_ones() {
    let home = Home::new();
    assert_refused(&home.run(&["profile", "add", "--host", "h", "--json"]), 255, "INVALID_ARGUMENT");
    assert_refused(&home.run(&["profile", "add", "--name", "x", "--json"]), 255, "INVALID_ARGUMENT");
    assert_refused(&home.run(&["profile", "add", "--name", " ", "--host", "h", "--json"]), 255, "INVALID_ARGUMENT");
    assert_refused(&home.run(&["profile", "add", "--name", "x", "--host", "h", "--port", "0", "--json"]), 255, "INVALID_ARGUMENT");
    assert_refused(&home.run(&["profile", "add", "--name", "x", "--host", "h", "--auth", "kerberos", "--json"]), 255, "INVALID_ARGUMENT");
    assert_eq!(home.stored_profiles(), json!([]));
}

#[test]
fn profile_add_refuses_a_name_already_in_use() {
    let home = home_with_corp(&[]);
    let before = home.stored_profiles();
    assert_refused(&home.run(&["profile", "add", "--name", "Corp", "--host", "h", "--json"]), 1, "PROFILE_NAME_TAKEN");
    assert_eq!(home.stored_profiles(), before);
}

#[test]
fn invalid_dns_domains_are_refused_and_nothing_is_saved() {
    let home = Home::new();
    assert_refused(&home.run(&["profile", "add", "--name", "x", "--host", "h", "--dns-domain", "ok.example.com", "--dns-domain", "bad_domain!", "--json"]), 1, "INVALID_DNS_DOMAIN");
    assert!(!home.0.join("profiles.json").exists());

    home.profiles(json!([full_profile()]));
    let before = std::fs::read(home.0.join("profiles.json")).unwrap();
    assert_refused(&home.run(&["profile", "edit", "Corp", "--port", "1234", "--dns-domain=-bad.example.com", "--json"]), 1, "INVALID_DNS_DOMAIN");
    assert_eq!(std::fs::read(home.0.join("profiles.json")).unwrap(), before);
}

#[test]
fn profile_edit_changes_only_what_was_passed() {
    let home = Home::new();
    home.profiles(json!([full_profile()]));

    let out = home.run(&["profile", "edit", "Corp", "--port", "8443", "--no-otp-required", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let mut expected = full_profile();
    expected["port"] = json!(8443);
    expected["otp_required"] = json!(false);
    assert_eq!(home.stored_profiles(), json!([expected]));
    assert_eq!(json_out(&out)["port"], 8443);
}

#[test]
fn profile_edit_renames_and_swaps_the_dns_domains() {
    let home = home_with_corp(&[profile("p2", "Other")]);
    home.run(&["profile", "edit", "p1", "--name", "Renamed", "--dns-domain", "a.example.com", "--dns-domain", "b.example.com"]);
    let p = &home.stored_profiles()[0];
    assert_eq!((p["name"].clone(), p["dns_match_domains"].clone()), (json!("Renamed"), json!(["a.example.com", "b.example.com"])));

    assert_refused(&home.run(&["profile", "edit", "p1", "--name", "Other", "--json"]), 1, "PROFILE_NAME_TAKEN");
    // Manter o próprio nome não é conflito.
    assert_eq!(home.run(&["profile", "edit", "p1", "--name", "Renamed"]).status.code(), Some(0));
}

#[test]
fn profile_edit_clears_dns_domains_and_blank_username_and_realm() {
    let home = Home::new();
    home.profiles(json!([full_profile()]));

    let out = home.run(&["profile", "edit", "Corp", "--clear-dns-domains", "--username", "", "--realm", ""]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let p = &home.stored_profiles()[0];
    assert_eq!((p["dns_match_domains"].clone(), p["username"].clone(), p["realm"].clone()), (json!([]), Value::Null, Value::Null));
    assert_refused(&home.run(&["profile", "edit", "Corp", "--clear-dns-domains", "--dns-domain", "a.example.com", "--json"]), 255, "INVALID_ARGUMENT");
}

#[test]
fn profile_edit_to_saml_drops_the_otp_requirement() {
    let home = Home::new();
    home.profiles(json!([full_profile()]));
    home.run(&["profile", "edit", "Corp", "--auth", "saml"]);
    let p = &home.stored_profiles()[0];
    assert_eq!((p["auth_type"].clone(), p["otp_required"].clone()), (json!("Saml"), json!(false)));
}

#[test]
fn a_profiles_file_without_engine_loads_as_fortinet_and_is_not_rewritten() {
    let home = home_with_corp(&[]);
    let path = home.0.join("profiles.json");
    let before = std::fs::read(&path).unwrap();
    let _helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);

    let list = json_out(&home.run(&["profile", "ls", "--json"]));
    assert_eq!(list[0]["engine"], "fortinet");
    assert_eq!(json_out(&home.run(&["profile", "show", "Corp", "--json"]))["engine"], "fortinet");
    assert_eq!(home.run(&["connect", "Corp"]).status.code(), Some(0));

    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn profile_ls_and_show_print_the_engine_as_text() {
    let home = home_with_corp(&[checkpoint_profile("p4", "Cp")]);
    let table = text(&home.run(&["profile", "ls"]).stdout);
    assert!(table.lines().next().unwrap().contains("ENGINE"), "{table}");
    assert!(table.contains("fortinet") && table.contains("checkpoint"), "{table}");
    assert!(text(&home.run(&["profile", "show", "Cp"]).stdout).contains("checkpoint"));
}

#[test]
fn profile_add_checkpoint_is_saml_on_port_443_without_credentials() {
    let home = Home::new();

    let out = home.run(&["profile", "add", "--engine", "checkpoint", "--name", "Cp", "--host", "gw.example.com", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let shown = json_out(&out);
    assert_eq!((shown["engine"].clone(), shown["auth"].clone(), shown["port"].clone()), (json!("checkpoint"), json!("saml"), json!(443)));
    let p = &home.stored_profiles()[0];
    assert_eq!(
        (p["engine"].clone(), p["auth_type"].clone(), p["port"].clone(), p["username"].clone(), p["otp_required"].clone()),
        (json!("checkpoint"), json!("Saml"), json!(443), Value::Null, json!(false))
    );
}

#[test]
fn profile_add_checkpoint_keeps_the_login_option_port_and_saml() {
    let home = Home::new();
    let out = home.run(&["profile", "add", "--engine", "checkpoint", "--name", "Cp", "--host", "h", "--port", "4433", "--realm", "idp", "--auth", "saml"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let p = &home.stored_profiles()[0];
    assert_eq!((p["port"].clone(), p["realm"].clone()), (json!(4433), json!("idp")));
}

#[test]
fn profile_add_defaults_to_the_fortinet_engine() {
    let home = Home::new();
    let out = home.run(&["profile", "add", "--name", "Plain", "--host", "h", "--json"]);
    assert_eq!(json_out(&out)["engine"], "fortinet");
    assert_eq!(home.stored_profiles()[0]["engine"], "fortinet");
    assert_refused(&home.run(&["profile", "add", "--engine", "wireguard", "--name", "x", "--host", "h", "--json"]), 255, "INVALID_ARGUMENT");
}

#[test]
fn profile_add_checkpoint_refuses_otp_required() {
    let home = Home::new();
    let out = home.run(&["profile", "add", "--engine", "checkpoint", "--name", "Cp", "--host", "h", "--auth", "password", "--username", "alice", "--otp-required", "--json"]);
    assert_refused(&out, 255, "INVALID_ARGUMENT");
    assert!(json_err(&out)["error"]["message"].as_str().unwrap().contains("vpnconnect otp"), "{}", text(&out.stderr));
    assert_eq!(home.stored_profiles(), json!([]));
}

#[test]
fn profile_add_checkpoint_with_password_keeps_the_user_name_and_takes_a_password() {
    let home = Home::new();
    let out = home.run(&["profile", "add", "--engine", "checkpoint", "--name", "Pmdf", "--host", "h", "--auth", "password", "--username", "alice", "--realm", "vpn", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let shown = json_out(&out);
    assert_eq!((shown["engine"].clone(), shown["auth"].clone(), shown["username"].clone()), (json!("checkpoint"), json!("password"), json!("alice")));
    let id = shown["id"].as_str().unwrap().to_string();
    let out = home.run_with_stdin(&["profile", "set-password", "Pmdf", "--password-stdin", "--json"], "s3cret\n");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(json_out(&out)["has_password"], true);
    assert_eq!(home.stored_password(&id).as_deref(), Some("s3cret"));
}

#[test]
fn profile_edit_a_checkpoint_profile_refuses_otp_required() {
    let home = home_with_corp(&[checkpoint_profile("p4", "Cp")]);
    let before = home.stored_profiles();
    assert_refused(&home.run(&["profile", "edit", "Cp", "--otp-required", "--json"]), 255, "INVALID_ARGUMENT");
    assert_eq!(home.stored_profiles(), before);
}

#[test]
fn profile_edit_switches_a_checkpoint_profile_between_saml_and_password() {
    let home = home_with_corp(&[checkpoint_profile("p4", "Cp")]);
    let out = home.run(&["profile", "edit", "Cp", "--auth", "password", "--username", "alice", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!((home.stored_profiles()[1]["auth_type"].clone(), home.stored_profiles()[1]["username"].clone()), (json!("Password"), json!("alice")));
    // De volta ao SAML, o usuário sai.
    let out = home.run(&["profile", "edit", "Cp", "--auth", "saml", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!((home.stored_profiles()[1]["auth_type"].clone(), home.stored_profiles()[1]["username"].clone()), (json!("Saml"), Value::Null));
}

#[test]
fn profile_edit_a_checkpoint_profile_changes_the_login_option_and_keeps_the_engine() {
    let home = home_with_corp(&[checkpoint_profile("p4", "Cp")]);
    let out = home.run(&["profile", "edit", "Cp", "--realm", "idp", "--port", "4433", "--auth", "saml", "--no-otp-required", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(json_out(&out)["engine"], "checkpoint");
    let p = &home.stored_profiles()[1];
    assert_eq!((p["engine"].clone(), p["realm"].clone(), p["port"].clone()), (json!("checkpoint"), json!("idp"), json!(4433)));
}

#[test]
fn profile_edit_does_not_accept_engine() {
    let home = home_with_corp(&[]);
    assert_refused(&home.run(&["profile", "edit", "Corp", "--engine", "checkpoint", "--json"]), 255, "INVALID_ARGUMENT");
}

#[test]
fn set_password_on_a_checkpoint_saml_profile_is_refused() {
    let home = home_with_corp(&[checkpoint_profile("p4", "Cp")]);
    let out = home.run_with_stdin(&["profile", "set-password", "Cp", "--password-stdin", "--json"], "pw\n");
    assert_refused(&out, 255, "INVALID_ARGUMENT");
    assert_eq!(home.stored_password("p4"), None);
}

#[test]
fn profile_add_help_explains_the_engine_and_the_checkpoint_rules() {
    let help = text(&Home::new().run(&["profile", "add", "--help"]).stdout);
    for expected in ["--engine", "checkpoint", "443", "identity provider"] {
        assert!(help.contains(expected), "missing {expected} in:\n{help}");
    }
}

#[test]
fn profile_rm_deletes_the_profile_and_its_password_only() {
    let home = home_with_corp(&[profile("p2", "Other")]);
    home.password("p2", "keep-me");

    let out = home.run(&["profile", "rm", "Corp", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(json_out(&out)["id"], "p1");
    let left = home.stored_profiles();
    assert_eq!(left.as_array().unwrap().len(), 1);
    assert_eq!(left[0]["id"], "p2");
    assert_eq!(home.stored_password("p1"), None);
    assert_eq!(home.stored_password("p2").as_deref(), Some("keep-me"));
}

#[test]
fn profile_rm_keeps_the_profile_when_the_keychain_refuses() {
    let home = home_with_corp(&[]);
    // Um diretório no lugar do item: apagar a senha falha.
    let item = home.0.join("keychain/vpn-p1");
    std::fs::remove_file(&item).unwrap();
    std::fs::create_dir(&item).unwrap();

    let out = home.run(&["profile", "rm", "Corp", "--json"]);

    assert_refused(&out, 255, "CLI_ERROR");
    let message = json_err(&out)["error"]["message"].as_str().unwrap().to_string();
    let start = per_system("Failed to delete password from Keychain: ", "Failed to delete password from Windows Credential Manager: ");
    assert!(message.starts_with(start), "{message}");
    assert_eq!(home.stored_profiles()[0]["id"], "p1");
}

#[test]
fn profile_rm_keeps_the_password_when_the_profiles_cannot_be_written() {
    // O diretório ou o próprio arquivo, que o Finder também bloqueia.
    for locked in ["", "profiles.json"] {
        let home = home_with_corp(&[]);
        host::lock(&home.0.join(locked));

        let out = home.run(&["profile", "rm", "Corp", "--json"]);

        host::unlock(&home.0.join(locked));
        assert_refused(&out, 255, "CLI_ERROR");
        assert_eq!(home.stored_profiles()[0]["id"], "p1", "{locked}");
        assert_eq!(home.stored_password("p1").as_deref(), Some("s3cret"), "{locked}");
    }
}

#[test]
fn profile_rm_keeps_the_profile_whose_session_starts_meanwhile() {
    let home = home_with_corp(&[]);
    // A Sessão começa logo depois da primeira pergunta.
    let _helper = FakeHelper::start(&home.socket(), json!({"state": "disconnected"}), |_| vec![current_state(), change_to(connected())]);

    let out = home.run(&["profile", "rm", "Corp", "--json"]);

    assert_refused(&out, 255, "CLI_ERROR");
    let message = json_err(&out)["error"]["message"].as_str().unwrap().to_string();
    let end = per_system(
        "Its saved password was already removed from the Keychain.",
        "Its saved password was already removed from Windows Credential Manager.",
    );
    assert!(message.ends_with(end), "{message}");
    assert_eq!(home.stored_profiles()[0]["id"], "p1");
}

#[test]
fn profile_rm_refuses_the_profile_of_the_session() {
    let pending = ["connecting", "waiting-saml", "waiting-push", "waiting-otp", "disconnecting"];
    let states = pending.map(|s| json!({"state": s, "profile_id": "p1"}));
    let resuming = json!({"state": "connecting", "profile_id": "p1", "resuming": true});
    for current in [connected(), resuming].into_iter().chain(states) {
        let home = home_with_corp(&[]);
        let _helper = FakeHelper::with_state(&home.socket(), current.clone());

        let out = home.run(&["profile", "rm", "Corp", "--json"]);

        assert_refused(&out, 1, "SESSION_ACTIVE");
        assert!(json_err(&out)["error"]["message"].as_str().unwrap().contains("vpnconnect disconnect"), "{current}");
        assert_eq!(home.stored_profiles()[0]["id"], "p1", "{current}");
        assert_eq!(home.stored_password("p1").as_deref(), Some("s3cret"), "{current}");
    }
}

#[test]
fn profile_rm_deletes_another_profile_while_a_session_is_up() {
    let home = home_with_corp(&[profile("p2", "Other")]);
    home.password("p2", "other");
    let _helper = FakeHelper::with_state(&home.socket(), connected());

    let out = home.run(&["profile", "rm", "Other", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(home.stored_profiles().as_array().unwrap().len(), 1);
    assert_eq!(home.stored_password("p2"), None);
}

#[test]
fn profile_rm_proceeds_without_a_session_or_an_answer_from_the_helper() {
    let scripts: [fn(&Home) -> FakeHelper; 2] = [
        |home| FakeHelper::with_state(&home.socket(), json!({"state": "disconnected"})),
        |home| FakeHelper::start(&home.socket(), connected(), |_| vec![unauthorized()]),
    ];
    for helper in scripts {
        let home = home_with_corp(&[]);
        let _helper = helper(&home);

        let out = home.run(&["profile", "rm", "Corp", "--json"]);

        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert_eq!(home.stored_profiles(), json!([]));
    }
}

#[test]
fn profile_rm_help_explains_the_refusal() {
    let out = Home::new().run(&["profile", "rm", "--help"]);
    let help = text(&out.stdout);
    assert!(help.contains("SESSION_ACTIVE") && help.contains("vpnconnect disconnect"), "{help}");
}

#[test]
fn set_password_reads_stdin_and_strips_one_trailing_newline() {
    let home = Home::new();
    home.profiles(json!([profile("p1", "Corp")]));

    // A quebra do Unix e a que o PowerShell acrescenta.
    // A marca de UTF-8 é o que o Windows PowerShell põe antes, quando o `$OutputEncoding` é o `[Text.Encoding]::UTF8`.
    for (input, stored) in [("s3 cret\n", "s3 cret"), ("s3 cret2\r\n", "s3 cret2"), ("\u{feff}s3 cret3\r\n", "s3 cret3")] {
        let out = home.run_with_stdin(&["profile", "set-password", "Corp", "--password-stdin", "--json"], input);

        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert_eq!(home.stored_password("p1").as_deref(), Some(stored));
        assert_eq!(json_out(&out)["has_password"], true);
        assert!(!text(&out.stdout).contains("s3 cret") && !text(&out.stderr).contains("s3 cret"));
    }
}

#[test]
fn set_password_refuses_an_empty_password_and_keeps_the_old_one() {
    let home = home_with_corp(&[]);
    for input in ["", "\n", "\r\n"] {
        let out = home.run_with_stdin(&["profile", "set-password", "Corp", "--password-stdin", "--json"], input);
        assert_refused(&out, 255, "INVALID_ARGUMENT");
    }
    assert_eq!(home.stored_password("p1").as_deref(), Some("s3cret"));
}

#[test]
fn set_password_needs_the_stdin_flag_and_has_no_password_argument() {
    let home = home_with_corp(&[]);
    assert_refused(&home.run_with_stdin(&["profile", "set-password", "Corp", "--json"], "new\n"), 255, "INVALID_ARGUMENT");
    assert_refused(&home.run_with_stdin(&["profile", "set-password", "Corp", "--password", "new", "--json"], ""), 255, "INVALID_ARGUMENT");
    assert_refused(&home.run(&["profile", "add", "--name", "x", "--host", "h", "--password", "new", "--json"]), 255, "INVALID_ARGUMENT");
    assert_eq!(home.stored_password("p1").as_deref(), Some("s3cret"));
    assert!(home.stored_profiles().as_array().unwrap().len() == 1);
}

#[test]
fn clear_password_removes_it() {
    let home = home_with_corp(&[]);
    let out = home.run(&["profile", "clear-password", "Corp", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(json_out(&out)["has_password"], false);
    assert_eq!(home.stored_password("p1"), None);
    // Sem senha salva também não é erro.
    assert_eq!(home.run(&["profile", "clear-password", "Corp"]).status.code(), Some(0));
}

#[test]
fn trust_and_untrust_are_idempotent_and_normalize_the_digest() {
    let home = home_with_corp(&[]);
    let colons = DIGEST.to_uppercase().as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(":");

    // Como a sheet de certificado o mostra, em quatro linhas, e colado com o fim de linha do Windows.
    let wrapped = colons.as_bytes().chunks(24).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\n");
    let pasted = format!("\u{feff} {DIGEST}\r\n");

    for digest in [DIGEST.to_uppercase(), colons, DIGEST.to_string(), wrapped, pasted] {
        let out = home.run(&["profile", "trust", "Corp", &digest, "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert_eq!(json_out(&out)["trusted_certs"], json!([DIGEST]));
    }
    assert_eq!(home.stored_profiles()[0]["trusted_certs"], json!([DIGEST]));

    let other = "ab".repeat(32);
    home.run(&["profile", "trust", "Corp", &other]);
    assert_eq!(home.run(&["profile", "untrust", "Corp", DIGEST]).status.code(), Some(0));
    assert_eq!(home.run(&["profile", "untrust", "Corp", DIGEST]).status.code(), Some(0));
    assert_eq!(home.stored_profiles()[0]["trusted_certs"], json!([other]));
}

#[test]
fn trust_refuses_a_malformed_digest_and_changes_nothing() {
    let home = home_with_corp(&[]);
    let before = home.stored_profiles();
    for bad in ["abc", &"z".repeat(64), &"a".repeat(63), &"a".repeat(65)] {
        assert_refused(&home.run(&["profile", "trust", "Corp", bad, "--json"]), 1, "INVALID_CERT_DIGEST");
        assert_refused(&home.run(&["profile", "untrust", "Corp", bad, "--json"]), 1, "INVALID_CERT_DIGEST");
    }
    assert_eq!(home.stored_profiles(), before);
}

#[test]
fn settings_show_defaults_and_set_dns_fallback_keeps_the_other_fields() {
    let home = Home::new();
    let out = home.run(&["settings", "show", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(json_out(&out)["dns_fallback"], true);
    assert!(text(&home.run(&["settings", "show"]).stdout).contains("dns-fallback"));

    home.settings(json!({"helper_install_declined": true, "dns_fallback": true}));
    let out = home.run(&["settings", "set", "dns-fallback", "off", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(json_out(&out)["dns_fallback"], false);
    assert_eq!(home.stored_settings(), json!({"helper_install_declined": true, "dns_fallback": false, "auto_reconnect": true}));

    home.run(&["settings", "set", "dns-fallback", "on"]);
    assert_eq!(home.stored_settings()["dns_fallback"], true);
}

#[test]
fn settings_set_auto_reconnect_changes_only_that_setting() {
    let home = Home::new();
    assert_eq!(json_out(&home.run(&["settings", "show", "--json"]))["auto_reconnect"], true);
    assert!(text(&home.run(&["settings", "show"]).stdout).contains("auto-reconnect: on"));

    home.settings(json!({"helper_install_declined": true, "dns_fallback": false, "auto_reconnect": true}));
    let out = home.run(&["settings", "set", "auto-reconnect", "off", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(json_out(&out)["auto_reconnect"], false);
    assert_eq!(home.stored_settings(), json!({"helper_install_declined": true, "dns_fallback": false, "auto_reconnect": false}));
    assert!(text(&home.run(&["settings", "show"]).stdout).contains("auto-reconnect: off"));

    home.run(&["settings", "set", "auto-reconnect", "on"]);
    assert_eq!(home.stored_settings()["auto_reconnect"], true);
}

#[test]
fn connect_sends_auto_reconnect_from_the_settings() {
    // Sem a chave no arquivo vale o padrão (ligado); depois, o valor guardado.
    for (settings, expected) in [(json!({}), true), (json!({"auto_reconnect": false}), false), (json!({"auto_reconnect": true}), true)] {
        let home = home_with_corp(&[]);
        home.settings(settings);
        let helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);

        assert_eq!(home.run(&["connect", "Corp"]).status.code(), Some(0));

        assert_eq!(connect_request(&helper)["auto_reconnect"], expected);
    }
}

#[test]
fn status_shows_that_the_session_is_reconnecting() {
    let home = Home::new();
    home.profiles(json!([profile("p1", "Corp")]));
    let state = json!({"state": "connecting", "profile_id": "p1", "resuming": true});
    let _helper = FakeHelper::with_state(&home.socket(), state.clone());

    let mut expected = state;
    expected["profile"] = json!({"id": "p1", "name": "Corp"});
    assert_eq!(json_out(&home.run(&["status", "--json"])), expected);
    assert!(text(&home.run(&["status"]).stdout).contains("Reconnecting:"));
}

#[test]
fn status_of_a_first_connection_does_not_say_reconnecting() {
    let home = Home::new();
    let _helper = FakeHelper::with_state(&home.socket(), json!({"state": "connecting", "profile_id": "p1"}));
    assert!(!text(&home.run(&["status"]).stdout).contains("Reconnecting"));
    assert!(json_out(&home.run(&["status", "--json"])).get("resuming").is_none());
}

#[test]
fn watch_passes_resuming_through_on_the_reconnection_state() {
    let home = Home::new();
    let _helper = FakeHelper::with_state(&home.socket(), json!({"state": "connecting", "profile_id": "p1", "resuming": true}));

    let watch = Watch::spawn(&home, &["watch"]);

    let state = watch.next();
    assert_eq!((state["state"].as_str(), state["resuming"].as_bool()), (Some("connecting"), Some(true)), "{state}");
}

#[test]
fn settings_set_refuses_an_unknown_key_or_value() {
    let home = Home::new();
    assert_refused(&home.run(&["settings", "set", "dns-fallback", "maybe", "--json"]), 255, "INVALID_ARGUMENT");
    assert_refused(&home.run(&["settings", "set", "debug-mode", "on", "--json"]), 255, "INVALID_ARGUMENT");
    assert!(!home.0.join("settings.json").exists());
}

#[test]
fn a_profile_created_by_the_cli_connects() {
    let home = Home::new();
    home.run(&["profile", "add", "--name", "Fresh", "--host", "fresh.example.com", "--username", "bob", "--dns-domain", "corp.example.com", "--route", "10.0.0.0/8"]);
    home.run_with_stdin(&["profile", "set-password", "Fresh", "--password-stdin"], "pw\n");
    let helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);

    let out = home.run(&["connect", "Fresh", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let request = connect_request(&helper);
    assert_eq!(request["profile"]["host"], "fresh.example.com");
    assert_eq!(request["profile"]["dns_match_domains"], json!(["corp.example.com"]));
    assert_eq!(request["profile"]["tunnel_routes"], json!(["10.0.0.0/8"]));
    assert_eq!(request["password"], "pw");
}

#[test]
fn profile_add_stores_the_networks_as_cidr_and_shows_them_as_routes() {
    let home = Home::new();

    let out = home.run(&["profile", "add", "--name", "Split", "--host", "h", "--route", " 10.1.2.3/8", "--route", "192.0.2.7", "--route", "10.0.0.0/8", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(home.stored_profiles()[0]["tunnel_routes"], json!(["10.0.0.0/8", "192.0.2.7/32"]));
    assert_eq!(json_out(&out)["routes"], json!(["10.0.0.0/8", "192.0.2.7/32"]));
    let human = text(&home.run(&["profile", "show", "Split"]).stdout);
    assert!(human.contains("routes:") && human.contains("10.0.0.0/8, 192.0.2.7/32"), "{human}");
}

#[test]
fn a_profile_without_networks_keeps_no_routes_field_in_the_file() {
    let home = Home::new();
    home.run(&["profile", "add", "--name", "Plain", "--host", "h"]);
    assert!(home.stored_profiles()[0].get("tunnel_routes").is_none(), "{}", home.stored_profiles());
}

#[test]
fn invalid_routes_are_refused_and_nothing_is_saved() {
    let home = Home::new();
    for bad in ["0.0.0.0/0", "10.0.0.0/33", "intranet", "10.0.0/8"] {
        assert_refused(&home.run(&["profile", "add", "--name", "x", "--host", "h", "--route", "10.0.0.0/8", "--route", bad, "--json"]), 1, "INVALID_ROUTE");
    }
    assert!(!home.0.join("profiles.json").exists());

    home.profiles(json!([full_profile()]));
    let before = std::fs::read(home.0.join("profiles.json")).unwrap();
    assert_refused(&home.run(&["profile", "edit", "Corp", "--port", "1234", "--route", "0.0.0.0/0", "--json"]), 1, "INVALID_ROUTE");
    assert_eq!(std::fs::read(home.0.join("profiles.json")).unwrap(), before);
}

#[test]
fn profile_edit_replaces_and_clears_the_routes() {
    let home = Home::new();
    home.profiles(json!([full_profile()]));

    home.run(&["profile", "edit", "Corp", "--route", "10.0.0.0/8"]);
    let out = home.run(&["profile", "edit", "Corp", "--route", "172.16.0.0/12", "--route", "192.168.50.0/24", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(home.stored_profiles()[0]["tunnel_routes"], json!(["172.16.0.0/12", "192.168.50.0/24"]));
    // Mexer em outro campo mantém as redes.
    home.run(&["profile", "edit", "Corp", "--port", "8443"]);
    assert_eq!(home.stored_profiles()[0]["tunnel_routes"], json!(["172.16.0.0/12", "192.168.50.0/24"]));

    let out = home.run(&["profile", "edit", "Corp", "--clear-routes", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(json_out(&out)["routes"], json!([]));
    assert!(home.stored_profiles()[0].get("tunnel_routes").is_none());
    assert_refused(&home.run(&["profile", "edit", "Corp", "--clear-routes", "--route", "10.0.0.0/8", "--json"]), 255, "INVALID_ARGUMENT");
}

#[test]
fn profile_help_explains_the_routes_and_their_refusal() {
    let out = Home::new().run(&["profile", "--help"]);
    let help = text(&out.stdout);
    assert!(help.contains("\"routes\"") && help.contains("INVALID_ROUTE") && help.contains("full tunnel"), "{help}");
    let out = Home::new().run(&["profile", "edit", "--help"]);
    let help = text(&out.stdout);
    assert!(help.contains("--route <CIDR>") && help.contains("--clear-routes"), "{help}");
}

fn full_tunnel(connected: Value) -> Value {
    let mut state = connected;
    state["full_tunnel"] = json!(true);
    state
}

#[test]
fn status_warns_that_a_full_tunnel_session_sends_all_traffic_through_the_vpn() {
    let home = Home::new();
    home.profiles(json!([profile("p1", "Corp")]));
    let _helper = FakeHelper::with_state(&home.socket(), full_tunnel(connected()));

    let out = home.run(&["status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("Full tunnel:") && stdout.contains("yes: all of this machine's traffic goes through the VPN"), "{stdout}");

    let out = home.run(&["status", "--json"]);
    assert_eq!(json_out(&out)["full_tunnel"], true);
}

#[test]
fn status_of_a_split_session_says_it_is_not_full_tunnel() {
    let home = Home::new();
    home.profiles(json!([profile("p1", "Corp")]));
    let mut split = connected();
    split["full_tunnel"] = json!(false);
    let _helper = FakeHelper::with_state(&home.socket(), split);

    let stdout = text(&home.run(&["status"]).stdout);
    assert!(stdout.contains("Full tunnel:") && stdout.contains("no"), "{stdout}");
    assert!(!stdout.contains("all of this machine's traffic"), "{stdout}");
}

#[test]
fn connect_in_full_tunnel_warns_on_stderr_and_still_succeeds() {
    let home = home_with_corp(&[]);
    let _helper = FakeHelper::idle(&home.socket(), vec![state(full_tunnel(connected()))]);

    let out = home.run(&["connect", "Corp", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("full tunnel: all of this machine's traffic goes through the VPN"), "{stderr}");
    assert!(stderr.contains("vpnconnect profile edit p1 --route <CIDR>"), "{stderr}");
    assert_eq!(json_out(&out)["full_tunnel"], true);
}

#[test]
fn connect_in_split_tunnel_prints_no_full_tunnel_warning() {
    let home = home_with_corp(&[]);
    let _helper = FakeHelper::idle(&home.socket(), vec![connected_event()]);
    let out = home.run(&["connect", "Corp", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(!text(&out.stderr).contains("full tunnel"), "{}", text(&out.stderr));
}

/// O campo `name:` da saída de texto de `helper status`, sem o espaço que o alinha.
fn helper_field(stdout: &str, name: &str) -> String {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .map(|value| value.trim().to_string())
        .unwrap_or_else(|| panic!("no {name} in:\n{stdout}"))
}

#[test]
fn helper_status_json_shows_the_running_helper_version_and_no_update() {
    let home = Home::new();
    let helper = FakeHelper::with_state(&home.socket(), connected());

    let out = home.run(&["helper", "status", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let status = json_out(&out);
    assert_eq!(status["running"], true);
    assert_eq!(status["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(status["needs_update"], false);
    // No diretório de teste, só o instalador falso diz que há um instalado.
    assert_eq!(status["installed"], false, "{status}");
    assert_eq!(helper.commands(), ["version"]);
}

#[test]
fn helper_status_flags_a_helper_on_another_version_as_needing_update() {
    let home = Home::new();
    let _helper = FakeHelper::start(&home.socket(), json!({"state": "disconnected"}), |_| vec![response(json!({"version": "0.0.1"}))]);

    let status = json_out(&home.run(&["helper", "status", "--json"]));

    assert_eq!(status["version"], "0.0.1");
    assert_eq!(status["needs_update"], true);
}

#[test]
fn helper_status_text_prints_one_field_per_line() {
    let home = Home::new();
    let _helper = FakeHelper::with_state(&home.socket(), connected());

    let out = home.run(&["helper", "status"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert_eq!(stdout.lines().count(), 4, "{stdout}");
    assert_eq!(helper_field(&stdout, "running:"), "true");
    assert_eq!(helper_field(&stdout, "version:"), env!("CARGO_PKG_VERSION"));
    assert_eq!(helper_field(&stdout, "needs_update:"), "false");
    assert!(["true", "false"].contains(&helper_field(&stdout, "installed:").as_str()), "{stdout}");
}

#[test]
fn helper_status_without_a_helper_reports_it_not_running_and_exits_0() {
    let home = Home::new();

    let out = home.run(&["helper", "status", "--json"]);

    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let status = json_out(&out);
    assert_eq!(status["running"], false);
    assert!(status["version"].is_null(), "{status}");
    assert_eq!(status["needs_update"], false);

    let text_out = home.run(&["helper", "status"]);
    assert_eq!(text_out.status.code(), Some(0), "{}", text(&text_out.stderr));
    assert_eq!(helper_field(&text(&text_out.stdout), "running:"), "false");
}

/// Roda `helper install` ou `uninstall`, que no diretório de teste vão ao instalador falso, com um falso do pedido de
/// administrador no PATH, e confere que ele não foi chamado.
#[cfg(debug_assertions)]
fn change_helper(home: &Home, cmd: &str) -> Output {
    let asked = host::fake_admin_prompt(&home.0);
    let out = home.command(&["helper", cmd, "--json"]).env("PATH", &home.0).output().unwrap();
    assert!(!asked.exists(), "the administrator prompt ran");
    out
}

/// Como [`change_helper`], para uma falha: a saída, o `code` e a mensagem.
#[cfg(debug_assertions)]
fn refused_change(home: &Home, cmd: &str) -> (Option<i32>, String, String) {
    let out = change_helper(home, cmd);
    let error = json_err(&out)["error"].clone();
    (out.status.code(), error["code"].as_str().unwrap().to_string(), error["message"].as_str().unwrap().to_string())
}

/// Sem Sessão, os dois comandos fazem o que dizem e imprimem o estado que ficou.
#[cfg(debug_assertions)]
fn assert_installs_and_uninstalls(home: &Home) {
    for (cmd, installed) in [("install", true), ("uninstall", false)] {
        let out = change_helper(home, cmd);
        assert_eq!(out.status.code(), Some(0), "{cmd}: {}", text(&out.stderr));
        assert_eq!(json_out(&out)["installed"], installed, "{cmd}");
    }
}

// No release o test home é ignorado, e o instalador seria o de verdade.
#[cfg(debug_assertions)]
#[test]
fn helper_install_and_uninstall_go_on_when_the_helper_does_not_answer() {
    assert_installs_and_uninstalls(&Home::new());
}

#[cfg(debug_assertions)]
#[test]
fn helper_status_tells_the_four_states_apart() {
    let home = Home::new();
    let state = || {
        let status = json_out(&home.run(&["helper", "status", "--json"]));
        (status["installed"] == true, status["running"] == true, status["version"].as_str().map(str::to_string), status["needs_update"] == true)
    };
    assert_eq!(state(), (false, false, None, false));

    assert_eq!(change_helper(&home, "install").status.code(), Some(0));
    assert_eq!(state(), (true, false, None, false));

    let app = env!("CARGO_PKG_VERSION");
    let helper = FakeHelper::with_state(&home.socket(), json!({"state": "disconnected"}));
    assert_eq!(state(), (true, true, Some(app.into()), false));
    helper.vanish();

    let _other = FakeHelper::start(&home.socket(), json!({"state": "disconnected"}), |_| vec![response(json!({"version": "0.0.1"}))]);
    assert_eq!(state(), (true, true, Some("0.0.1".into()), true));
}

#[test]
fn helper_status_of_a_helper_that_refuses_this_user_is_running_without_a_version() {
    let home = Home::new();
    let _helper = FakeHelper::start(&home.socket(), json!({"state": "disconnected"}), |_| vec![unauthorized()]);
    let out = home.run(&["helper", "status", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let status = json_out(&out);
    assert_eq!((&status["running"], &status["version"], &status["needs_update"]), (&json!(true), &Value::Null, &json!(false)));
}

#[cfg(debug_assertions)]
#[test]
fn a_refused_or_failed_helper_change_has_its_code_and_changes_nothing() {
    let home = Home::new();
    let answer = home.0.join("helper-answer");
    for (cmd, installed) in [("install", false), ("uninstall", true)] {
        if installed {
            std::fs::remove_file(&answer).unwrap();
            assert_eq!(change_helper(&home, "install").status.code(), Some(0));
        }
        for (said, code) in [("cancel", "HELPER_INSTALL_CANCELLED"), ("denied", "ELEVATION_DENIED"), ("boom", "HELPER_INSTALL_FAILED")] {
            std::fs::write(&answer, said).unwrap();
            let (exit, got, message) = refused_change(&home, cmd);
            assert_eq!((exit, got.as_str()), (Some(1), code), "{cmd}: {message}");
            assert_eq!(json_out(&home.run(&["helper", "status", "--json"]))["installed"], installed, "{cmd}: {said}");
        }
    }
}

#[cfg(debug_assertions)]
#[test]
fn helper_install_and_uninstall_keep_a_session_until_it_is_disconnected() {
    let home = Home::new();
    // Um Helper de outra versão com uma Sessão: a pessoa precisa desconectar para atualizar.
    let _helper = FakeHelper::start(&home.socket(), connected(), |req| match req["cmd"].as_str() {
        Some("status") => vec![current_state()],
        Some("version") => vec![response(json!({"version": "0.0.1"}))],
        Some("disconnect") => vec![change_to(json!({"state": "disconnected"})), response(json!({}))],
        _ => vec![response(json!({}))],
    });

    for cmd in ["install", "uninstall"] {
        let (exit, code, message) = refused_change(&home, cmd);
        assert_eq!((exit, code.as_str()), (Some(1), "SESSION_ACTIVE"), "{cmd}: {message}");
        assert!(message.contains("vpnconnect disconnect"), "{message}");
    }

    let out = home.run(&["disconnect"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_installs_and_uninstalls(&home);
}
