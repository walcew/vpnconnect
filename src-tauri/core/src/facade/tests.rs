use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use vpnconnect_fake_helper::{change_to, current_state, refusal, response, FakeHelper};

use super::*;
use crate::models::{AuthType, Engine};

impl FacadeObserver for Sender<Snapshot> {
    fn on_snapshot(&self, snapshot: Snapshot) {
        let _ = self.send(snapshot);
    }
}

/// A fachada sobre um diretório próprio: Profiles, settings, Keychain em arquivo e socket do Helper.
struct Shell {
    dir: PathBuf,
    facade: Arc<Facade>,
    snapshots: Receiver<Snapshot>,
    /// O que a janela mostra agora.
    shown: RefCell<Option<Snapshot>>,
}

impl Shell {
    /// Sem Helper no ar.
    fn open(profiles: &[VpnProfile]) -> Self {
        Self::open_in(home(profiles))
    }

    /// Com um Helper no estado `state`, que responde ok a tudo.
    fn with_helper(profiles: &[VpnProfile], state: Value) -> (Self, FakeHelper) {
        let dir = home(profiles);
        let helper = FakeHelper::with_state(&dir.join("helper.sock"), state);
        (Self::open_in(dir), helper)
    }

    fn open_in(dir: PathBuf) -> Self {
        let keychain = dir.clone();
        Self::open_with_passwords(dir, move |id| Ok(std::fs::read_to_string(keychain.join(format!("vpn-{id}"))).ok()))
    }

    fn open_with_passwords(dir: PathBuf, password: impl Fn(&str) -> Result<Option<String>, String> + Send + 'static) -> Self {
        let (tx, snapshots) = mpsc::channel();
        let home = Home {
            profiles: Ok(ProfileStore::with_path(dir.join("profiles.json"))),
            settings: Ok(SettingsStore::with_path(dir.join("settings.json"))),
            password: Box::new(password),
            socket: dir.join("helper.sock"),
        };
        let facade = Facade::start(home, Box::new(tx));
        Self { dir, facade, snapshots, shown: RefCell::default() }
    }

    fn next(&self) -> Snapshot {
        let snapshot = self.snapshots.recv_timeout(Duration::from_secs(5)).expect("no snapshot");
        *self.shown.borrow_mut() = Some(snapshot.clone());
        snapshot
    }

    /// Os snapshots até o primeiro que atende a condição, que vem por último.
    fn until(&self, what: &str, done: impl Fn(&Snapshot) -> bool) -> Snapshot {
        let deadline = Instant::now() + Duration::from_secs(10);
        while let Ok(s) = self.snapshots.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            *self.shown.borrow_mut() = Some(s.clone());
            if done(&s) {
                return s;
            }
        }
        panic!("never got to {what}; showing {:#?}", self.shown.borrow());
    }

    /// Espera o título do painel.
    fn until_title(&self, title: &str) -> Snapshot {
        self.until(title, |s| header(s).title == title)
    }

    /// Aciona o botão que o painel mostra, como a casca.
    fn press(&self, label: &str) {
        let command = {
            let shown = self.shown.borrow();
            let buttons = &header(shown.as_ref().expect("nothing shown yet")).buttons;
            let button = buttons.iter().find(|b| b.label == label && b.enabled);
            button.unwrap_or_else(|| panic!("no enabled {label} in {buttons:?}")).command.clone()
        };
        self.facade.perform(command);
    }
}

impl Drop for Shell {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Um diretório com estes Profiles. Curto: o caminho do socket do Unix tem limite de ~100 bytes.
fn home(profiles: &[VpnProfile]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vpnf-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]));
    std::fs::create_dir_all(&dir).unwrap();
    write(&dir, profiles);
    dir
}

/// Espera o Helper ter recebido `count` requests `cmd`.
fn wait_for_requests(helper: &FakeHelper, cmd: &str, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while helper.commands().iter().filter(|c| *c == cmd).count() < count {
        assert!(Instant::now() < deadline, "fewer than {count} {cmd}: {:?}", helper.commands());
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn header(s: &Snapshot) -> &PanelHeader {
    let Panel::Profile { header, .. } = &s.panel else { panic!("no Profile in the panel") };
    header
}

/// O estado na linha do Profile, se ela mostra um no lugar do host.
fn status<'a>(s: &'a Snapshot, id: &str) -> Option<(&'a str, Tone)> {
    let row = s.profiles.iter().find(|p| p.id == id).unwrap_or_else(|| panic!("no row {id}"));
    row.status.as_ref().map(|r| (r.text.as_str(), r.tone))
}

/// Título, tom e rótulos dos botões (só os habilitados) do painel.
fn face(s: &Snapshot) -> (&str, Tone, Vec<&str>) {
    let h = header(s);
    (h.title.as_str(), h.tone, h.buttons.iter().filter(|b| b.enabled).map(|b| b.label.as_str()).collect())
}

/// Grava a lista como a CLI o faria, por fora da fachada.
fn write(dir: &Path, profiles: &[VpnProfile]) {
    std::fs::write(dir.join("profiles.json"), serde_json::to_string(profiles).unwrap()).unwrap();
}

/// Um Profile com o id igual ao nome.
fn profile(name: &str) -> VpnProfile {
    VpnProfile { id: name.into(), name: name.into(), host: format!("{name}.example"), ..VpnProfile::default() }
}

/// Um Profile que conecta sem credencial nenhuma: o login é no navegador.
fn browser(name: &str) -> VpnProfile {
    VpnProfile { auth_type: AuthType::Saml, ..profile(name) }
}

fn idle() -> Value {
    json!({"state": "disconnected"})
}

fn connecting(id: &str) -> Value {
    json!({"state": "connecting", "profile_id": id})
}

fn connected(id: &str) -> Value {
    json!({"state": "connected", "profile_id": id, "ip": "10.0.0.2", "since": chrono::Utc::now().to_rfc3339(),
           "dns_servers": [], "dns_suffixes": [], "expires_at": null, "full_tunnel": false})
}

fn failed(reason: &str) -> Value {
    json!({"state": "disconnected", "reason": reason, "cause": "login-failed"})
}

fn names(s: &Snapshot) -> Vec<&str> {
    s.profiles.iter().map(|p| p.name.as_str()).collect()
}

#[test]
fn opens_with_the_profiles_in_creation_order_and_the_first_selected() {
    let shell = Shell::open(&[profile("zulu"), profile("alpha"), profile("mike")]);
    let s = shell.next();
    assert_eq!(names(&s), ["zulu", "alpha", "mike"]);
    assert_eq!(s.selected_id.as_deref(), Some("zulu"));
    assert_eq!(s.title, "zulu");
    assert_eq!((s.profiles[1].host.as_str(), s.profiles[1].spoken_label.as_str()), ("alpha.example", "alpha, Fortinet SSL VPN, Not connected"));
}

#[test]
fn selecting_a_profile_shows_it_and_the_selection_stays_after_a_reload() {
    let shell = Shell::open(&[profile("alpha"), profile("mike")]);
    shell.next();
    shell.facade.select_profile("mike".into());
    assert_eq!(shell.next().selected_id.as_deref(), Some("mike"));
    shell.facade.reload();
    let s = shell.next();
    assert_eq!((s.selected_id.as_deref(), s.title.as_str()), (Some("mike"), "mike"));
}

#[test]
fn a_reload_shows_what_the_cli_created_and_removed() {
    let shell = Shell::open(&[profile("alpha"), profile("mike")]);
    shell.next();
    shell.facade.select_profile("mike".into());
    shell.next();

    write(&shell.dir, &[profile("alpha"), profile("mike"), profile("bravo")]);
    shell.facade.reload();
    let s = shell.next();
    assert_eq!((names(&s), s.selected_id.as_deref()), (vec!["alpha", "mike", "bravo"], Some("mike")));

    // O selecionado sumiu: vale o primeiro.
    write(&shell.dir, &[profile("alpha"), profile("bravo")]);
    shell.facade.reload();
    let s = shell.next();
    assert_eq!((names(&s), s.selected_id.as_deref()), (vec!["alpha", "bravo"], Some("alpha")));
}

#[test]
fn without_profiles_the_panel_explains_what_one_is() {
    let shell = Shell::open(&[]);
    let s = shell.next();
    assert_eq!((s.title.as_str(), s.profiles.len(), s.selected_id), ("VPN Connect", 0, None));
    assert_eq!(
        s.panel,
        Panel::Message {
            title: "No Profiles yet".into(),
            text: "A Profile keeps the gateway address and how you sign in. Add one to connect.".into(),
        }
    );
}

/// O valor de um campo do painel, com o Profile sozinho na lista.
fn field(profile: VpnProfile, label: &str) -> String {
    let Panel::Profile { section, .. } = Shell::open(&[profile]).next().panel else { panic!("no Profile in the panel") };
    section.fields.into_iter().find(|f| f.label == label).unwrap_or_else(|| panic!("no {label}")).value
}

#[test]
fn the_panel_shows_the_data_of_the_selected_profile() {
    let acme = VpnProfile {
        port: 10443,
        username: Some("j.doe".into()),
        otp_required: true,
        tunnel_routes: vec!["10.0.0.0/8".into(), "172.16.0.0/12".into()],
        dns_match_domains: vec!["corp.acme.example".into()],
        trusted_certs: vec!["aa".into()],
        ..profile("acme")
    };
    let Panel::Profile { section, .. } = Shell::open(&[acme]).next().panel else { panic!("no Profile in the panel") };
    assert_eq!(section.title, "Profile");
    let fields: Vec<_> = section.fields.iter().map(|f| (f.label.as_str(), f.value.as_str())).collect();
    assert_eq!(
        fields,
        [
            ("Gateway", "acme.example:10443"),
            ("Engine", "Fortinet SSL VPN"),
            ("Sign-in", "Password + OTP · j.doe"),
            ("Networks through the VPN", "10.0.0.0/8, 172.16.0.0/12"),
            ("DNS domains", "corp.acme.example"),
            ("Certificate", "1 trusted certificate"),
        ]
    );
}

#[test]
fn the_panel_names_each_sign_in_and_the_gateway_defaults() {
    let user = || Some("j.doe".to_string());
    let checkpoint = |auth_type| VpnProfile { engine: Engine::Checkpoint, auth_type, ..profile("cp") };
    assert_eq!(field(VpnProfile { username: user(), ..profile("f") }, "Sign-in"), "Password · j.doe");
    assert_eq!(field(profile("f"), "Sign-in"), "Password");
    // No SAML o usuário que sobrou no Profile não é usado.
    assert_eq!(field(VpnProfile { auth_type: AuthType::Saml, username: user(), ..profile("f") }, "Sign-in"), "Browser (SAML)");
    assert_eq!(field(checkpoint(AuthType::Saml), "Sign-in"), "Browser (identity provider)");
    assert_eq!(field(checkpoint(AuthType::Password), "Sign-in"), "Password");
    assert_eq!(field(checkpoint(AuthType::Saml), "Engine"), "Check Point");

    assert_eq!(field(profile("f"), "Networks through the VPN"), "Routes from the gateway");
    assert_eq!(field(profile("f"), "DNS domains"), "From the gateway");
    assert_eq!(field(profile("f"), "Certificate"), "System trust");
    let certs = |ignore_cert_errors| VpnProfile { trusted_certs: vec!["aa".into(), "bb".into()], ignore_cert_errors, ..profile("f") };
    assert_eq!(field(certs(false), "Certificate"), "2 trusted certificates");
    assert_eq!(field(certs(true), "Certificate"), "Auto-trust");
}

#[test]
fn selecting_a_profile_that_is_gone_keeps_the_selection() {
    let shell = Shell::open(&[profile("alpha"), profile("mike")]);
    let before = shell.next();
    shell.facade.select_profile("gone".into());
    assert_eq!(shell.next(), before);
}

#[test]
fn an_unreadable_file_is_not_shown_as_an_empty_list() {
    let shell = Shell::open(&[profile("alpha"), profile("mike")]);
    shell.next();
    shell.facade.select_profile("mike".into());
    shell.next();
    std::fs::write(shell.dir.join("profiles.json"), "{").unwrap();
    shell.facade.reload();
    let Panel::Message { title, text } = shell.next().panel else { panic!("a Profile in the panel") };
    assert_eq!(title, "Couldn’t read your Profiles");
    assert!(text.starts_with("Failed to parse profiles"), "{text}");

    // Legível de novo, a seleção volta.
    write(&shell.dir, &[profile("alpha"), profile("mike")]);
    shell.facade.reload();
    assert_eq!(shell.next().selected_id.as_deref(), Some("mike"));
}

#[test]
fn connect_signs_in_with_the_saved_password_and_shows_the_session() {
    let dir = home(&[VpnProfile { username: Some("j.doe".into()), ..profile("alpha") }]);
    std::fs::write(dir.join("vpn-alpha"), "s3cret").unwrap();
    std::fs::write(dir.join("settings.json"), r#"{"dns_fallback": false, "auto_reconnect": false}"#).unwrap();
    let helper = FakeHelper::with_state(&dir.join("helper.sock"), idle());
    let shell = Shell::open_in(dir);
    let s = shell.next();
    assert_eq!(face(&s), ("Not connected", Tone::Off, vec!["Connect"]));
    assert_eq!((header(&s).subtitle.as_str(), status(&s, "alpha")), ("Ready to connect.", None));

    shell.press("Connect");
    let s = shell.until_title("Connecting…");
    assert_eq!(face(&s), ("Connecting…", Tone::Busy, vec!["Cancel"]));
    assert_eq!((header(&s).subtitle.as_str(), status(&s, "alpha")), ("Signing in to alpha.example", Some(("Connecting…", Tone::Busy))));

    helper.wait_for("connect");
    let requests = helper.requests();
    let request = requests.iter().find(|r| r["cmd"] == "connect").unwrap();
    assert_eq!((request["profile"]["id"].as_str(), request["profile"]["username"].as_str()), (Some("alpha"), Some("j.doe")));
    assert_eq!((request["password"].as_str(), &request["profile"]["dns_fallback_servers"]), (Some("s3cret"), &json!([])));
    assert_eq!(request["auto_reconnect"], false);

    helper.emit(connecting("alpha"));
    let since = chrono::Local::now();
    helper.emit(json!({"state": "connected", "profile_id": "alpha", "ip": "10.0.0.2", "since": since.to_rfc3339()}));
    let s = shell.until_title("Connected");
    assert_eq!(face(&s), ("Connected", Tone::Connected, vec!["Disconnect"]));
    assert_eq!(header(&s).subtitle, format!("Since {}", since.format("%H:%M")));
    assert_eq!(status(&s, "alpha"), Some(("Connected", Tone::Connected)));
    assert_eq!(s.profiles[0].spoken_label, "alpha, Fortinet SSL VPN, Connected");
}

#[test]
fn a_session_from_another_day_says_which_day() {
    let since = chrono::Local::now() - chrono::Duration::days(3);
    let mut state = connected("alpha");
    state["since"] = json!(since.to_rfc3339());
    let (shell, _helper) = Shell::with_helper(&[browser("alpha")], state);
    assert_eq!(header(&shell.until_title("Connected")).subtitle, format!("Since {}", since.format("%b %-d, %H:%M")));
}

#[test]
fn the_dns_fallback_sends_the_system_dns_unless_turned_off() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    shell.press("Connect");
    helper.wait_for("connect");
    let connect = helper.requests().into_iter().find(|r| r["cmd"] == "connect").unwrap();
    assert_eq!(connect["profile"]["dns_fallback_servers"], json!(crate::preconnect::fallback_dns_servers(true)));
    assert_eq!(connect["auto_reconnect"], true);
}

#[test]
fn cancel_and_disconnect_ask_the_helper_and_the_row_goes_back_to_the_host() {
    for (state, label) in [(connecting("alpha"), "Cancel"), (connected("alpha"), "Disconnect")] {
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
        shell.next();
        shell.press("Connect");
        helper.wait_for("connect");
        helper.emit(state);
        shell.until(label, |s| face(s).2 == [label]);

        shell.press(label);
        let s = shell.until_title("Disconnecting…");
        assert_eq!(face(&s), ("Disconnecting…", Tone::Busy, vec![]));
        assert_eq!(status(&s, "alpha"), Some(("Disconnecting…", Tone::Busy)));
        helper.wait_for("disconnect");
        // Enquanto termina, não há o que repetir.
        shell.facade.perform(Command::Disconnect);
        shell.facade.perform(Command::Connect { profile_id: "alpha".into() });
        assert_eq!([shell.next(), shell.next()], [s.clone(), s]);

        // O login que concluiu nesse meio tempo não aparece, e o fim pedido não deixa motivo.
        helper.emit(connected("alpha"));
        helper.emit(failed("Login failed: cancelled"));
        let s = shell.next();
        assert_eq!((face(&s), status(&s, "alpha")), (("Not connected", Tone::Off, vec!["Connect"]), None));
        assert_eq!(header(&s).subtitle, "Ready to connect.");
        let sent: Vec<_> = helper.commands().into_iter().filter(|c| c != "status").collect();
        assert_eq!(sent, ["connect", "disconnect"], "{label}");
    }
}

/// Uma fachada em que cada senha pedida ao Keychain espera um envio no canal devolvido.
fn with_slow_keychain(names: &[&str]) -> (Shell, FakeHelper, Sender<()>) {
    let profiles: Vec<_> = names.iter().map(|n| VpnProfile { username: Some("j.doe".into()), ..profile(n) }).collect();
    let dir = home(&profiles);
    let helper = FakeHelper::with_state(&dir.join("helper.sock"), idle());
    let (answer, keychain) = mpsc::channel::<()>();
    let shell = Shell::open_with_passwords(dir, move |_| {
        let _ = keychain.recv();
        Ok(Some("s3cret".into()))
    });
    shell.next();
    (shell, helper, answer)
}

/// Os `profile.id` dos `connect` que chegaram ao Helper.
fn connects(helper: &FakeHelper) -> Vec<String> {
    let requests = helper.requests();
    requests.iter().filter(|r| r["cmd"] == "connect").map(|r| r["profile"]["id"].as_str().unwrap().into()).collect()
}

#[test]
fn a_login_cancelled_while_the_keychain_waits_ends_at_once_and_never_reaches_the_helper() {
    let (shell, helper, answer) = with_slow_keychain(&["alpha", "mike"]);
    shell.press("Connect");
    shell.until_title("Connecting…");
    shell.press("Cancel");
    let s = shell.next();
    assert_eq!((face(&s), status(&s, "alpha")), (("Not connected", Tone::Off, vec!["Connect"]), None));

    // Os pedidos saem em ordem: quando o connect do mike chega, a vez do alpha já passou.
    shell.facade.perform(Command::Connect { profile_id: "mike".into() });
    answer.send(()).unwrap();
    answer.send(()).unwrap();
    helper.wait_for("connect");
    assert_eq!(connects(&helper), ["mike"]);
    assert!(!helper.commands().iter().any(|c| c == "disconnect"), "{:?}", helper.commands());
}

#[test]
fn a_cancel_racing_the_connect_never_leaves_a_login_behind() {
    let dir = home(&[browser("alpha")]);
    std::fs::write(dir.join("settings.json"), r#"{"dns_fallback": false}"#).unwrap();
    let helper = FakeHelper::start(&dir.join("helper.sock"), idle(), |r| match r["cmd"].as_str() {
        Some("connect") => vec![change_to(connecting("alpha")), response(json!({}))],
        Some("disconnect") => vec![change_to(idle()), response(json!({}))],
        _ => vec![current_state()],
    });
    let shell = Shell::open_in(dir);
    shell.next();
    for i in 0..200 {
        shell.facade.perform(Command::Connect { profile_id: "alpha".into() });
        // De nada a 1 ms, para o Cancel cair dos dois lados do envio.
        std::thread::sleep(Duration::from_micros(i % 20 * 50));
        shell.facade.perform(Command::Disconnect);
        shell.until_title("Connecting…");
        shell.until_title("Not connected");
    }
    let sent: Vec<_> = helper.commands().into_iter().filter(|c| c != "status").collect();
    assert!(sent.chunks(2).all(|pair| pair == ["connect", "disconnect"]), "{sent:?}");
}

#[test]
fn a_login_waiting_for_the_keychain_is_dropped_when_another_session_starts() {
    let (shell, helper, answer) = with_slow_keychain(&["alpha", "mike"]);
    shell.press("Connect");
    shell.until_title("Connecting…");
    // A CLI conecta o mike, e a Sessão dele acaba antes de o Keychain responder.
    helper.emit(connected("mike"));
    shell.until("the other session", |s| status(s, "mike") == Some(("Connected", Tone::Connected)));
    helper.emit(idle());
    shell.until("the end", |s| status(s, "mike").is_none());

    // Autorizar só agora não conecta o alpha: dá tempo de o pedido dele sair, se fosse sair.
    answer.send(()).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    shell.facade.perform(Command::Connect { profile_id: "mike".into() });
    answer.send(()).unwrap();
    helper.wait_for("connect");
    assert_eq!(connects(&helper), ["mike"]);
}

#[test]
fn a_helper_that_is_gone_ends_the_session_and_the_login() {
    for (state, title, tone) in [(connected("alpha"), "Not connected", Tone::Off), (connecting("alpha"), "Couldn’t connect", Tone::Failed)] {
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], state);
        shell.until("the session", |s| status(s, "alpha").is_some());
        // Sem o socket, a reabertura do canal falha.
        let socket = shell.dir.join("helper.sock");
        std::fs::remove_file(&socket).unwrap();
        helper.drop_connections();
        let s = shell.next();
        assert_eq!((face(&s), header(&s).subtitle.as_str()), ((title, tone, vec!["Connect"]), "The Helper stopped responding, so the session ended."));

        // O Helper que volta não tem Sessão: o motivo fica, e dá para conectar.
        let helper = FakeHelper::with_state(&socket, idle());
        shell.press("Connect");
        helper.wait_for("connect");
        helper.emit(connected("alpha"));
        shell.until_title("Connected");
    }
}

#[test]
fn a_helper_that_is_not_there_when_the_window_opens_does_not_settle_the_selection() {
    let dir = home(&[browser("alpha"), browser("mike")]);
    let socket = dir.join("helper.sock");
    let shell = Shell::open_in(dir);
    shell.next();
    // Já houve ao menos uma tentativa sem Helper: a fachada tenta assim que abre.
    std::thread::sleep(Duration::from_millis(200));
    let _helper = FakeHelper::with_state(&socket, connected("mike"));
    assert_eq!(shell.until("the session", |s| status(s, "mike").is_some()).title, "mike");
}

#[test]
fn a_failed_login_shows_the_reason_of_the_gateway_until_the_next_attempt() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], idle());
    shell.next();
    shell.press("Connect");
    helper.wait_for("connect");
    helper.emit(connecting("alpha"));
    helper.emit(failed("Login failed: the gateway refused the user name or password"));
    let s = shell.until_title("Couldn’t connect");
    assert_eq!(face(&s), ("Couldn’t connect", Tone::Failed, vec!["Connect"]));
    assert_eq!(header(&s).subtitle, "Login failed: the gateway refused the user name or password");
    assert_eq!(status(&s, "alpha"), Some(("Couldn’t connect", Tone::Failed)));
    assert_eq!(s.profiles[0].spoken_label, "alpha, Fortinet SSL VPN, Couldn’t connect");

    // A falha é da tentativa do alpha: não prende o mike, e some quando ele tenta.
    shell.facade.select_profile("mike".into());
    let s = shell.until("mike", |s| s.title == "mike");
    assert_eq!((face(&s), header(&s).subtitle.as_str()), (("Not connected", Tone::Off, vec!["Connect"]), "Ready to connect."));
    assert_eq!(status(&s, "alpha"), Some(("Couldn’t connect", Tone::Failed)));
    shell.press("Connect");
    let s = shell.until_title("Connecting…");
    assert_eq!((status(&s, "alpha"), status(&s, "mike")), (None, Some(("Connecting…", Tone::Busy))));
}

#[test]
fn what_is_missing_to_sign_in_is_an_error_that_never_reaches_the_helper() {
    let no_user = "Profile 'alpha' uses password authentication but has no username. Edit the profile and fill in the username.";
    let no_password = "No password stored for profile 'alpha'. Edit the profile and set the password.";
    let user = VpnProfile { username: Some("j.doe".into()), ..profile("alpha") };
    let otp = VpnProfile { otp_required: true, ..user.clone() };
    for (profile, reason) in [(profile("alpha"), no_user), (user, no_password), (otp, "OTP is required for this profile")] {
        let (shell, helper) = Shell::with_helper(&[profile], idle());
        shell.next();
        shell.press("Connect");
        let s = shell.until_title("Couldn’t connect");
        assert_eq!((header(&s).subtitle.as_str(), face(&s).2), (reason, vec!["Connect"]));
        assert!(helper.commands().iter().all(|c| c == "status"), "{:?}", helper.commands());
    }
}

#[test]
fn a_connect_the_helper_cannot_take_is_a_failure() {
    // Sem Helper.
    let shell = Shell::open(&[browser("alpha")]);
    shell.next();
    shell.press("Connect");
    let s = shell.until_title("Couldn’t connect");
    assert!(header(&s).subtitle.starts_with("Failed to connect to helper socket"), "{}", header(&s).subtitle);

    let dir = home(&[browser("alpha")]);
    let _helper = FakeHelper::start(&dir.join("helper.sock"), idle(), |r| match r["cmd"].as_str() {
        Some("connect") => vec![refusal("Invalid host")],
        _ => vec![response(idle())],
    });
    let shell = Shell::open_in(dir);
    shell.next();
    shell.press("Connect");
    assert_eq!(header(&shell.until_title("Couldn’t connect")).subtitle, "Invalid host");
}

#[test]
fn another_profile_shows_only_its_data_and_cannot_connect_during_a_session() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], idle());
    shell.next();
    helper.emit(connecting("alpha"));
    shell.until("the login", |s| status(s, "alpha").is_some());
    shell.facade.select_profile("mike".into());
    let s = shell.until("mike", |s| s.title == "mike");
    assert_eq!((face(&s), status(&s, "mike")), (("Not connected", Tone::Off, vec![]), None));
    assert_eq!(header(&s).buttons.iter().map(|b| b.label.as_str()).collect::<Vec<_>>(), ["Connect"]);
    assert_eq!(header(&s).subtitle, "alpha is connecting. Cancel it to connect here.");
    helper.emit(connected("alpha"));
    let s = shell.until("the session", |s| status(s, "alpha") == Some(("Connected", Tone::Connected)));
    assert_eq!((face(&s), header(&s).subtitle.as_str()), (("Not connected", Tone::Off, vec![]), "alpha is connected. Disconnect it to connect here."));

    // A regra não depende do botão.
    shell.facade.perform(Command::Connect { profile_id: "mike".into() });
    helper.emit(idle());
    let s = shell.until("the end", |s| status(s, "alpha").is_none());
    assert_eq!(face(&s), ("Not connected", Tone::Off, vec!["Connect"]));
    assert!(!helper.commands().iter().any(|c| c == "connect"));
}

#[test]
fn repeated_clicks_ask_for_a_single_connect() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    let connect = || shell.facade.perform(Command::Connect { profile_id: "alpha".into() });
    connect();
    helper.wait_for("connect");
    connect();
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    connect();
    assert_eq!(header(&shell.next()).title, "Connected");
    // O disconnect sai depois dos connect na fila: quando ele chega, todos já teriam chegado.
    shell.press("Disconnect");
    helper.wait_for("disconnect");
    assert_eq!(helper.commands().iter().filter(|c| *c == "connect").count(), 1);
}

#[test]
fn the_window_opens_on_the_profile_of_the_session() {
    let (shell, _helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("mike"));
    assert_eq!(shell.next().selected_id.as_deref(), Some("alpha"));
    let s = shell.until("the owner", |s| s.selected_id.as_deref() == Some("mike"));
    assert_eq!(face(&s), ("Connected", Tone::Connected, vec!["Disconnect"]));
}

#[test]
fn a_late_helper_does_not_steal_the_selection_of_the_user() {
    let dir = home(&[browser("alpha"), browser("mike"), browser("zulu")]);
    let socket = dir.join("helper.sock");
    let shell = Shell::open_in(dir);
    shell.next();
    shell.facade.select_profile("zulu".into());
    assert_eq!(shell.next().title, "zulu");
    // O canal de eventos só abre agora, na tentativa seguinte.
    let _helper = FakeHelper::with_state(&socket, connected("mike"));
    let s = shell.until("the session", |s| status(s, "mike").is_some());
    assert_eq!(s.title, "zulu");
}

#[test]
fn a_session_started_or_ended_by_the_cli_shows_without_any_action() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    helper.wait_for("status");
    // Um Profile que a CLI acabou de criar entra na lista com a Sessão dele, sem mudar a seleção.
    write(&shell.dir, &[browser("alpha"), browser("mike")]);
    helper.emit(connected("mike"));
    // A releitura do estado inicial já pode trazer o mike, ainda sem a Sessão.
    let s = shell.until("the session", |s| s.profiles.len() == 2 && status(s, "mike") == Some(("Connected", Tone::Connected)));
    assert_eq!(s.title, "alpha");
    helper.emit(idle());
    assert_eq!(status(&shell.next(), "mike"), None);
}

#[test]
fn a_state_repeated_when_the_channel_reopens_is_not_a_transition() {
    for state in [connected("alpha"), failed("Login failed: x")] {
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
        shell.next();
        shell.press("Connect");
        helper.wait_for("connect");
        helper.emit(connecting("alpha"));
        helper.emit(state);
        shell.until("the state", |s| !matches!(header(s).tone, Tone::Off | Tone::Busy));

        helper.drop_connections();
        wait_for_requests(&helper, "status", 2);
        // O primeiro snapshot depois da repetição é o da mudança seguinte.
        helper.emit(json!({"state": "waiting-push", "profile_id": "alpha"}));
        assert_eq!(header(&shell.next()).title, "Waiting for approval on your phone");
    }
}

#[test]
fn an_old_failure_repeated_by_the_channel_does_not_replace_the_newer_one() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), profile("mike")], idle());
    shell.next();
    shell.press("Connect");
    helper.wait_for("connect");
    helper.emit(connecting("alpha"));
    helper.emit(failed("Login failed: old"));
    shell.until_title("Couldn’t connect");
    shell.facade.select_profile("mike".into());
    shell.until("mike", |s| s.title == "mike");
    // Falta o usuário do mike: esta falha o Helper nem fica sabendo.
    shell.press("Connect");
    let s = shell.until_title("Couldn’t connect");
    assert!(header(&s).subtitle.contains("no username"));

    helper.drop_connections();
    // A lista mudada mostra o snapshot da releitura que o estado repetido causa.
    write(&shell.dir, &[browser("alpha"), profile("mike"), browser("zulu")]);
    let s = shell.until("the reread", |s| s.profiles.len() == 3);
    assert_eq!((status(&s, "alpha"), status(&s, "mike")), (None, Some(("Couldn’t connect", Tone::Failed))));
}

#[test]
fn every_state_of_a_login_has_words_and_a_way_out() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    helper.wait_for("status");
    let state = |state: &str, more: Value| {
        let mut body = json!({"state": state, "profile_id": "alpha"});
        body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        body
    };
    let table = [
        (state("connecting", json!({})), "Connecting…", "Connecting…", "Cancel"),
        (state("waiting-saml", json!({"url": "https://alpha.example/saml"})), "Waiting for sign-in…", "Waiting for sign-in", "Cancel"),
        (state("waiting-push", json!({})), "Waiting for approval…", "Waiting for approval on your phone", "Cancel"),
        (state("waiting-otp", json!({"prompt": "Code?"})), "Waiting for code…", "Connecting…", "Cancel"),
        (connected("alpha"), "Connected", "Connected", "Disconnect"),
        (state("connecting", json!({"resuming": true})), "Reconnecting…", "Reconnecting…", "Disconnect"),
    ];
    for (state, row, title, button) in table {
        helper.emit(state);
        let s = shell.next();
        let tone = if row == "Connected" { Tone::Connected } else { Tone::Busy };
        assert_eq!((status(&s, "alpha"), face(&s)), (Some((row, tone)), (title, tone, vec![button])));
        assert!(!header(&s).subtitle.is_empty(), "{row}");
    }
}

#[test]
fn a_session_the_helper_keeps_after_a_failed_disconnect_stays_on_screen_with_the_reason() {
    let dir = home(&[browser("alpha")]);
    let helper = FakeHelper::start(&dir.join("helper.sock"), connected("alpha"), |r| match r["cmd"].as_str() {
        Some("disconnect") => vec![refusal("Not now")],
        _ => vec![current_state()],
    });
    let shell = Shell::open_in(dir);
    shell.until_title("Connected");
    shell.press("Disconnect");
    shell.until_title("Disconnecting…");
    let s = shell.until_title("Connected");
    assert_eq!((header(&s).subtitle.as_str(), face(&s).2), ("Couldn’t disconnect: Not now", vec!["Disconnect"]));

    // O estado repetido de um canal que reabre não apaga o motivo; a lista mudada mostra a releitura dele.
    write(&shell.dir, &[browser("alpha"), browser("mike")]);
    helper.drop_connections();
    let s = shell.next();
    assert_eq!((s.profiles.len(), header(&s).subtitle.as_str()), (2, "Couldn’t disconnect: Not now"));
}

#[test]
fn a_session_that_ended_on_its_own_does_not_read_as_a_failed_login() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    helper.emit(json!({"state": "disconnected", "reason": "Tunnel dropped: no answer from the gateway", "cause": "tunnel-dropped"}));
    let s = shell.until_title("Not connected");
    assert_eq!((status(&s, "alpha"), header(&s).subtitle.as_str()), (None, "Tunnel dropped: no answer from the gateway"));
    assert_eq!(face(&s).2, ["Connect"]);
}

#[test]
fn a_reason_from_before_the_window_opened_belongs_to_no_profile() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], failed("Login failed: old"));
    shell.next();
    helper.wait_for("status");
    write(&shell.dir, &[browser("alpha"), browser("mike")]);
    shell.facade.reload();
    let s = shell.until("the list", |s| s.profiles.len() == 2);
    assert_eq!((status(&s, "alpha"), face(&s).0), (None, "Not connected"));
}

#[test]
fn a_state_from_before_the_connect_does_not_end_the_attempt() {
    let (shell, helper, answer) = with_slow_keychain(&["alpha"]);
    helper.wait_for("status");
    shell.press("Connect");
    shell.until_title("Connecting…");
    write(&shell.dir, &[VpnProfile { username: Some("j.doe".into()), ..profile("alpha") }, browser("mike")]);
    helper.emit(failed("Login failed: old"));
    let s = shell.until("the reread", |s| s.profiles.len() == 2);
    assert_eq!(face(&s), ("Connecting…", Tone::Busy, vec!["Cancel"]));
    answer.send(()).unwrap();
    helper.wait_for("connect");
}

/// Um Helper que aceita o `connect` sem o `connecting` chegar pelo canal, e passa a responder
/// `status` com `after`.
fn with_silent_connect(after: Value) -> (Shell, FakeHelper) {
    let dir = home(&[browser("alpha")]);
    let accepted = std::sync::atomic::AtomicBool::new(false);
    let helper = FakeHelper::start(&dir.join("helper.sock"), idle(), move |r| {
        if r["cmd"] == "connect" {
            accepted.store(true, std::sync::atomic::Ordering::Relaxed);
            return vec![response(json!({}))];
        }
        vec![response(if accepted.load(std::sync::atomic::Ordering::Relaxed) { after.clone() } else { idle() })]
    });
    let shell = Shell::open_in(dir);
    shell.next();
    helper.wait_for("status");
    shell.press("Connect");
    helper.wait_for("connect");
    shell.until_title("Connecting…");
    // Dá tempo de a fachada receber a resposta, que não muda nada na tela.
    std::thread::sleep(Duration::from_millis(200));
    (shell, helper)
}

#[test]
fn an_old_reason_that_arrives_after_the_connect_is_not_the_one_of_the_attempt() {
    let (shell, helper) = with_silent_connect(connecting("alpha"));
    let asked = helper.commands().len();
    helper.emit(failed("Login failed: old"));
    let deadline = Instant::now() + Duration::from_secs(5);
    while helper.commands().len() == asked {
        assert!(Instant::now() < deadline, "the facade did not ask for the status");
        std::thread::sleep(Duration::from_millis(20));
    }
    helper.emit(connected("alpha"));
    assert_eq!(header(&shell.next()).title, "Connected");
}

#[test]
fn an_attempt_that_ended_while_the_channel_was_down_shows_its_own_reason() {
    let (shell, helper) = with_silent_connect(failed("Login failed: new"));
    helper.emit(failed("Login failed: old"));
    let s = shell.next();
    assert_eq!((header(&s).title.as_str(), header(&s).subtitle.as_str()), ("Couldn’t connect", "Login failed: new"));
}

#[test]
fn the_late_answer_of_an_old_attempt_does_not_touch_the_new_one() {
    let dir = home(&[browser("alpha")]);
    let (release, held) = mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    let first = std::sync::atomic::AtomicBool::new(true);
    let helper = FakeHelper::start(&dir.join("helper.sock"), idle(), move |r| match r["cmd"].as_str() {
        Some("connect") if first.swap(false, std::sync::atomic::Ordering::Relaxed) => {
            let _ = held.lock().unwrap().recv();
            vec![refusal("the old attempt")]
        }
        _ => vec![response(idle())],
    });
    let shell = Shell::open_in(dir);
    shell.next();
    shell.press("Connect");
    helper.wait_for("connect");
    helper.emit(connecting("alpha"));
    helper.emit(failed("Login failed: x"));
    shell.until_title("Couldn’t connect");
    shell.press("Connect");
    shell.until_title("Connecting…");
    release.send(()).unwrap();
    wait_for_requests(&helper, "connect", 2);
    // A resposta velha já passou pela fachada, e nada mudou na tela até a Sessão subir.
    helper.emit(connected("alpha"));
    assert_eq!(header(&shell.next()).title, "Connected");
}
