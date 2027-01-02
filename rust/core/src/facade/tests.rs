mod commands;
mod editor;
mod log_buffer;
mod menu;
mod quit;
mod settings;
mod sharing;

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, FixedOffset};
use serde_json::{json, Value};
use vpnconnect_fake_helper::host::per_system;
use vpnconnect_fake_helper::{change_to, current_state, event, host, refusal, response, FakeHelper};

use super::snapshot::time_text_at;
use super::*;
use crate::models::{AuthType, Engine, LoginOption};

/// O que o observador recebe, cada coisa no seu canal.
struct Observed {
    snapshots: Sender<Snapshot>,
    throughput: Sender<Throughput>,
    urls: Sender<String>,
    windows: Sender<()>,
    notices: Sender<(String, String)>,
    alerts: Sender<Alert>,
    logs: Sender<()>,
    quits: Sender<()>,
}

impl FacadeObserver for Observed {
    fn on_snapshot(&self, snapshot: Snapshot) {
        let _ = self.snapshots.send(snapshot);
    }

    fn on_throughput(&self, throughput: Throughput) {
        let _ = self.throughput.send(throughput);
    }

    fn on_open_url(&self, url: String) {
        let _ = self.urls.send(url);
    }

    fn on_show_window(&self) {
        let _ = self.windows.send(());
    }

    fn on_notify(&self, title: String, body: String) {
        let _ = self.notices.send((title, body));
    }

    fn on_alert(&self, alert: Alert) {
        let _ = self.alerts.send(alert);
    }

    fn on_log_changed(&self) {
        let _ = self.logs.send(());
    }

    fn on_ready_to_quit(&self) {
        let _ = self.quits.send(());
    }
}

/// A fachada sobre um diretório próprio: Profiles, settings, Keychain em arquivo e socket do Helper.
struct Shell {
    dir: PathBuf,
    facade: Arc<Facade>,
    snapshots: Receiver<Snapshot>,
    throughput: Receiver<Throughput>,
    urls: Receiver<String>,
    windows: Receiver<()>,
    notices: Receiver<(String, String)>,
    alerts: Receiver<Alert>,
    /// Os avisos de que o log mudou.
    logs: Receiver<()>,
    /// Os avisos de que o app já pode sair.
    quits: Receiver<()>,
    /// Os prazos pedidos ao relógio, que só vencem quando o teste manda.
    timers: Receiver<(Duration, Expire)>,
    /// A hora e o fuso do Mac, que o teste escolhe.
    now: Arc<Mutex<DateTime<FixedOffset>>>,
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
        let keychain = file_keychain(&dir);
        Self::open_with_keychain(dir, keychain)
    }

    fn open_with_passwords(dir: PathBuf, password: impl Fn(&str) -> Result<Option<String>, String> + Send + 'static) -> Self {
        let keychain = Keychain { get: Box::new(password), ..file_keychain(&dir) };
        Self::open_with_keychain(dir, keychain)
    }

    fn open_with_keychain(dir: PathBuf, keychain: Keychain) -> Self {
        Self::open_with(dir, keychain, unanswered_installer())
    }

    fn open_with(dir: PathBuf, keychain: Keychain, installer: Installer) -> Self {
        Self::open_patient(dir, keychain, installer, Box::new(|wait| wait))
    }

    /// `patience` diz quanto o canal de eventos espera de fato em cada espera entre tentativas.
    fn open_patient(dir: PathBuf, keychain: Keychain, installer: Installer, patience: Patience) -> Self {
        let (tx, snapshots) = mpsc::channel();
        let (samples, throughput) = mpsc::channel();
        let (opens, urls) = mpsc::channel();
        let (deadlines, timers) = mpsc::channel();
        let (raises, windows) = mpsc::channel();
        let (notifies, notices) = mpsc::channel();
        let (warns, alerts) = mpsc::channel();
        let (logged, logs) = mpsc::channel();
        let (leave, quits) = mpsc::channel();
        let now = Arc::new(Mutex::new(local("14:32")));
        let clock = now.clone();
        let home = Home {
            profiles: Ok(ProfileStore::with_path(dir.join("profiles.json"))),
            settings: Ok(SettingsStore::with_path(dir.join("settings.json"))),
            keychain,
            installer,
            socket: dir.join("helper.sock"),
            patience,
            after: Box::new(move |wait, expire| {
                let _ = deadlines.send((wait, expire));
            }),
            clock: Box::new(move || *clock.lock().unwrap()),
        };
        let facade = Facade::start(home, Box::new(Observed { snapshots: tx, throughput: samples, urls: opens, windows: raises, notices: notifies, alerts: warns, logs: logged, quits: leave }));
        Self { dir, facade, snapshots, throughput, urls, windows, notices, alerts, logs, quits, timers, now, shown: RefCell::default() }
    }

    fn set_time(&self, time: &str) {
        *self.now.lock().unwrap() = local(time);
    }

    fn next(&self) -> Snapshot {
        let snapshot = self.snapshots.recv_timeout(Duration::from_secs(5)).expect("no snapshot");
        *self.shown.borrow_mut() = Some(snapshot.clone());
        snapshot
    }

    /// Como [`Self::until`], e vale o que a janela já mostra: o canal de eventos e a checagem do Helper não
    /// têm ordem entre si.
    fn reached(&self, what: &str, done: impl Fn(&Snapshot) -> bool) -> Snapshot {
        let shown = self.shown.borrow().clone().filter(&done);
        shown.unwrap_or_else(|| self.until(what, done))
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

    /// Espera a fachada tratar o que o canal de eventos já recebeu: uma linha de log mandada depois.
    fn caught_up(&self, helper: &FakeHelper) {
        helper.broadcast(event(json!({"event": "log", "line": "caught up"})));
        self.log_changed();
        // Só quem leu o log é avisado de novo.
        self.facade.log_since(0);
    }

    /// Espera o título do painel.
    fn until_title(&self, title: &str) -> Snapshot {
        self.until(title, |s| header(s).title == title)
    }

    /// A próxima leitura da banda.
    fn reading(&self) -> Throughput {
        self.throughput.recv_timeout(Duration::from_secs(5)).expect("no throughput")
    }

    /// O próximo aviso de que o log mudou.
    fn log_changed(&self) {
        self.logs.recv_timeout(Duration::from_secs(5)).expect("the log did not change")
    }

    /// O próximo endereço que a casca manda abrir.
    fn opened(&self) -> String {
        self.urls.recv_timeout(Duration::from_secs(5)).expect("nothing to open")
    }

    /// Nenhum endereço foi mandado abrir até o último snapshot lido: o efeito sai antes dele.
    fn assert_nothing_opened(&self) {
        assert_eq!(self.urls.try_recv().ok(), None);
    }

    /// Os títulos das notificações mandadas até o último snapshot lido: o efeito sai antes dele.
    fn notified(&self) -> Vec<String> {
        self.notices.try_iter().map(|(title, _)| title).collect()
    }

    /// O próximo prazo pedido ao relógio. Ele pode vir sem snapshot: depois da senha lida, o painel não muda.
    fn timer(&self) -> (Duration, Expire) {
        self.timers.recv_timeout(Duration::from_secs(5)).expect("no timer was asked for")
    }

    fn assert_no_timer(&self) {
        assert!(self.timers.try_recv().is_err(), "a timer was asked for");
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

#[test]
fn a_released_facade_stops_even_with_the_helper_up() {
    let dir = home(&[]);
    let (tx, rx) = mpsc::channel();
    let _helper = FakeHelper::with_state(&dir.join("helper.sock"), json!({"state": "disconnected"}));
    let shell = Shell::open_with_passwords(dir, move |_| {
        // O Keychain é da thread dele: some quando ela termina.
        let _ = &tx;
        Ok::<_, String>(None)
    });
    shell.next();
    drop(shell);
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Err::<(), _>(RecvTimeoutError::Disconnected));
}

/// A checagem do Helper que nunca volta: nos testes que não são dele, o estado fica desconhecido e não
/// entra um snapshot a mais.
fn unanswered_installer() -> Installer {
    Installer {
        status: Box::new(|| loop {
            std::thread::park()
        }),
        install: Box::new(|| panic!("nothing should install")),
        uninstall: Box::new(|| panic!("nothing should uninstall")),
    }
}

/// Cada senha num arquivo `vpn-<id>` do diretório, e cada chave ao lado, com o nome do item.
fn file_keychain(dir: &Path) -> Keychain {
    let file = |dir: &Path| {
        let dir = dir.to_path_buf();
        move |id: &str| dir.join(format!("vpn-{id}"))
    };
    let (get, get_key, set, delete) = (file(dir), file(dir), file(dir), file(dir));
    Keychain {
        get: Box::new(move |id| Ok(std::fs::read_to_string(get(id)).ok())),
        get_key: Box::new(move |id, item| Ok(std::fs::read(get_key(id).with_file_name(item.account(id))).ok())),
        set: Box::new(move |id, item, secret| std::fs::write(set(id).with_file_name(item.account(id)), secret).map_err(|e| e.to_string())),
        delete: Box::new(move |id, item| {
            let _ = std::fs::remove_file(delete(id).with_file_name(item.account(id)));
            Ok(())
        }),
    }
}

/// Um horário do dia num fuso fixo, diferente do da máquina de quem testa ou do CI.
fn local(time: &str) -> DateTime<FixedOffset> {
    DateTime::parse_from_rfc3339(&format!("2026-03-04T{time}:00+05:45")).unwrap()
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

/// Grava a lista como a CLI o faria, por fora da fachada: de uma vez, porque ela pode estar lendo o arquivo agora.
fn write(dir: &Path, profiles: &[VpnProfile]) {
    write_atomic(&dir.join("profiles.json"), &serde_json::to_string(profiles).unwrap()).unwrap();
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
            button: Some(PanelButton { prominent: true, ..s.new_profile.clone() }),
        }
    );
    assert_eq!((s.new_profile.label.as_str(), s.new_profile.command, s.edit.enabled), ("New Profile", Command::NewProfile, false));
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
    let Panel::Message { title, text, button } = shell.next().panel else { panic!("a Profile in the panel") };
    assert_eq!((title.as_str(), button), ("Couldn’t read your Profiles", None));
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
    // O snapshot não carrega a duração, para não mudar a cada segundo: quem a diz é o `time_text`.
    assert_eq!(header(&s).subtitle, format!("Since {}", since.format("%H:%M")));
    let live = time_text(header(&s).subtitle_time.unwrap());
    assert!(live.starts_with(&format!("{} · 00:00:", header(&s).subtitle)), "{live}");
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

/// Os dados da Sessão no painel, se ele mostra alguma.
fn session(s: &Snapshot) -> Option<&SessionPanel> {
    let Panel::Profile { session, .. } = &s.panel else { panic!("no Profile in the panel") };
    session.as_ref()
}

/// Os campos da Sessão como (rótulo, valor).
fn session_fields(s: &Snapshot) -> Vec<(&str, &str)> {
    let section = &session(s).expect("no session in the panel").section;
    section.fields.iter().map(|f| (f.label.as_str(), f.value.as_str())).collect()
}

#[test]
fn the_panel_shows_what_the_session_of_the_selected_profile_is_doing() {
    // Meio do minuto: o que falta não muda enquanto o teste roda.
    let expires = chrono::Local::now() + chrono::Duration::hours(6) + chrono::Duration::seconds(18 * 60 + 30);
    let since = chrono::Local::now();
    let mut state = connected("alpha");
    state["since"] = json!(since.to_rfc3339());
    state["expires_at"] = json!(expires.to_rfc3339());
    state["dns_servers"] = json!(["10.0.0.53", "10.0.0.54"]);
    state["dns_suffixes"] = json!(["corp.example", "lab.example"]);
    let (shell, _helper) = Shell::with_helper(&[browser("alpha")], state);
    let s = shell.until_title("Connected");
    let panel = session(&s).unwrap();
    assert_eq!((panel.section.title.as_str(), &panel.notice), ("Session", &None));
    let day = if expires.date_naive() == since.date_naive() { "%H:%M" } else { "%b %-d, %H:%M" };
    let expiry = format!("{} (in 6 h 18 min)", expires.format(day));
    assert_eq!(
        session_fields(&s),
        [
            ("IP address", "10.0.0.2"),
            ("Connected since", since.format("Today, %H:%M").to_string().as_str()),
            ("Session expires", expiry.as_str()),
            ("DNS servers", "10.0.0.53, 10.0.0.54"),
            ("DNS domains", "corp.example, lab.example"),
            ("Traffic", "Only the VPN networks"),
        ]
    );
    // O que envelhece leva o instante, para a casca pedir o texto de novo.
    let aged: Vec<_> = panel.section.fields.iter().filter_map(|f| f.time.map(time_text)).collect();
    assert_eq!(aged, [since.format("Today, %H:%M").to_string(), expiry.clone()]);
    let live = header(&s).subtitle_time.map(time_text).unwrap();
    assert!(live.starts_with(&format!("{} · ", header(&s).subtitle)), "{live}");
}

/// A Sessão continua: o começo e a duração ficam, e a recusa vai abaixo deles.
#[test]
fn a_refused_disconnect_keeps_the_duration_of_the_session() {
    let (shell, _helper) = with_refusing_helper(&[browser("alpha")], "alpha");
    shell.until_title("Connected");
    shell.press("Disconnect");
    let s = shell.until("the refusal", |s| s.menu.state == "Couldn’t disconnect alpha");
    let h = header(&s);
    assert_eq!((h.title.as_str(), h.error.as_deref()), ("Connected", Some("Couldn’t disconnect: Not now")));
    let live = time_text(h.subtitle_time.expect("no duration"));
    assert!(live.starts_with(&format!("{} · ", h.subtitle)), "{live}");
}

/// Um agora sem fração de segundo, para as contas darem exato.
fn whole_second() -> chrono::DateTime<chrono::Local> {
    chrono::DateTime::from_timestamp(chrono::Utc::now().timestamp(), 0).expect("now").with_timezone(&chrono::Local)
}

#[test]
fn the_time_of_the_session_counts_its_duration_and_never_goes_below_zero() {
    let now = whole_second();
    let duration = |ago: i64| time_text_at(TimeText::Since { at: now.timestamp() - ago }, now).rsplit_once(" · ").unwrap().1.to_string();
    assert_eq!(duration(3723), "01:02:03");
    assert_eq!(duration(100 * 3600), "100:00:00");
    // O relógio do Mac atrasado depois de a Sessão começar.
    assert_eq!(duration(-3600), "00:00:00");
}

#[test]
fn a_session_without_expiry_or_dns_says_so() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    let s = shell.until_title("Connected");
    let fields = session_fields(&s);
    assert_eq!(fields[2], ("Session expires", "Not reported by the gateway"));
    assert_eq!(fields[3..5], [("DNS servers", "None"), ("DNS domains", "None")]);
    // O Helper anuncia os sufixos mesmo sem servidor que os resolva: eles não valem.
    let mut state = connected("alpha");
    state["ip"] = json!("10.0.0.3");
    state["dns_suffixes"] = json!(["corp.example"]);
    helper.emit(state);
    let s = shell.until("the new IP", |s| session_fields(s)[0].1 == "10.0.0.3");
    assert_eq!(session_fields(&s)[4], ("DNS domains", "None"));
    // Sem sufixos, o DNS da VPN resolve todos os nomes.
    let mut state = connected("alpha");
    state["dns_servers"] = json!(["10.0.0.53"]);
    helper.emit(state);
    let s = shell.until("the new DNS", |s| session_fields(s)[3].1 == "10.0.0.53");
    assert_eq!(session_fields(&s)[4], ("DNS domains", "All names"));
}

#[test]
fn a_full_tunnel_session_is_announced_in_the_panel() {
    let mut state = connected("alpha");
    state["full_tunnel"] = json!(true);
    state["dns_servers"] = json!(["10.0.0.53"]);
    let (shell, _helper) = Shell::with_helper(&[browser("alpha")], state);
    let s = shell.until_title("Connected");
    assert_eq!(
        session(&s).unwrap().notice,
        Some(Notice {
            title: per_system(
                "Full tunnel: all of this Mac's traffic goes through the VPN",
                "Full tunnel: all of this PC's traffic goes through the VPN",
            )
            .into(),
            text: "The organization behind the VPN can see all of it.".into(),
            button: PanelButton {
                prominent: false,
                label: "Choose Networks…".into(),
                enabled: true,
                command: Command::EditProfile { profile_id: "alpha".into(), focus_networks: true },
            },
        })
    );
    let fields = session_fields(&s);
    assert_eq!(fields[4..], [("DNS domains", "All names (full tunnel)"), ("Traffic", "All traffic (full tunnel)")]);
}

#[test]
fn connect_is_the_main_button_wherever_it_shows() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    let s = shell.next();
    for connect in [&header(&s).buttons[0], &s.commands.connect, &s.profiles[0].menu.session] {
        assert_eq!((connect.label.as_str(), connect.prominent), ("Connect", true));
    }
    // No ar, o botão é o Disconnect, que não é o principal.
    helper.wait_for("status");
    helper.emit(connected("alpha"));
    let s = shell.until_title("Connected");
    assert_eq!(header(&s).buttons.iter().map(|b| (b.label.as_str(), b.prominent)).collect::<Vec<_>>(), [("Disconnect", false)]);
}

#[test]
fn nothing_of_the_session_shows_on_another_profile_or_while_it_is_not_up() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("alpha"));
    assert!(session(&shell.until_title("Connected")).is_some());
    let s = select(&shell, "mike");
    assert_eq!((session(&s), header(&s).subtitle_time), (None, None));
    assert!(session(&select(&shell, "alpha")).is_some());

    helper.emit(resuming("alpha"));
    shell.until_title("Reconnecting…");
    assert_eq!(session(&select(&shell, "mike")), None);
    assert!(session(&select(&shell, "alpha")).is_some());
    // Na volta valem o IP e a expiração novos.
    let mut back = connected("alpha");
    back["ip"] = json!("10.9.9.9");
    helper.emit(back);
    assert_eq!(session_fields(&shell.until_title("Connected"))[0], ("IP address", "10.9.9.9"));
    shell.press("Disconnect");
    assert_eq!(session(&shell.until_title("Disconnecting…")), None);
}

#[test]
fn while_it_reconnects_the_panel_keeps_the_session_and_says_when_it_dropped() {
    let mut up = connected("alpha");
    up["dns_servers"] = json!(["10.0.0.53"]);
    up["dns_suffixes"] = json!(["corp.example"]);
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], up);
    let s = shell.until_title("Connected");
    let before = session(&s).unwrap().section.clone();

    shell.set_time("14:40");
    helper.emit(resuming("alpha"));
    let s = shell.until_title("Reconnecting…");
    let dropped = "The tunnel dropped at 14:40. Trying to reconnect to alpha.example.";
    assert_eq!((header(&s).subtitle.as_str(), header(&s).subtitle_time, face(&s).2), (dropped, None, vec!["Disconnect"]));
    // O que a Sessão tinha; o DNS e o tráfego, desfeitos no intervalo, dizem que não valem.
    let during = session(&s).unwrap().section.clone();
    assert_eq!(during.fields[..3], before.fields[..3]);
    let unused = "Not in use while reconnecting";
    assert_eq!(session_fields(&s)[3..5], [("DNS servers", unused), ("DNS domains", unused)]);

    // A hora é a da queda: o canal reaberto repete o estado mais tarde.
    shell.set_time("14:44");
    write(&shell.dir, &[browser("alpha"), browser("mike"), browser("zulu")]);
    helper.drop_connections();
    let s = shell.until("the reread", |s| s.profiles.len() == 3);
    assert_eq!((header(&s).subtitle.as_str(), &session(&s).unwrap().section), (dropped, &during));

    // A Sessão de outro Profile, que o canal só mostrou já reconectando, não herda nada.
    select(&shell, "mike");
    helper.emit(resuming("mike"));
    let s = shell.until_title("Reconnecting…");
    assert_eq!((header(&s).subtitle.as_str(), session(&s)), ("Trying to reconnect to mike.example.", None));
}

/// O Helper não diz por que reconecta: passada a expiração prevista, foi ela.
#[test]
fn a_reconnection_after_the_expiry_does_not_call_it_a_dropped_tunnel() {
    for (expires, what) in [("14:10", "The session expired at 14:10"), ("18:00", "The tunnel dropped at 14:32")] {
        let mut up = connected("alpha");
        up["expires_at"] = json!(local(expires).to_rfc3339());
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], up);
        shell.until_title("Connected");
        helper.emit(resuming("alpha"));
        let s = shell.until_title("Reconnecting…");
        assert_eq!(header(&s).subtitle, format!("{what}. Trying to reconnect to alpha.example."));
    }
}

/// O painel não pode dizer que expirou enquanto reconecta e, no fim, que o túnel caiu.
#[test]
fn a_reconnection_after_the_expiry_ends_with_the_word_and_the_time_it_showed() {
    let reason = "Could not reconnect: Could not reach the gateway";
    for cause in [Some("tunnel-dropped"), Some("expired"), None] {
        let mut up = connected("alpha");
        up["expires_at"] = json!(local("14:10").to_rfc3339());
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], up);
        shell.until_title("Connected");
        helper.emit(resuming("alpha"));
        let s = shell.until_title("Reconnecting…");
        assert!(header(&s).subtitle.starts_with("The session expired at 14:10."), "{}", header(&s).subtitle);

        shell.set_time("14:38");
        let mut end = json!({"state": "disconnected", "reason": reason});
        if let Some(cause) = cause {
            end["cause"] = json!(cause);
        }
        helper.emit(end);
        let s = shell.until_title("Not connected");
        assert_eq!(status(&s, "alpha"), Some(("Session expired · 14:10", Tone::Off)), "{cause:?}");
        assert_eq!(header(&s).subtitle, format!("The session expired at 14:10.\n{reason}"), "{cause:?}");
    }
}

/// O Helper desfaz rotas e DNS no intervalo (ADR 0007): o tráfego sai pela rede local.
#[test]
fn a_reconnecting_session_does_not_claim_that_traffic_goes_through_the_vpn() {
    for (up, traffic) in [(full_tunnel("alpha"), "All traffic (full tunnel)"), (connected("alpha"), "Only the VPN networks")] {
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], up);
        let s = shell.until_title("Connected");
        assert_eq!(session_fields(&s)[5], ("Traffic", traffic));

        helper.emit(resuming("alpha"));
        let s = shell.until_title("Reconnecting…");
        assert_eq!(session(&s).unwrap().notice, None);
        assert_eq!(session_fields(&s)[5], ("Traffic", "Not through the VPN while reconnecting"));
    }
}

#[test]
fn a_window_opened_during_a_reconnection_has_no_session_data_to_show() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], resuming("alpha"));
    let s = shell.until_title("Reconnecting…");
    assert_eq!((header(&s).subtitle.as_str(), session(&s), face(&s).2), ("Trying to reconnect to alpha.example.", None, vec!["Disconnect"]));
    // Na volta vale o que o Helper conta.
    helper.emit(connected("alpha"));
    assert!(session(&shell.until_title("Connected")).is_some());
}

#[test]
fn the_time_texts_follow_the_clock() {
    let now = whole_second();
    let left = |secs: i64| {
        let text = time_text_at(TimeText::Expires { at: now.timestamp() + secs }, now);
        text.split_once(" (").unwrap().1.trim_end_matches(')').to_string()
    };
    assert_eq!(left(20 * 3600), "in 20 h");
    assert_eq!(left(50 * 3600), "in 2 d 2 h");
    assert_eq!(left(18 * 60), "in 18 min");
    assert_eq!(left(30), "in less than 1 min");
    assert_eq!(left(-5), "now");

    let old = now - chrono::Duration::days(3);
    let text = |time| time_text_at(time, now);
    assert_eq!(text(TimeText::ConnectedSince { at: old.timestamp() }), old.format("%b %-d, %Y, %H:%M").to_string());
    assert_eq!(text(TimeText::Since { at: old.timestamp() }), format!("Since {} · 72:00:00", old.format("%b %-d, %H:%M")));
    assert_eq!(text(TimeText::Since { at: now.timestamp() }), format!("Since {} · 00:00:00", now.format("%H:%M")));
}

fn bandwidth(rx: u64, tx: u64) -> Value {
    json!({"v": 2, "type": "event", "event": "bandwidth", "rx_bytes": rx, "tx_bytes": tx})
}

/// Os valores correntes: velocidades e totais.
fn speeds(t: &Throughput) -> (&str, &str, &str) {
    (&t.down, &t.up, &t.totals)
}

#[test]
fn samples_arrive_apart_from_the_snapshot_and_the_first_has_no_speed() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    let empty = shell.reading();
    assert_eq!((empty.title.as_str(), empty.down_label.as_str(), empty.up_label.as_str()), ("Throughput", "Down", "Up"));
    assert_eq!(speeds(&empty), ("—", "—", "Waiting for the first reading…"));
    assert_eq!((empty.down_line.len(), empty.up_line.len()), (0, 0));
    shell.until_title("Connected");

    helper.broadcast(bandwidth(5 * 1024 * 1024, 2048));
    let first = shell.reading();
    assert_eq!(speeds(&first), ("0 B/s", "0 B/s", "5.0 MB received · 2.0 KB sent"));
    assert_eq!((first.down_line.len(), first.up_line.len()), (1, 1));
    assert_eq!(first.spoken_label, "Download and upload speed over the last minute. Down 0 B/s, up 0 B/s, peak 1.0 KB/s.");

    helper.broadcast(bandwidth(9 * 1024 * 1024, 2048));
    let second = shell.reading();
    assert_ne!(second.down, "0 B/s");
    assert_eq!((second.up.as_str(), second.down_line.len()), ("0 B/s", 2));
    // A amostra não gera snapshot: o próximo é o da ação.
    shell.facade.reload();
    assert_eq!(shell.next(), shell.shown.borrow().clone().unwrap());
    assert!(shell.snapshots.try_recv().is_err());
}

#[test]
fn a_new_state_starts_the_throughput_over() {
    let current = connected("alpha");
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], current.clone());
    shell.reading();
    shell.until_title("Connected");
    helper.broadcast(bandwidth(1000, 1000));
    helper.broadcast(bandwidth(9000, 9000));
    assert_ne!(shell.reading().down_line.len(), 0);
    assert_eq!(shell.reading().down_line.len(), 2);

    // O estado repetido do canal é a mesma Sessão: o gráfico segue.
    helper.emit(current);
    helper.broadcast(bandwidth(9000, 9000));
    assert_eq!(shell.reading().down_line.len(), 3);

    // Outra Sessão: nada da anterior, nem como linha de base.
    helper.emit(connected("alpha"));
    assert_eq!(shell.reading().down, "—");
    helper.broadcast(bandwidth(100, 100));
    assert_eq!(speeds(&shell.reading()), ("0 B/s", "0 B/s", "100 B received · 100 B sent"));
}

#[test]
fn while_it_reconnects_the_speeds_are_zero_and_the_totals_stay_until_the_tunnel_is_back() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.reading();
    shell.until_title("Connected");
    helper.broadcast(bandwidth(1024, 1024));
    helper.broadcast(bandwidth(5 * 1024 * 1024, 2048));
    shell.reading();
    assert_ne!(shell.reading().down, "0 B/s");

    helper.emit(resuming("alpha"));
    let stopped = shell.reading();
    assert_eq!(speeds(&stopped), ("0 B/s", "0 B/s", "5.0 MB received · 2.0 KB sent"));
    assert_eq!((stopped.scale.as_str(), stopped.down_line.len(), stopped.up_line.len()), ("", 0, 0));
    assert_eq!(stopped.spoken_label, "Download and upload speed over the last minute. No traffic while reconnecting.");

    // Na volta tudo recomeça.
    helper.emit(connected("alpha"));
    assert_eq!(speeds(&shell.reading()), ("—", "—", "Waiting for the first reading…"));

    // Sem amostra nenhuma antes da queda, não há total a mostrar.
    helper.emit(resuming("alpha"));
    assert_eq!(speeds(&shell.reading()), ("0 B/s", "0 B/s", ""));
}

#[test]
fn a_late_sample_of_a_session_that_is_ending_is_ignored() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.reading();
    shell.until_title("Connected");
    helper.emit(resuming("alpha"));
    shell.until_title("Reconnecting…");
    helper.broadcast(bandwidth(1000, 1000));
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    // A reconexão para a banda e a volta a recomeça; a amostra do intervalo não entra.
    assert_eq!([shell.reading(), shell.reading()].map(|t| t.down), ["0 B/s", "—"]);
    shell.press("Disconnect");
    shell.until_title("Disconnecting…");
    helper.broadcast(bandwidth(2000, 2000));
    helper.emit(idle());
    shell.until_title("Not connected");
    helper.broadcast(bandwidth(3000, 3000));
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    helper.broadcast(bandwidth(7, 7));
    // Só a leitura da Sessão nova chega: as três de fora de uma Sessão no ar não viram evento.
    assert_eq!(shell.reading().totals, "7 B received · 7 B sent");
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

    // As senhas são lidas em ordem: quando o connect do mike chega, a vez do alpha já passou.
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
    // O `status` é o do canal de eventos: antes dele, o que o Helper manda não chega à fachada.
    wait_for_requests(&helper, "status", 1);
    for i in 0..200 {
        shell.facade.perform(Command::Connect { profile_id: "alpha".into() });
        // De nada a 1 ms, para o Cancel cair dos dois lados do envio.
        std::thread::sleep(Duration::from_micros(i % 20 * 50));
        shell.facade.perform(Command::Disconnect);
        shell.until_title("Connecting…");
        shell.until_title("Not connected");
        // O Connect seguinte só vem com o canal em dia, como o clique de uma pessoa: um estado do login anterior que
        // chegasse depois dele seria tomado como deste, um limite conhecido (ver o `shortcut` de `Session::advance`).
        shell.caught_up(&helper);
    }
    let sent: Vec<_> = helper.commands().into_iter().filter(|c| c != "status").collect();
    assert!(sent.chunks(2).all(|pair| pair == ["connect", "disconnect"]), "{sent:?}");
}

/// O canal de eventos e os pedidos ao Helper são conexões diferentes: o fim de um login pode ser respondido antes de
/// o canal entregar os estados dele, que atrasados não o trazem de volta.
#[test]
fn the_late_states_of_a_cancelled_login_do_not_bring_it_back() {
    let dir = home(&[browser("alpha")]);
    // O canal só recebe o que o teste manda; o `status` dos pedidos diz o estado de verdade.
    let real = Mutex::new(idle());
    let helper = FakeHelper::start(&dir.join("helper.sock"), idle(), move |r| {
        let mut real = real.lock().unwrap();
        match r["cmd"].as_str() {
            Some("connect") => {
                *real = connecting("alpha");
                vec![response(json!({}))]
            }
            Some("disconnect") => {
                *real = idle();
                vec![vpnconnect_fake_helper::state(idle()), response(json!({}))]
            }
            _ => vec![response(real.clone())],
        }
    });
    let shell = Shell::open_in(dir);
    shell.next();
    wait_for_requests(&helper, "status", 1);
    shell.facade.perform(Command::Connect { profile_id: "alpha".into() });
    wait_for_requests(&helper, "connect", 1);
    shell.facade.perform(Command::Disconnect);
    shell.until_title("Not connected");

    helper.emit_to_watcher(connecting("alpha"));
    helper.emit_to_watcher(idle());
    shell.caught_up(&helper);

    let titles: Vec<_> = shell.snapshots.try_iter().map(|s| header(&s).title.clone()).collect();
    assert!(titles.iter().all(|title| title == "Not connected"), "{titles:?}");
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
    let cases = [
        (connected("alpha"), "Not connected", Tone::Off, vec!["Show Log", "Connect"]),
        (connecting("alpha"), "Couldn’t connect", Tone::Failed, vec!["Show Log", "Connect"]),
    ];
    for (state, title, tone, buttons) in cases {
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], state);
        shell.until("the session", |s| status(s, "alpha").is_some());
        helper.vanish();
        let s = shell.next();
        assert_eq!((face(&s), header(&s).subtitle.as_str()), ((title, tone, buttons), "The Helper stopped responding, so the session ended."));

        // O Helper que volta não tem Sessão: o motivo fica, e dá para conectar.
        let helper = FakeHelper::with_state(&shell.dir.join("helper.sock"), idle());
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
    assert_eq!(face(&s), ("Couldn’t connect", Tone::Failed, vec!["Show Log", "Connect"]));
    // O Show Log é da casca, que abre a janela: devolvido à fachada, não muda nada.
    assert_eq!(header(&s).buttons[0].command, Command::ShowLog);
    shell.press("Show Log");
    assert_eq!(shell.next(), s);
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
    for (profile, reason) in [(profile("alpha"), no_user), (user, no_password)] {
        let (shell, helper) = Shell::with_helper(&[profile], idle());
        shell.next();
        shell.press("Connect");
        let s = shell.until_title("Couldn’t connect");
        assert_eq!((header(&s).subtitle.as_str(), face(&s).2), (reason, vec!["Show Log", "Connect"]));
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

/// Os requests que mudam a Sessão, na ordem em que chegaram.
fn asked(helper: &FakeHelper) -> Vec<String> {
    helper.commands().into_iter().filter(|c| c != "status").collect()
}

/// Seleciona o Profile e espera a janela mostrá-lo.
fn select(shell: &Shell, id: &str) -> Snapshot {
    shell.facade.select_profile(id.into());
    shell.until(id, |s| s.title == id)
}

#[test]
fn connect_on_another_profile_ends_the_session_and_only_then_connects() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("alpha"));
    shell.until_title("Connected");
    let s = select(&shell, "mike");
    assert_eq!((face(&s), status(&s, "mike")), (("Not connected", Tone::Off, vec!["Connect"]), None));
    assert_eq!(header(&s).subtitle, "alpha is connected. Connecting here disconnects it first.");

    shell.press("Connect");
    let s = shell.until("the disconnect", |s| status(s, "alpha") == Some(("Disconnecting…", Tone::Busy)));
    assert_eq!(status(&s, "mike"), Some(("Connecting…", Tone::Busy)));
    assert_eq!(face(&s), ("Connecting…", Tone::Busy, vec!["Cancel"]));
    assert_eq!(header(&s).subtitle, "Waiting for alpha to disconnect.");
    helper.wait_for("disconnect");
    // Repetir o pedido, ou pedi-lo no dono da Sessão, não muda nada.
    shell.facade.perform(Command::Connect { profile_id: "mike".into() });
    shell.facade.perform(Command::Connect { profile_id: "alpha".into() });
    assert_eq!([shell.next(), shell.next()], [s.clone(), s]);
    assert_eq!(asked(&helper), ["disconnect"]);

    helper.emit(idle());
    let s = shell.until("the connect", |s| status(s, "alpha").is_none());
    assert_eq!(status(&s, "mike"), Some(("Connecting…", Tone::Busy)));
    helper.wait_for("connect");
    helper.emit(connected("mike"));
    let s = shell.until_title("Connected");
    assert_eq!((status(&s, "alpha"), status(&s, "mike")), (None, Some(("Connected", Tone::Connected))));
    assert_eq!((asked(&helper), connects(&helper)), (vec!["disconnect".to_string(), "connect".into()], vec!["mike".to_string()]));
}

#[test]
fn the_panel_says_what_connect_will_do_with_the_session_of_another_profile() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], idle());
    shell.next();
    helper.wait_for("status");
    select(&shell, "mike");
    let cancels = "alpha is connecting. Connecting here cancels it first.";
    let table = [
        (connecting("alpha"), cancels),
        (json!({"state": "waiting-saml", "profile_id": "alpha", "url": "https://alpha.example/saml"}), cancels),
        (json!({"state": "waiting-push", "profile_id": "alpha"}), cancels),
        (json!({"state": "waiting-otp", "profile_id": "alpha", "prompt": "Code?"}), cancels),
        (connected("alpha"), "alpha is connected. Connecting here disconnects it first."),
        (resuming("alpha"), "alpha is reconnecting. Connecting here disconnects it first."),
    ];
    for (state, warning) in table {
        let row = state["state"].clone();
        let resuming = state["resuming"] == true;
        helper.emit(state);
        // Os logins têm o mesmo aviso: só a linha do dono muda.
        let s = shell.next();
        assert_eq!((header(&s).subtitle.as_str(), face(&s)), (warning, ("Not connected", Tone::Off, vec!["Connect"])), "{row} {resuming}");
        assert_eq!(status(&s, "mike"), None);
    }
}

#[test]
fn connect_on_another_profile_cancels_the_login_in_course_first() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connecting("alpha"));
    shell.until("the login", |s| status(s, "alpha").is_some());
    select(&shell, "mike");
    shell.press("Connect");
    helper.wait_for("disconnect");
    assert_eq!(asked(&helper), ["disconnect"]);
    helper.emit(idle());
    helper.wait_for("connect");
    assert_eq!((asked(&helper), connects(&helper)), (vec!["disconnect".to_string(), "connect".into()], vec!["mike".to_string()]));
    shell.until("the new login", |s| status(s, "alpha").is_none() && status(s, "mike").is_some());
}

#[test]
fn a_reconnection_ends_by_disconnect_or_by_connect_on_another_profile() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("alpha"));
    shell.until_title("Connected");
    helper.emit(resuming("alpha"));
    let s = shell.until_title("Reconnecting…");
    assert_eq!((s.menu.disconnect.enabled, s.commands.disconnect.enabled, s.menu.profiles[0].checked), (true, true, true));
    // Conectar o que já reconecta não pede nada.
    shell.facade.perform(Command::Connect { profile_id: "alpha".into() });
    shell.next();
    assert!(asked(&helper).is_empty(), "{:?}", asked(&helper));
    shell.press("Disconnect");
    helper.wait_for("disconnect");
    helper.emit(idle());
    // O fim pedido não deixa motivo na linha.
    let s = shell.until_title("Not connected");
    assert_eq!((status(&s, "alpha"), session(&s), header(&s).subtitle.as_str()), (None, None, "Ready to connect."));

    // A troca encerra a reconexão antes de conectar o outro.
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    helper.emit(resuming("alpha"));
    shell.until_title("Reconnecting…");
    select(&shell, "mike");
    shell.press("Connect");
    wait_for_requests(&helper, "disconnect", 2);
    assert_eq!(connects(&helper), [""; 0]);
    helper.emit(idle());
    helper.wait_for("connect");
    assert_eq!(connects(&helper), ["mike"]);
}

/// Um Helper com a Sessão em alpha que recusa o `disconnect`.
fn with_refusing_helper(profiles: &[VpnProfile], session: &str) -> (Shell, FakeHelper) {
    let dir = home(profiles);
    let helper = FakeHelper::start(&dir.join("helper.sock"), connected(session), |r| match r["cmd"].as_str() {
        Some("disconnect") => vec![refusal("Not now")],
        _ => vec![current_state()],
    });
    (Shell::open_in(dir), helper)
}

#[test]
fn a_refused_disconnect_stops_the_switch_and_shows_the_reason_where_connect_was_pressed() {
    let (shell, helper) = with_refusing_helper(&[browser("alpha"), browser("mike")], "alpha");
    shell.until_title("Connected");
    select(&shell, "mike");
    shell.press("Connect");
    let refused = "Couldn’t disconnect alpha: Not now\nalpha is connected. Connecting here disconnects it first.";
    let s = shell.until("the refusal", |s| header(s).subtitle == refused);
    assert_eq!(face(&s), ("Not connected", Tone::Off, vec!["Connect"]));
    assert_eq!((status(&s, "alpha"), status(&s, "mike")), (Some(("Connected", Tone::Connected)), None));
    assert_eq!(asked(&helper), ["disconnect"]);

    // O painel do dono não herda o motivo.
    let s = select(&shell, "alpha");
    assert!(header(&s).subtitle.starts_with("Since "), "{}", header(&s).subtitle);
    assert_eq!(face(&s).2, ["Disconnect"]);
}

#[test]
fn a_missing_password_never_costs_the_session() {
    let mike = VpnProfile { username: Some("j.doe".into()), ..profile("mike") };
    let (shell, helper) = with_refusing_helper(&[browser("alpha"), mike], "alpha");
    shell.until_title("Connected");
    select(&shell, "mike");
    shell.press("Connect");
    let s = shell.until_title("Couldn’t connect");
    assert_eq!(
        header(&s).subtitle,
        "No password stored for profile 'mike'. Edit the profile and set the password.\n\
         alpha is connected. Connecting here disconnects it first."
    );
    assert_eq!((status(&s, "alpha"), status(&s, "mike")), (Some(("Connected", Tone::Connected)), Some(("Couldn’t connect", Tone::Failed))));
    assert_eq!(face(&s).2, ["Show Log", "Connect"]);

    // O estado repetido ou mudado da Sessão não apaga a falha da outra tentativa.
    helper.emit(resuming("alpha"));
    let s = shell.next();
    assert_eq!(status(&s, "mike"), Some(("Couldn’t connect", Tone::Failed)));

    // Os pedidos saem em ordem: se o Connect do mike tivesse pedido o disconnect, seriam dois.
    select(&shell, "alpha");
    shell.press("Disconnect");
    shell.until("the refusal", |s| header(s).subtitle == "Couldn’t disconnect: Not now");
    assert_eq!(asked(&helper), ["disconnect"]);
}

#[test]
fn cancel_on_the_target_gives_up_on_it_while_the_session_ends() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("alpha"));
    shell.until_title("Connected");
    select(&shell, "mike");
    shell.press("Connect");
    helper.wait_for("disconnect");
    shell.until("the switch", |s| status(s, "alpha") == Some(("Disconnecting…", Tone::Busy)));
    shell.press("Cancel");
    let s = shell.next();
    assert_eq!(status(&s, "mike"), None);
    assert_eq!(header(&s).subtitle, "alpha is disconnecting. Connecting here waits for it.");
    assert_eq!(face(&s).2, ["Connect"]);
    helper.emit(idle());
    let s = shell.until("the end", |s| status(s, "alpha").is_none());
    assert_eq!((header(&s).subtitle.as_str(), status(&s, "mike")), ("Ready to connect.", None));
    assert_eq!(asked(&helper), ["disconnect"]);
}

#[test]
fn connect_on_a_third_profile_replaces_the_target_of_the_switch() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike"), browser("zulu")], connected("alpha"));
    shell.until_title("Connected");
    select(&shell, "mike");
    shell.press("Connect");
    helper.wait_for("disconnect");
    let s = select(&shell, "zulu");
    assert_eq!(header(&s).subtitle, "mike will connect after alpha disconnects. Connecting here replaces it.");
    shell.press("Connect");
    let s = shell.next();
    assert_eq!((status(&s, "mike"), status(&s, "zulu")), (None, Some(("Connecting…", Tone::Busy))));
    helper.emit(idle());
    helper.wait_for("connect");
    assert_eq!((asked(&helper), connects(&helper)), (vec!["disconnect".to_string(), "connect".into()], vec!["zulu".to_string()]));
}

#[test]
fn a_connect_pressed_while_the_session_ends_waits_for_the_end() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("alpha"));
    shell.until_title("Connected");
    shell.press("Disconnect");
    helper.wait_for("disconnect");
    select(&shell, "mike");
    shell.press("Connect");
    let s = shell.until_title("Connecting…");
    assert_eq!(header(&s).subtitle, "Waiting for alpha to disconnect.");
    helper.emit(idle());
    helper.wait_for("connect");
    assert_eq!((asked(&helper), connects(&helper)), (vec!["disconnect".to_string(), "connect".into()], vec!["mike".to_string()]));
}

/// Alpha conectado, e mike com uma senha que o Keychain só entrega a cada envio no canal devolvido.
fn switching_with_a_slow_keychain() -> (Shell, FakeHelper, Sender<()>) {
    let (shell, helper, answer) = with_slow_keychain(&["alpha", "mike"]);
    helper.wait_for("status");
    helper.emit(connected("alpha"));
    shell.until("the session", |s| status(s, "alpha").is_some());
    select(&shell, "mike");
    shell.press("Connect");
    let s = shell.until_title("Connecting…");
    assert_eq!(header(&s).subtitle, "alpha will be disconnected first.");
    assert_eq!((status(&s, "alpha"), status(&s, "mike")), (Some(("Connected", Tone::Connected)), Some(("Connecting…", Tone::Busy))));
    (shell, helper, answer)
}

#[test]
fn the_session_is_kept_while_the_keychain_waits_and_cancel_leaves_it_alone() {
    let (shell, helper, answer) = switching_with_a_slow_keychain();
    shell.press("Cancel");
    let s = shell.next();
    assert_eq!((status(&s, "alpha"), status(&s, "mike")), (Some(("Connected", Tone::Connected)), None));
    answer.send(()).unwrap();
    // Os pedidos saem em ordem: o disconnect do Disconnect abaixo é o único que pode ter saído.
    select(&shell, "alpha");
    shell.press("Disconnect");
    helper.wait_for("disconnect");
    helper.emit(idle());
    shell.until("the end", |s| status(s, "alpha").is_none());
    assert_eq!(asked(&helper), ["disconnect"]);
}

#[test]
fn disconnect_reaches_the_helper_while_the_keychain_of_the_target_waits() {
    let (shell, helper, answer) = switching_with_a_slow_keychain();
    select(&shell, "alpha");
    shell.press("Disconnect");
    let s = shell.until_title("Disconnecting…");
    assert_eq!(status(&s, "mike"), None);
    // O Keychain do mike segue sem resposta.
    helper.wait_for("disconnect");
    helper.emit(idle());
    shell.until("the end", |s| status(s, "alpha").is_none());
    assert_eq!(asked(&helper), ["disconnect"]);
    drop(answer);
}

#[test]
fn a_session_that_ends_on_its_own_during_a_switch_leaves_only_the_connect_to_do() {
    let (shell, helper, answer) = switching_with_a_slow_keychain();
    helper.emit(json!({"state": "disconnected", "reason": "Tunnel dropped: no answer from the gateway", "cause": "tunnel-dropped"}));
    let s = shell.until("the end", |s| status(s, "alpha") == Some(DROPPED));
    assert_eq!(header(&s).subtitle, "Signing in to mike.example");
    answer.send(()).unwrap();
    // O `connect` do mike é a próxima tentativa: o motivo do alpha sai.
    shell.until("the attempt", |s| status(s, "alpha").is_none());
    helper.wait_for("connect");
    assert_eq!((asked(&helper), connects(&helper)), (vec!["connect".to_string()], vec!["mike".to_string()]));
}

#[test]
fn a_session_started_by_the_cli_during_a_switch_drops_it() {
    let (shell, helper, answer) = switching_with_a_slow_keychain();
    helper.emit(idle());
    shell.until("the end", |s| status(s, "alpha").is_none());
    helper.emit(connected("alpha"));
    let s = shell.until("the new session", |s| status(s, "alpha").is_some());
    assert_eq!(status(&s, "mike"), None);
    answer.send(()).unwrap();
    select(&shell, "alpha");
    shell.press("Disconnect");
    helper.wait_for("disconnect");
    assert_eq!(asked(&helper), ["disconnect"]);
}

#[test]
fn a_connect_waiting_for_the_keychain_holds_no_request_to_the_helper() {
    let (shell, helper, answer) = with_slow_keychain(&["alpha", "mike"]);
    helper.wait_for("status");
    shell.press("Connect");
    shell.until_title("Connecting…");
    // A CLI conecta o mike, e o Disconnect dele sai com o Keychain do alpha ainda sem resposta.
    helper.emit(connected("mike"));
    shell.until("the other session", |s| status(s, "mike").is_some());
    select(&shell, "mike");
    shell.press("Disconnect");
    helper.wait_for("disconnect");
    drop(answer);
}

#[test]
fn a_login_that_never_reached_the_helper_is_cancelled_without_asking_it() {
    let (shell, helper, answer) = with_slow_keychain(&["alpha", "mike"]);
    shell.press("Connect");
    shell.until_title("Connecting…");
    let s = select(&shell, "mike");
    assert_eq!(header(&s).subtitle, "alpha is connecting. Connecting here cancels it first.");
    shell.press("Connect");
    let s = shell.next();
    assert_eq!((status(&s, "alpha"), status(&s, "mike")), (None, Some(("Connecting…", Tone::Busy))));
    answer.send(()).unwrap();
    answer.send(()).unwrap();
    helper.wait_for("connect");
    assert_eq!((asked(&helper), connects(&helper)), (vec!["connect".to_string()], vec!["mike".to_string()]));
}

/// Um Helper com a Sessão em alpha cujo `disconnect` espera um envio no canal devolvido e só então
/// informa o fim, só a quem o pediu: o canal de eventos fica por conta do teste.
fn with_private_end(profiles: &[VpnProfile]) -> (Shell, FakeHelper, Sender<()>) {
    let dir = home(profiles);
    let (release, held) = mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    let helper = FakeHelper::start(&dir.join("helper.sock"), connected("alpha"), move |r| match r["cmd"].as_str() {
        Some("disconnect") => {
            let _ = held.lock().unwrap().recv();
            vec![vpnconnect_fake_helper::state(idle()), response(json!({}))]
        }
        Some("connect") => vec![response(json!({}))],
        _ => vec![current_state()],
    });
    let shell = Shell::open_in(dir);
    shell.until_title("Connected");
    (shell, helper, release)
}

#[test]
fn the_end_on_the_event_channel_before_the_answer_does_not_stall_the_switch() {
    let (shell, helper, release) = with_private_end(&[browser("alpha"), browser("mike")]);
    select(&shell, "mike");
    shell.press("Connect");
    helper.wait_for("disconnect");
    // A lista mudada mostra que a fachada já passou pelo evento.
    write(&shell.dir, &[browser("alpha"), browser("mike"), browser("zulu")]);
    helper.emit_to_watcher(idle());
    let s = shell.until("the event", |s| s.profiles.len() == 3);
    assert_eq!(status(&s, "mike"), Some(("Connecting…", Tone::Busy)));
    assert_eq!(asked(&helper), ["disconnect"]);
    release.send(()).unwrap();
    helper.wait_for("connect");
    assert_eq!(connects(&helper), ["mike"]);
}

#[test]
fn what_the_event_channel_still_had_from_before_the_end_does_not_touch_the_new_login() {
    let (shell, helper, release) = with_private_end(&[browser("alpha"), browser("mike")]);
    select(&shell, "mike");
    shell.press("Connect");
    helper.wait_for("disconnect");
    release.send(()).unwrap();
    // O connect só sai depois da resposta: daqui em diante os eventos chegam atrasados.
    helper.wait_for("connect");
    shell.until("the end", |s| status(s, "alpha").is_none());
    helper.emit(connected("alpha"));
    helper.emit(idle());
    helper.emit(connected("mike"));
    shell.until("the session", |s| {
        assert_ne!(status(s, "alpha"), Some(("Connected", Tone::Connected)), "the old session came back");
        status(s, "mike") == Some(("Connected", Tone::Connected))
    });
    // Passado o fim, uma Sessão nova do mesmo Profile aparece.
    helper.emit(idle());
    helper.emit(connected("alpha"));
    shell.until("the next session", |s| status(s, "alpha") == Some(("Connected", Tone::Connected)));
}

/// O `disconnect` na fila atrás de um `connect` que o Helper ainda não respondeu: a Sessão acaba por
/// fora e outra começa antes de ele sair.
#[test]
fn a_disconnect_still_queued_never_ends_the_session_that_came_after() {
    for next in ["alpha", "mike"] {
        let dir = home(&[browser("alpha"), browser("mike")]);
        let (release, held) = mpsc::channel::<()>();
        let held = std::sync::Mutex::new(held);
        let helper = FakeHelper::start(&dir.join("helper.sock"), idle(), move |r| match r["cmd"].as_str() {
            Some("connect") => {
                let _ = held.lock().unwrap().recv();
                vec![response(json!({}))]
            }
            Some("disconnect") => vec![change_to(idle()), response(json!({}))],
            _ => vec![current_state()],
        });
        let shell = Shell::open_in(dir);
        shell.next();
        helper.wait_for("status");
        shell.press("Connect");
        helper.wait_for("connect");
        shell.until_title("Connecting…");
        shell.press("Cancel");
        shell.until_title("Disconnecting…");
        helper.emit(idle());
        shell.until_title("Not connected");
        helper.emit(connected(next));
        shell.until("the next session", |s| status(s, next) == Some(("Connected", Tone::Connected)));
        release.send(()).unwrap();
        // Um `disconnect` que saísse derrubaria a Sessão nova: espera, com prazo, o snapshot disso.
        let after = shell.snapshots.recv_timeout(Duration::from_millis(500));
        assert!(after.is_err(), "{next}: {after:#?}");
        assert_eq!(asked(&helper), ["connect"], "{next}");
    }
}

#[test]
fn a_disconnect_that_finds_the_session_of_another_profile_leaves_it_alone() {
    let dir = home(&[browser("alpha"), browser("mike")]);
    let (release, held) = mpsc::channel::<()>();
    let held = std::sync::Mutex::new(held);
    let hold = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let armed = hold.clone();
    let (answering, answered) = mpsc::channel();
    let helper = FakeHelper::start(&dir.join("helper.sock"), connected("alpha"), move |r| {
        if r["cmd"] == "status" {
            if armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                let _ = held.lock().unwrap().recv();
            }
            let _ = answering.send(());
        }
        vec![current_state()]
    });
    let shell = Shell::open_in(dir);
    shell.until_title("Connected");
    // O "Connected" sai do evento, antes de o `status` do canal ser respondido: armado agora, seria ele o retido.
    answered.recv_timeout(Duration::from_secs(5)).expect("the event channel did not ask for the status");
    hold.store(true, std::sync::atomic::Ordering::SeqCst);
    shell.press("Disconnect");
    wait_for_requests(&helper, "status", 2);
    helper.emit(connected("mike"));
    release.send(()).unwrap();
    shell.until("the other session", |s| status(s, "mike") == Some(("Connected", Tone::Connected)));
    assert!(!asked(&helper).contains(&"disconnect".to_string()), "{:?}", asked(&helper));
}

#[test]
fn a_session_reopened_before_the_channel_did_is_shown() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    // O Helper reinicia: o canal de eventos só reabre daqui a um segundo.
    helper.drop_connections();
    helper.emit(idle());
    shell.press("Disconnect");
    shell.until_title("Not connected");
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
}

/// Uma troca de alpha para mike em que o Helper fecha a conexão no meio do `disconnect`.
fn switching_with_a_dying_helper() -> (Shell, FakeHelper) {
    let dir = home(&[browser("alpha"), browser("mike")]);
    let helper = FakeHelper::start(&dir.join("helper.sock"), connected("alpha"), |r| match r["cmd"].as_str() {
        Some("disconnect") => vec![vpnconnect_fake_helper::hang_up()],
        _ => vec![current_state()],
    });
    let shell = Shell::open_in(dir);
    shell.until_title("Connected");
    select(&shell, "mike");
    shell.press("Connect");
    shell.until("the failure", |s| header(s).subtitle.starts_with("Couldn’t disconnect alpha: Helper closed the connection"));
    (shell, helper)
}

#[test]
fn the_reason_of_a_switch_goes_with_the_session_that_did_not_end() {
    let (shell, helper) = switching_with_a_dying_helper();
    write(&shell.dir, &[browser("alpha"), browser("mike"), browser("zulu")]);
    helper.emit(idle());
    helper.drop_connections();
    let s = shell.until("the new Helper", |s| s.profiles.len() == 3 && status(s, "alpha").is_none());
    assert_eq!(header(&s).subtitle, "Ready to connect.");
    assert_eq!(asked(&helper), ["disconnect"]);

    shell.press("Connect");
    helper.wait_for("connect");
    shell.until("the next attempt", |s| header(s).subtitle == "Signing in to mike.example");
}

#[test]
fn a_helper_that_dies_during_a_switch_ends_both() {
    let (shell, helper) = switching_with_a_dying_helper();
    helper.vanish();
    let s = shell.until("the Helper gone", |s| status(s, "alpha").is_none());
    assert_eq!((status(&s, "mike"), header(&s).subtitle.as_str()), (None, "Ready to connect."));
    let s = select(&shell, "alpha");
    assert_eq!(header(&s).subtitle, "The Helper stopped responding, so the session ended.");
    assert_eq!(asked(&helper), ["disconnect"]);
}

#[test]
fn a_disconnect_that_times_out_stops_the_switch() {
    // O Helper aceita o `disconnect` e a Sessão continua; nos testes o prazo do fim é curto.
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("alpha"));
    shell.until_title("Connected");
    select(&shell, "mike");
    shell.press("Connect");
    let s = shell.until("the timeout", |s| header(s).subtitle.starts_with("Couldn’t disconnect alpha: The session is still"));
    assert_eq!((status(&s, "alpha"), status(&s, "mike")), (Some(("Connected", Tone::Connected)), None));
    assert_eq!(asked(&helper), ["disconnect"]);
}

#[test]
fn an_end_the_event_channel_lost_does_not_hide_the_next_login_of_the_same_profile() {
    let (shell, helper, release) = with_private_end(&[browser("alpha")]);
    shell.press("Disconnect");
    release.send(()).unwrap();
    shell.until_title("Not connected");
    shell.press("Connect");
    helper.wait_for("connect");
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
}

#[test]
fn the_session_of_a_profile_that_is_not_in_the_list_can_be_switched_from() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("ghost"));
    let s = shell.until("the session", |s| header(s).subtitle != "Ready to connect.");
    assert_eq!(header(&s).subtitle, "Another Profile is connected. Connecting here disconnects it first.");
    shell.press("Connect");
    shell.until("the disconnect", |s| header(s).subtitle == "Waiting for the other Profile to disconnect.");
    helper.wait_for("disconnect");
    helper.emit(idle());
    helper.wait_for("connect");
    assert_eq!((asked(&helper), connects(&helper)), (vec!["disconnect".to_string(), "connect".into()], vec!["alpha".to_string()]));

    let (shell, _helper) = with_refusing_helper(&[browser("alpha")], "ghost");
    shell.until("the session", |s| header(s).subtitle != "Ready to connect.");
    shell.press("Connect");
    let refused = "Couldn’t disconnect the other Profile: Not now\nAnother Profile is connected. Connecting here disconnects it first.";
    shell.until("the refusal", |s| header(s).subtitle == refused);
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
        (state("connecting", json!({})), "Connecting…", "Connecting…", vec!["Cancel"]),
        (state("waiting-saml", json!({"url": "https://alpha.example/saml"})), "Waiting for sign-in…", "Waiting for sign-in", vec!["Open Browser Again", "Cancel"]),
        (state("waiting-push", json!({})), "Waiting for approval…", "Waiting for approval on your phone", vec!["Cancel"]),
        (state("waiting-otp", json!({"prompt": "Code?"})), "Waiting for code…", "Connecting…", vec!["Cancel"]),
        (connected("alpha"), "Connected", "Connected", vec!["Disconnect"]),
        (state("connecting", json!({"resuming": true})), "Reconnecting…", "Reconnecting…", vec!["Disconnect"]),
    ];
    for (state, row, title, buttons) in table {
        helper.emit(state);
        let s = shell.next();
        let tone = if row == "Connected" { Tone::Connected } else { Tone::Busy };
        assert_eq!((status(&s, "alpha"), face(&s)), (Some((row, tone)), (title, tone, buttons)));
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
    let refused = Some("Couldn’t disconnect: Not now");
    assert_eq!((header(&s).error.as_deref(), face(&s).2), (refused, vec!["Disconnect"]));

    // O estado repetido de um canal que reabre não apaga o motivo; a lista mudada mostra a releitura dele.
    write(&shell.dir, &[browser("alpha"), browser("mike")]);
    helper.drop_connections();
    let s = shell.next();
    assert_eq!((s.profiles.len(), header(&s).error.as_deref()), (2, refused));
}

/// O `disconnected` de uma Sessão que o Helper perdeu, com o `cause` dele.
fn lost(cause: &str) -> Value {
    json!({"state": "disconnected", "reason": "What the Helper says", "cause": cause})
}

const DROPPED: (&str, Tone) = ("Tunnel dropped · 14:32", Tone::Failed);

#[test]
fn a_dropped_tunnel_or_an_expired_session_says_what_happened_and_when() {
    let expired = ("Session expired · 14:32", Tone::Off);
    // O motivo é o que o Helper escreve, sem o começo que a frase com a hora já diz; o "Session expired" do
    // prazo não diz mais nada, e fica o convite.
    let cases = [
        ("tunnel-dropped", "Tunnel dropped: no response from the gateway", DROPPED, vec!["Show Log", "Connect"],
         "The tunnel dropped at 14:32.\nNo response from the gateway"),
        ("tunnel-dropped", "Tunnel closed by the client", DROPPED, vec!["Show Log", "Connect"],
         "The tunnel dropped at 14:32.\nTunnel closed by the client"),
        ("expired", "Session expired", expired, vec!["Connect"], "The session expired at 14:32. Connect to sign in again."),
        ("expired", "The session ended at the gateway; connect again to log in", expired, vec!["Show Log", "Connect"],
         "The session expired at 14:32.\nThe session ended at the gateway; connect again to log in"),
    ];
    for (cause, reason, row, buttons, subtitle) in cases {
        let tone = row.1;
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
        shell.until_title("Connected");
        helper.emit(gave_up(cause, reason));
        let s = shell.until_title("Not connected");
        assert_eq!((status(&s, "alpha"), face(&s), header(&s).subtitle.as_str()), (Some(row), ("Not connected", tone, buttons), subtitle));
        assert_eq!(s.profiles[0].spoken_label, format!("alpha, Fortinet SSL VPN, {}", row.0));

        // A hora é a do fim: o canal reaberto repete o estado mais tarde, e a lista mudada mostra a releitura.
        shell.set_time("15:07");
        write(&shell.dir, &[browser("alpha"), browser("mike")]);
        helper.drop_connections();
        let s = shell.until("the reread", |s| s.profiles.len() == 2);
        assert_eq!((status(&s, "alpha"), header(&s).subtitle.as_str()), (Some(row), subtitle));
    }
}

/// Com o Mac dormindo, o Helper só percebe a expiração ao acordar.
#[test]
fn an_expired_session_shows_when_it_expired_not_when_it_was_noticed() {
    // A Sessão expirava às 14:32; uma que o gateway encerra antes disso mostra a hora de agora.
    for (now, shown) in [("18:05", "14:32"), ("14:10", "14:10")] {
        let mut state = connected("alpha");
        state["expires_at"] = json!(local("14:32").to_rfc3339());
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], state);
        shell.until_title("Connected");
        shell.set_time(now);
        helper.emit(gave_up("expired", "Session expired"));
        let s = shell.until_title("Not connected");
        assert_eq!(header(&s).subtitle, format!("The session expired at {shown}. Connect to sign in again."));
    }
}

/// O Helper desiste até 5 minutos acordados depois, e manda só o `cause`, com o motivo dele.
#[test]
fn a_reconnection_that_gives_up_shows_the_end_at_the_time_the_session_left() {
    // (expiração prevista, hora da queda, hora da desistência, causa, linha)
    let cases = [
        (None, "14:32", "14:38", "tunnel-dropped", "Tunnel dropped · 14:32"),
        (None, "14:32", "18:05", "expired", "Session expired · 14:32"),
        (Some("14:10"), "14:32", "14:38", "expired", "Session expired · 14:10"),
    ];
    for (expires, dropped, gave_up, cause, row) in cases {
        let mut up = connected("alpha");
        up["expires_at"] = json!(expires.map(|at| local(at).to_rfc3339()));
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], up);
        shell.until_title("Connected");
        shell.set_time(dropped);
        helper.emit(resuming("alpha"));
        shell.until_title("Reconnecting…");
        shell.set_time(gave_up);
        helper.emit(lost(cause));
        let s = shell.until_title("Not connected");
        assert_eq!(status(&s, "alpha").map(|(text, _)| text), Some(row), "{cause} {expires:?}");
        assert_eq!(session(&s), None);
    }
}

/// O `disconnected` com que o Helper desiste, com o motivo que ele escreve (`helper/src/session.rs`).
fn gave_up(cause: &str, reason: &str) -> Value {
    json!({"state": "disconnected", "reason": reason, "cause": cause})
}

const LOGIN_LIMIT: &str = "The tunnel kept dropping after 3 automatic logins; connect again";

/// Com a senha salva recusada, "Connect to sign in again" levaria a pessoa a repeti-la.
#[test]
fn a_reconnection_that_gives_up_says_why_instead_of_asking_to_connect() {
    let reasons = [
        ("expired", "The gateway refused the saved password; connect again"),
        ("expired", "The gateway asked for an OTP code to log in again; connect again"),
        ("expired", "The gateway asked for a push approval to log in again; connect again"),
        ("expired", "The session ended at the gateway; connect again to log in"),
        ("tunnel-dropped", LOGIN_LIMIT),
        ("tunnel-dropped", "Could not reconnect: Could not reach the gateway"),
    ];
    for (cause, reason) in reasons {
        let (what, row, notice) = match cause {
            "expired" => ("The session expired at 14:32.", "Session expired · 14:32", "Session expired"),
            _ => ("The tunnel dropped at 14:32.", "Tunnel dropped · 14:32", DROP_NOTICE),
        };
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
        shell.until_title("Connected");
        helper.emit(resuming("alpha"));
        shell.until_title("Reconnecting…");
        helper.emit(gave_up(cause, reason));
        let s = shell.until_title("Not connected");
        assert_eq!(header(&s).subtitle, format!("{what}\n{reason}"));
        assert_eq!(face(&s).2, ["Show Log", "Connect"], "{reason}");
        // A linha, o menu e a notificação seguem sem o motivo.
        assert_eq!(status(&s, "alpha").map(|(text, _)| text), Some(row));
        assert!(!s.menu.state.contains(reason), "{}", s.menu.state);
        assert_eq!(shell.notices.try_iter().collect::<Vec<_>>(), [(notice.to_string(), hint().to_string())]);
    }
}

/// O túnel reabre e a rede não se aplica: o Helper termina a Sessão com o motivo e sem `cause`.
#[test]
fn a_reconnection_that_ends_without_a_cause_is_a_drop_unless_the_user_asked_for_it() {
    let reason = "/sbin/route: Operation not permitted";
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    helper.emit(resuming("alpha"));
    shell.until_title("Reconnecting…");
    helper.emit(json!({"state": "disconnected", "reason": reason}));
    let s = shell.until_title("Not connected");
    assert_eq!(status(&s, "alpha"), Some(DROPPED));
    assert_eq!((header(&s).subtitle.clone(), face(&s).2), (format!("The tunnel dropped at 14:32.\n{reason}"), vec!["Show Log", "Connect"]));

    // O Disconnect pedido, daqui ou da CLI, não traz motivo e não deixa fim nenhum.
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    helper.emit(resuming("alpha"));
    shell.until_title("Reconnecting…");
    helper.emit(idle());
    let s = shell.until_title("Not connected");
    assert_eq!((status(&s, "alpha"), header(&s).subtitle.as_str(), face(&s).2), (None, "Ready to connect.", vec!["Connect"]));
}

/// Depois do teto de logins, o Helper termina a Sessão direto do `connected`, sem passar por `resuming`.
#[test]
fn the_login_limit_says_why_though_the_session_ends_while_connected() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    helper.emit(resuming("alpha"));
    shell.until_title("Reconnecting…");
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    helper.emit(gave_up("tunnel-dropped", LOGIN_LIMIT));
    let s = shell.until_title("Not connected");
    assert_eq!(header(&s).subtitle, format!("The tunnel dropped at 14:32.\n{LOGIN_LIMIT}"));

    // A Sessão seguinte não herda a reconexão: a queda dela é uma queda comum.
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    helper.emit(gave_up("tunnel-dropped", "Tunnel dropped: no answer from the gateway"));
    let s = shell.until_title("Not connected");
    assert_eq!(header(&s).subtitle, "The tunnel dropped at 14:32.\nNo answer from the gateway");
}

/// A janela com o alpha já de túnel caído, visto por ela.
fn with_dropped_session() -> (Shell, FakeHelper) {
    let (shell, helper) = Shell::with_helper(&[browser("alpha"), browser("mike")], connected("alpha"));
    shell.until_title("Connected");
    helper.emit(lost("tunnel-dropped"));
    shell.until_title("Not connected");
    (shell, helper)
}

#[test]
fn the_reason_stays_until_the_next_attempt_on_any_profile() {
    // Selecionar outro Profile não é tentativa; o Connect dele, daqui, é.
    let (shell, _helper) = with_dropped_session();
    let s = select(&shell, "mike");
    assert_eq!((status(&s, "alpha"), header(&s).subtitle.as_str()), (Some(DROPPED), "Ready to connect."));
    shell.press("Connect");
    let s = shell.until_title("Connecting…");
    assert_eq!(status(&s, "alpha"), None);

    // O da CLI também.
    let (shell, helper) = with_dropped_session();
    helper.emit(connecting("mike"));
    let s = shell.until("the CLI login", |s| status(s, "mike").is_some());
    assert_eq!(status(&s, "alpha"), None);
}

#[test]
fn an_attempt_given_up_at_the_one_time_password_already_cleared_the_reason() {
    // O Connect é a tentativa: o Cancel da sheet não traz o motivo antigo de volta.
    let (shell, helper) = with_otp_profile(connected("alpha"));
    shell.until_title("Connected");
    helper.emit(lost("tunnel-dropped"));
    shell.until_title("Not connected");
    select(&shell, "mike");
    shell.press("Connect");
    let s = shell.until("the password request", |s| s.request.is_some());
    assert_eq!(status(&s, "alpha"), None);
    shell.facade.cancel_request(s.request.unwrap().id);
    let s = shell.until("no request", |s| s.request.is_none());
    assert_eq!((status(&s, "alpha"), status(&s, "mike")), (None, None));
}

#[test]
fn an_end_without_a_cause_is_neither_a_drop_nor_an_expiry() {
    // O Disconnect de outro cliente, a CLI entre eles: o Helper não manda `reason`, e não há o que ler no log.
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    helper.emit(idle());
    let s = shell.until_title("Not connected");
    assert_eq!((status(&s, "alpha"), header(&s).subtitle.as_str()), (None, "Ready to connect."));
    assert_eq!(face(&s).2, ["Connect"]);

    // Um fim com motivo e sem `cause`, como o de um Helper antigo: o painel mostra o do Helper.
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    helper.emit(json!({"state": "disconnected", "reason": "Tunnel dropped: no answer from the gateway"}));
    let s = shell.until_title("Not connected");
    assert_eq!((status(&s, "alpha"), header(&s).subtitle.as_str()), (None, "Tunnel dropped: no answer from the gateway"));
    assert_eq!(face(&s).2, ["Show Log", "Connect"]);
}

fn full_tunnel(id: &str) -> Value {
    let mut state = connected(id);
    state["full_tunnel"] = json!(true);
    state
}

fn resuming(id: &str) -> Value {
    json!({"state": "connecting", "profile_id": id, "resuming": true})
}

fn hint() -> &'static str {
    per_system(
        "Use Connect in the app or the menu bar to reconnect.",
        "Use Connect in the app or the notification area to reconnect.",
    )
}
const DROP_NOTICE: &str = "Disconnected: tunnel dropped";
const FULL_NOTICE: &str = "Full tunnel: all traffic goes through the VPN";

#[test]
fn a_drop_or_an_expiry_seen_from_a_session_notifies_once() {
    for (cause, title) in [("tunnel-dropped", DROP_NOTICE), ("expired", "Session expired")] {
        // Também quando a reconexão automática desiste.
        for between in [None, Some(resuming("alpha"))] {
            let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
            shell.until_title("Connected");
            if let Some(state) = between {
                helper.emit(state);
                shell.until_title("Reconnecting…");
            }
            helper.emit(lost(cause));
            shell.until_title("Not connected");
            assert_eq!(shell.notices.try_iter().collect::<Vec<_>>(), [(title.to_string(), hint().to_string())]);

            // O canal reaberto repete o estado.
            write(&shell.dir, &[browser("alpha"), browser("mike")]);
            helper.drop_connections();
            shell.until("the reread", |s| s.profiles.len() == 2);
            assert_eq!(shell.notified(), [""; 0]);
        }
    }
}

#[test]
fn a_full_tunnel_session_notifies_when_it_comes_up_and_not_when_it_comes_back() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    helper.wait_for("status");
    helper.emit(full_tunnel("alpha"));
    shell.until_title("Connected");
    let body = per_system(
        "The organization behind the VPN can see all of this Mac's traffic. To limit it, set the networks in the Profile.",
        "The organization behind the VPN can see all of this PC's traffic. To limit it, set the networks in the Profile.",
    );
    assert_eq!(shell.notices.try_iter().collect::<Vec<_>>(), [(FULL_NOTICE.to_string(), body.to_string())]);

    helper.emit(resuming("alpha"));
    shell.until_title("Reconnecting…");
    helper.emit(full_tunnel("alpha"));
    shell.until_title("Connected");
    assert_eq!(shell.notified(), [""; 0]);
}

#[test]
fn what_the_window_did_not_see_happen_does_not_notify() {
    // Aberta com a Sessão já no ar, em full tunnel: a primeira leitura não é um acontecimento.
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], full_tunnel("alpha"));
    shell.until_title("Connected");
    // O canal reaberto repete o mesmo estado.
    write(&shell.dir, &[browser("alpha"), browser("mike")]);
    helper.drop_connections();
    shell.until("the reread", |s| s.profiles.len() == 2);
    assert_eq!(shell.notified(), [""; 0]);

    // Aberta com o fim já acontecido, ou no meio de uma reconexão, sem ter visto a Sessão no ar.
    for state in [lost("tunnel-dropped"), resuming("alpha")] {
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], state);
        shell.next();
        helper.wait_for("status");
        helper.emit(lost("expired"));
        write(&shell.dir, &[browser("alpha"), browser("mike")]);
        helper.drop_connections();
        shell.until("the reread", |s| s.profiles.len() == 2);
        assert_eq!(shell.notified(), [""; 0]);
    }
}

#[test]
fn a_failed_login_and_a_disconnect_do_not_notify() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    shell.press("Connect");
    helper.wait_for("connect");
    helper.emit(failed("Login failed: the gateway refused the user name or password"));
    shell.until_title("Couldn’t connect");

    shell.press("Connect");
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    shell.press("Disconnect");
    shell.until_title("Disconnecting…");
    helper.emit(idle());
    shell.until_title("Not connected");

    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    helper.emit(idle());
    shell.until_title("Not connected");
    assert_eq!(shell.notified(), [""; 0]);
}

#[test]
fn the_expiring_warning_shows_the_local_time() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connected("alpha"));
    shell.until_title("Connected");
    helper.broadcast(event(json!({"event": "expiring", "expires_at": "2026-03-04T20:30:00Z"})));
    let notice = shell.notices.recv_timeout(Duration::from_secs(5)).expect("no notification");
    assert_eq!(notice, ("Session expires at 02:15".to_string(), "Reconnect afterwards to keep using the VPN.".to_string()));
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

const LOGIN_URL: &str = "https://alpha.example/remote/saml/start?redirect=1";

fn waiting_saml(id: &str, url: &str) -> Value {
    json!({"state": "waiting-saml", "profile_id": id, "url": url})
}

fn waiting_push(id: &str) -> Value {
    json!({"state": "waiting-push", "profile_id": id})
}

/// Um Connect desta janela que chegou ao login no navegador, ainda sem ler o snapshot.
fn sign_in_here(shell: &Shell, helper: &FakeHelper) {
    shell.press("Connect");
    shell.until_title("Connecting…");
    wait_for_requests(helper, "connect", 1);
    helper.emit(waiting_saml("alpha", LOGIN_URL));
}

#[test]
fn a_browser_login_asks_the_shell_to_open_the_address_once() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    sign_in_here(&shell, &helper);
    let s = shell.until_title("Waiting for sign-in");
    assert_eq!(shell.opened(), LOGIN_URL);
    assert_eq!(face(&s), ("Waiting for sign-in", Tone::Busy, vec!["Open Browser Again", "Cancel"]));
    assert_eq!(header(&s).subtitle, "Finish signing in to alpha in your browser.");
    assert_eq!(status(&s, "alpha"), Some(("Waiting for sign-in…", Tone::Busy)));

    // O estado repetido, no mesmo canal ou num reaberto, não reabre. A Sessão no ar é o marco.
    helper.emit(waiting_saml("alpha", LOGIN_URL));
    helper.drop_connections();
    wait_for_requests(&helper, "status", 2);
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    shell.assert_nothing_opened();
}

#[test]
fn open_browser_again_asks_for_the_same_address() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    sign_in_here(&shell, &helper);
    shell.until_title("Waiting for sign-in");
    assert_eq!(shell.opened(), LOGIN_URL);
    shell.press("Open Browser Again");
    assert_eq!(shell.opened(), LOGIN_URL);
    // O botão de um login que já não é o deste Profile não abre nada.
    shell.facade.perform(Command::OpenBrowser { profile_id: "mike".into() });
    shell.next();
    shell.next();
    shell.assert_nothing_opened();
}

#[test]
fn a_new_address_or_a_new_login_opens_again() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    sign_in_here(&shell, &helper);
    assert_eq!(shell.opened(), LOGIN_URL);
    let second = "https://idp.example/second";
    helper.emit(waiting_saml("alpha", second));
    assert_eq!(shell.opened(), second);

    shell.until_title("Waiting for sign-in");
    shell.press("Cancel");
    shell.until_title("Disconnecting…");
    helper.wait_for("disconnect");
    helper.emit(idle());
    shell.until_title("Not connected");
    shell.press("Connect");
    wait_for_requests(&helper, "connect", 2);
    helper.emit(waiting_saml("alpha", second));
    assert_eq!(shell.opened(), second);
}

#[test]
fn a_login_of_the_cli_is_opened_only_on_request() {
    // A janela aberta no meio do login, e o login que começa com ela aberta: a CLI abre o dela.
    for started in [waiting_saml("alpha", LOGIN_URL), idle()] {
        let late = started == idle();
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], started);
        if late {
            shell.until_title("Not connected");
            helper.emit(connecting("alpha"));
            helper.emit(waiting_saml("alpha", LOGIN_URL));
        }
        shell.until_title("Waiting for sign-in");
        shell.assert_nothing_opened();
        shell.press("Open Browser Again");
        assert_eq!(shell.opened(), LOGIN_URL);
    }
}

#[test]
fn a_connect_the_helper_refused_does_not_own_the_login_that_follows() {
    let dir = home(&[browser("alpha")]);
    let helper = FakeHelper::start(&dir.join("helper.sock"), idle(), |r| match r["cmd"].as_str() {
        Some("connect") => vec![refusal("A session is already active")],
        _ => vec![current_state()],
    });
    let shell = Shell::open_in(dir);
    shell.next();
    shell.press("Connect");
    shell.until_title("Couldn’t connect");
    helper.emit(waiting_saml("alpha", LOGIN_URL));
    shell.until_title("Waiting for sign-in");
    shell.assert_nothing_opened();
}

#[test]
fn a_reconnection_never_opens_the_browser() {
    // Com a Sessão vista no ar, e com o canal tendo perdido esse estado.
    for seen_up in [true, false] {
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
        shell.next();
        sign_in_here(&shell, &helper);
        assert_eq!(shell.opened(), LOGIN_URL);
        if seen_up {
            helper.emit(connected("alpha"));
        }
        helper.emit(resuming("alpha"));
        shell.until_title("Reconnecting…");
        helper.emit(waiting_saml("alpha", "https://idp.example/again"));
        shell.until_title("Waiting for sign-in");
        shell.assert_nothing_opened();
    }
}

#[test]
fn an_address_that_arrives_after_cancel_is_not_opened() {
    let dir = home(&[browser("alpha")]);
    // O disconnect não responde: o endereço do login chega com o Cancel ainda em curso.
    let helper = FakeHelper::start_state_first(&dir.join("helper.sock"), idle(), |r| match r["cmd"].as_str() {
        Some("connect") => vec![change_to(connecting("alpha")), response(json!({}))],
        Some("disconnect") => vec![],
        _ => vec![current_state()],
    });
    let shell = Shell::open_in(dir);
    shell.next();
    shell.press("Connect");
    wait_for_requests(&helper, "connect", 1);
    shell.until_title("Connecting…");
    shell.press("Cancel");
    wait_for_requests(&helper, "disconnect", 1);
    helper.emit(waiting_saml("alpha", LOGIN_URL));
    helper.emit(idle());
    shell.until_title("Not connected");
    shell.assert_nothing_opened();
}

#[test]
fn only_web_addresses_cross_the_bridge() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    shell.press("Connect");
    wait_for_requests(&helper, "connect", 1);
    helper.emit(waiting_saml("alpha", "file:///etc/passwd"));
    let s = shell.until_title("Waiting for sign-in");
    assert_eq!(face(&s).2, ["Cancel"]);
    assert_eq!(header(&s).subtitle, "The gateway sent a sign-in address that is not a web page, so it was not opened.");
    shell.facade.perform(Command::OpenBrowser { profile_id: "alpha".into() });
    shell.next();
    shell.assert_nothing_opened();
}

/// Um caractere inválido faria a casca recusar o endereço ou codificar de novo os `%XX` dele.
#[test]
fn an_address_reaches_the_shell_already_encoded() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    shell.press("Connect");
    wait_for_requests(&helper, "connect", 1);
    helper.emit(waiting_saml("alpha", "https://idp.example/a?u=https%3A%2F%2Fx|y z&p=100%&n=ção"));
    assert_eq!(shell.opened(), "https://idp.example/a?u=https%3A%2F%2Fx%7Cy%20z&p=100%25&n=%C3%A7%C3%A3o");
}

#[test]
fn a_switch_to_a_browser_login_opens_it() {
    let (shell, helper) = Shell::with_helper(&[browser("mike"), browser("alpha")], connected("mike"));
    shell.until_title("Connected");
    select(&shell, "alpha");
    shell.press("Connect");
    helper.wait_for("disconnect");
    helper.emit(idle());
    wait_for_requests(&helper, "connect", 1);
    helper.emit(waiting_saml("alpha", LOGIN_URL));
    assert_eq!(shell.opened(), LOGIN_URL);
}

#[test]
fn cancel_ends_a_login_waiting_for_the_browser_or_the_phone() {
    for (state, title, row) in [
        (waiting_saml("alpha", LOGIN_URL), "Waiting for sign-in", "Waiting for sign-in…"),
        (waiting_push("alpha"), "Waiting for approval on your phone", "Waiting for approval…"),
    ] {
        let (shell, helper) = Shell::with_helper(&[browser("alpha")], state);
        let s = shell.until_title(title);
        assert_eq!(status(&s, "alpha"), Some((row, Tone::Busy)));
        shell.press("Cancel");
        shell.until_title("Disconnecting…");
        helper.wait_for("disconnect");
        helper.emit(failed("Login failed: cancelled"));
        let s = shell.until_title("Not connected");
        assert_eq!(status(&s, "alpha"), None);
    }
}

const PUSH_HINT: &str = "Waiting for authentication. If your gateway uses FortiToken push, approve it on your phone.";

/// Um Fortinet por senha sem OTP, o que pode receber um push.
fn push_profile(dir: &Path) -> VpnProfile {
    std::fs::write(dir.join("vpn-alpha"), "s3cret").unwrap();
    VpnProfile { username: Some("j.doe".into()), ..profile("alpha") }
}

fn with_push_profile(state: Value) -> (Shell, FakeHelper) {
    let dir = home(&[]);
    write(&dir, &[push_profile(&dir), browser("mike")]);
    let helper = FakeHelper::with_state(&dir.join("helper.sock"), state);
    (Shell::open_in(dir), helper)
}

#[test]
fn a_login_that_may_use_a_push_hints_at_the_phone_after_five_seconds() {
    let (shell, helper) = with_push_profile(idle());
    shell.next();
    shell.press("Connect");
    let s = shell.until_title("Connecting…");
    assert_eq!(header(&s).subtitle, "Signing in to alpha.example");
    let (wait, expire) = shell.timer();
    assert_eq!(wait, Duration::from_secs(5));
    // O connecting do Helper é o mesmo login: o prazo não recomeça.
    wait_for_requests(&helper, "connect", 1);
    helper.emit(connecting("alpha"));
    expire();
    let s = shell.until("the hint", |s| header(s).subtitle.contains(PUSH_HINT));
    assert_eq!(header(&s).subtitle, format!("Signing in to alpha.example\n{PUSH_HINT}"));
    assert_eq!(face(&s), ("Connecting…", Tone::Busy, vec!["Cancel"]));
    shell.assert_no_timer();

    // A dica é do login, não da seleção, e um canal reaberto não recomeça o prazo.
    select(&shell, "mike");
    assert!(header(&select(&shell, "alpha")).subtitle.contains(PUSH_HINT));
    helper.drop_connections();
    wait_for_requests(&helper, "status", 2);
    helper.emit(waiting_push("alpha"));
    let s = shell.until_title("Waiting for approval on your phone");
    assert_eq!(header(&s).subtitle, "Approve the FortiToken push to sign in to alpha.");
    shell.assert_no_timer();
}

#[test]
fn the_deadline_of_an_old_login_does_not_hint_on_the_new_one() {
    let (shell, helper) = with_push_profile(idle());
    shell.next();
    shell.press("Connect");
    shell.until_title("Connecting…");
    let (_, old) = shell.timer();
    wait_for_requests(&helper, "connect", 1);
    shell.press("Cancel");
    helper.wait_for("disconnect");
    helper.emit(idle());
    shell.until_title("Not connected");
    shell.press("Connect");
    shell.until_title("Connecting…");
    let (_, new) = shell.timer();

    old();
    shell.facade.reload();
    assert_eq!(header(&shell.next()).subtitle, "Signing in to alpha.example");
    new();
    shell.until("the hint", |s| header(s).subtitle.contains(PUSH_HINT));
}

#[test]
fn only_a_fortinet_password_without_otp_may_get_the_hint() {
    let password = |name: &str| VpnProfile { username: Some("j.doe".into()), ..profile(name) };
    let others = [
        browser("alpha"),
        VpnProfile { otp_required: true, ..password("alpha") },
        VpnProfile { engine: Engine::Checkpoint, ..password("alpha") },
    ];
    for other in others {
        let (shell, _helper) = Shell::with_helper(&[other], connecting("alpha"));
        shell.until_title("Connecting…");
        shell.assert_no_timer();
    }
    // Numa Reconexão automática o Helper não espera push (ADR 0007).
    let (shell, _helper) = with_push_profile(resuming("alpha"));
    shell.until_title("Reconnecting…");
    shell.assert_no_timer();
    // Aberta no meio de um login, a janela conta o prazo dali.
    let (shell, _helper) = with_push_profile(connecting("alpha"));
    shell.until_title("Connecting…");
    assert_eq!(shell.timer().0, Duration::from_secs(5));
}

/// Um Profile Fortinet que exige OTP.
fn otp_profile(dir: &Path, name: &str) -> VpnProfile {
    std::fs::write(dir.join(format!("vpn-{name}")), "s3cret").unwrap();
    VpnProfile { username: Some("j.doe".into()), otp_required: true, ..profile(name) }
}

/// Uma fachada com o `alpha` de navegador e o `mike` com OTP, sobre um Helper em `state`.
fn with_otp_profile(state: Value) -> (Shell, FakeHelper) {
    let dir = home(&[]);
    write(&dir, &[browser("alpha"), otp_profile(&dir, "mike")]);
    let helper = FakeHelper::with_state(&dir.join("helper.sock"), state);
    (Shell::open_in(dir), helper)
}

impl Shell {
    fn until_request(&self) -> LoginRequest {
        self.until("a request", |s| s.request.is_some()).request.unwrap()
    }

    fn connect(&self, id: &str) {
        self.facade.perform(Command::Connect { profile_id: id.into() });
    }
}

/// Os requests que mexem na Sessão, sem os de consulta.
fn sent(helper: &FakeHelper) -> Vec<String> {
    helper.commands().into_iter().filter(|c| c != "status").collect()
}

#[test]
fn a_profile_with_otp_asks_for_it_before_any_request_to_the_helper() {
    let (shell, helper) = with_otp_profile(idle());
    shell.next();
    shell.connect("mike");
    let request = shell.until_request();
    assert_eq!(
        (request.title.as_str(), request.message.as_str(), request.cancel.as_str(), request.confirm.as_str(), &request.error),
        ("One-time password", "Enter the code from your authenticator app to connect to mike.", "Cancel", "Connect", &None)
    );
    assert_eq!(request.input, LoginInput::Code { label: "Code".into(), placeholder: "123456".into(), hidden: false });
    assert!(sent(&helper).is_empty(), "{:?}", sent(&helper));

    // Vazio não responde.
    shell.facade.submit_code(request.id, "   ".into());
    assert_eq!(shell.next().request.as_ref(), Some(&request));
    shell.facade.submit_code(request.id, " 123456 ".into());
    assert_eq!(shell.next().request, None);
    helper.wait_for("connect");
    let connect = helper.requests().into_iter().find(|r| r["cmd"] == "connect").unwrap();
    assert_eq!((connect["otp"].as_str(), connect["password"].as_str()), (Some("123456"), Some("s3cret")));
}

#[test]
fn a_static_challenge_asks_for_the_code_with_the_text_of_the_file() {
    use crate::models::{OpenVpn, StaticChallenge};
    for echo in [true, false] {
        let dir = home(&[]);
        let openvpn = OpenVpn { static_challenge: Some(StaticChallenge { text: "Enter the token PIN".into(), echo }), ..Default::default() };
        write(&dir, &[VpnProfile { engine: Engine::Openvpn, openvpn: Some(openvpn), ..otp_profile(&dir, "mike") }]);
        let helper = FakeHelper::with_state(&dir.join("helper.sock"), idle());
        let shell = Shell::open_in(dir);
        shell.next();
        shell.connect("mike");
        let request = shell.until_request();
        assert_eq!(
            (request.title.as_str(), request.message.as_str(), request.confirm.as_str()),
            ("One-time password", "Enter the token PIN\nSigning in to mike.", "Connect")
        );
        assert_eq!(request.input, LoginInput::Code { label: "Code".into(), placeholder: "123456".into(), hidden: !echo });
        shell.facade.submit_code(request.id, "482913".into());
        helper.wait_for("connect");
        assert_eq!(helper.requests().into_iter().find(|r| r["cmd"] == "connect").unwrap()["otp"], "482913");
    }
}

#[test]
fn cancelling_the_otp_sends_nothing_and_the_next_attempt_asks_again() {
    let (shell, helper) = with_otp_profile(idle());
    shell.next();
    shell.connect("mike");
    let old = shell.until_request().id;
    shell.facade.cancel_request(old);
    let s = shell.next();
    assert_eq!((&s.request, status(&s, "mike")), (&None, None));

    shell.connect("mike");
    let new = shell.until_request().id;
    assert_ne!(new, old);
    // A resposta e o Cancel de um pedido antigo não valem no novo.
    shell.facade.submit_code(old, "000000".into());
    assert_eq!(shell.next().request.map(|r| r.id), Some(new));
    shell.facade.cancel_request(old);
    assert_eq!(shell.next().request.map(|r| r.id), Some(new));
    assert!(sent(&helper).is_empty(), "{:?}", sent(&helper));
}

#[test]
fn a_switch_asks_for_the_otp_before_touching_the_session() {
    let (shell, helper) = with_otp_profile(connected("alpha"));
    shell.until_title("Connected");
    select(&shell, "mike");
    shell.press("Connect");
    let request = shell.until_request();
    assert!(sent(&helper).is_empty(), "{:?}", sent(&helper));
    shell.facade.cancel_request(request.id);
    let s = shell.next();
    assert_eq!((&s.request, status(&s, "alpha")), (&None, Some(("Connected", Tone::Connected))));

    shell.connect("mike");
    let request = shell.until_request();
    assert!(sent(&helper).is_empty(), "{:?}", sent(&helper));
    shell.facade.submit_code(request.id, "123456".into());
    wait_for_requests(&helper, "disconnect", 1);
    helper.emit(idle());
    helper.wait_for("connect");
    assert_eq!(sent(&helper), ["disconnect", "connect"]);
    assert_eq!(helper.requests().into_iter().find(|r| r["cmd"] == "connect").unwrap()["otp"], "123456");
}

#[test]
fn the_otp_request_goes_away_with_a_session_from_elsewhere_or_with_the_helper() {
    let (shell, helper) = with_otp_profile(idle());
    shell.next();
    select(&shell, "mike");
    shell.press("Connect");
    shell.until_request();
    helper.emit(connected("alpha"));
    let s = shell.until("the session of the CLI", |s| status(s, "alpha").is_some());
    assert_eq!((&s.request, status(&s, "alpha")), (&None, Some(("Connected", Tone::Connected))));

    helper.emit(idle());
    shell.until("the end", |s| status(s, "alpha").is_none());
    shell.connect("mike");
    shell.until_request();
    helper.vanish();
    let s = shell.until("no request", |s| s.request.is_none());
    assert_eq!((face(&s).0, header(&s).subtitle.as_str()), ("Couldn’t connect", "The Helper stopped responding."));
    assert!(sent(&helper).is_empty(), "{:?}", sent(&helper));
}

#[test]
fn an_otp_for_a_profile_that_was_removed_ends_the_attempt_and_sends_nothing() {
    let (shell, helper) = with_otp_profile(connected("alpha"));
    shell.until_title("Connected");
    select(&shell, "mike");
    shell.press("Connect");
    let request = shell.until_request();
    write(&shell.dir, &[browser("alpha")]);
    shell.facade.submit_code(request.id, "123456".into());
    // Os quadros do estado inicial podem publicar a releitura antes da resposta.
    let s = shell.until("no request", |s| s.request.is_none());
    assert_eq!(status(&s, "alpha"), Some(("Connected", Tone::Connected)));
    // Marco: o Disconnect pedido depois é o único.
    shell.press("Disconnect");
    wait_for_requests(&helper, "disconnect", 1);
    assert_eq!(sent(&helper), ["disconnect"]);
}

#[test]
fn an_otp_goes_with_the_profile_as_it_is_saved_now() {
    let (shell, helper) = with_otp_profile(idle());
    shell.next();
    shell.connect("mike");
    let request = shell.until_request();
    // A CLI mudou o gateway, o usuário e a senha com a sheet aberta.
    let changed = VpnProfile { host: "new.example".into(), username: Some("m.roe".into()), ..otp_profile(&shell.dir, "mike") };
    std::fs::write(shell.dir.join("vpn-mike"), "n3w").unwrap();
    write(&shell.dir, &[browser("alpha"), changed]);
    shell.facade.submit_code(request.id, "123456".into());
    shell.until("no request", |s| s.request.is_none());
    helper.wait_for("connect");
    let connect = helper.requests().into_iter().find(|r| r["cmd"] == "connect").unwrap();
    assert_eq!(
        (&connect["profile"]["host"], &connect["profile"]["username"], &connect["password"], &connect["otp"]),
        (&json!("new.example"), &json!("m.roe"), &json!("n3w"), &json!("123456"))
    );
    assert_eq!(connects(&helper).len(), 1);
}

#[test]
fn an_otp_the_profile_no_longer_requires_is_not_sent() {
    let (shell, helper) = with_otp_profile(idle());
    shell.next();
    shell.connect("mike");
    let request = shell.until_request();
    let changed = VpnProfile { otp_required: false, ..otp_profile(&shell.dir, "mike") };
    write(&shell.dir, &[browser("alpha"), changed]);
    shell.facade.submit_code(request.id, "123456".into());
    helper.wait_for("connect");
    let connect = helper.requests().into_iter().find(|r| r["cmd"] == "connect").unwrap();
    assert_eq!((connect["password"].as_str(), connect["otp"].as_str()), (Some("s3cret"), None));
}

#[test]
fn the_code_rule_is_the_one_of_the_helper() {
    let check = |code: &str| {
        let c = check_code(code.into());
        (c.ready, c.problem.is_some())
    };
    assert_eq!(check(" 123456 "), (true, false));
    assert_eq!(check("ab c-!"), (true, false));
    assert_eq!(check("   "), (false, false));
    assert_eq!(check("12\u{e9}"), (false, true));
    assert_eq!(check(&"1".repeat(257)), (false, true));
}

fn waiting_otp(id: &str, prompt: &str) -> Value {
    json!({"state": "waiting-otp", "profile_id": id, "prompt": prompt})
}

const PROMPT: &str = "Enter the code sent to j***@example.com";

/// A janela conecta o `alpha`, de navegador, e o gateway pede o código. O Helper responde ao `otp` com
/// `answer`.
fn asked_for_a_code(answer: Vec<Value>) -> (Shell, FakeHelper) {
    let dir = home(&[browser("alpha"), browser("mike")]);
    let helper = FakeHelper::start_state_first(&dir.join("helper.sock"), idle(), move |r| match r["cmd"].as_str() {
        Some("connect") => vec![change_to(connecting("alpha")), response(json!({}))],
        Some("otp") => answer.clone(),
        _ => vec![current_state()],
    });
    let shell = Shell::open_in(dir);
    shell.next();
    helper.wait_for("status");
    shell.press("Connect");
    helper.wait_for("connect");
    helper.emit(waiting_otp("alpha", PROMPT));
    (shell, helper)
}

/// Como o Helper real: ao aceitar o código, volta a `connecting` antes de responder.
fn accepts_the_code() -> Vec<Value> {
    vec![change_to(connecting("alpha")), response(json!({}))]
}

fn codes(helper: &FakeHelper) -> Vec<String> {
    let requests = helper.requests();
    requests.iter().filter(|r| r["cmd"] == "otp").map(|r| r["otp"].as_str().unwrap().into()).collect()
}

#[test]
fn the_code_is_hidden_while_typed_only_if_the_gateway_asks_for_it() {
    let (shell, helper) = asked_for_a_code(accepts_the_code());
    let hidden = |s: &Snapshot| s.request.as_ref().map(|r| matches!(r.input, LoginInput::Code { hidden: true, .. }));
    assert_eq!(hidden(&shell.until("a request", |s| s.request.is_some())), Some(false));
    helper.emit(json!({"state": "waiting-otp", "profile_id": "alpha", "prompt": PROMPT, "hidden": true}));
    shell.until("a hidden code", |s| hidden(s) == Some(true));
}

#[test]
fn the_code_the_gateway_asks_for_goes_to_the_helper() {
    let (shell, helper) = asked_for_a_code(accepts_the_code());
    let s = shell.until("a request", |s| s.request.is_some());
    assert_eq!(status(&s, "alpha"), Some(("Waiting for code…", Tone::Busy)));
    assert_eq!(header(&s).subtitle, "alpha.example is waiting for a code.");
    let request = s.request.unwrap();
    assert_eq!(
        (request.title.as_str(), request.message.as_str(), request.cancel.as_str(), request.confirm.as_str()),
        ("Enter the code from the gateway", format!("{PROMPT}\nSigning in to alpha.").as_str(), "Cancel", "Continue")
    );

    // O canal que reabre com o mesmo estado mantém o pedido.
    write(&shell.dir, &[browser("alpha")]);
    helper.drop_connections();
    let s = shell.until("the reread", |s| s.profiles.len() == 1);
    assert_eq!(s.request.map(|r| r.id), Some(request.id));

    shell.facade.submit_code(request.id, " 9876 ".into());
    assert_eq!(shell.next().request, None);
    wait_for_requests(&helper, "otp", 1);
    assert_eq!(codes(&helper), ["9876"]);
    // Respondido, não volta quando o canal reabre; a resposta repetida não sai de novo.
    shell.facade.submit_code(request.id, "9876".into());
    write(&shell.dir, &[browser("alpha"), browser("mike")]);
    helper.drop_connections();
    let s = shell.until("the reread", |s| s.profiles.len() == 2);
    assert_eq!((s.request, codes(&helper).len()), (None, 1));
}

#[test]
fn a_second_code_of_the_same_login_opens_a_new_request() {
    let (shell, helper) = asked_for_a_code(accepts_the_code());
    let first = shell.until_request().id;
    shell.facade.submit_code(first, "0000".into());
    wait_for_requests(&helper, "otp", 1);
    helper.emit(waiting_otp("alpha", PROMPT));
    let second = shell.until_request().id;
    assert_ne!(first, second);
}

const CHECKING: Option<&str> = Some("Checking the code…");

#[test]
fn the_code_is_being_checked_until_the_gateway_asks_again_or_the_login_ends() {
    for (state, asks_again) in [
        (waiting_otp("alpha", "Wrong code. Enter the new one."), true),
        (failed("Login failed: wrong code"), false),
        (connected("alpha"), false),
        (json!({"state": "waiting-push", "profile_id": "alpha"}), false),
    ] {
        let (shell, helper) = asked_for_a_code(accepts_the_code());
        let s = shell.until("a request", |s| s.request.is_some());
        assert_eq!(s.checking_code, None);
        shell.facade.submit_code(s.request.unwrap().id, "0000".into());
        let s = shell.next();
        assert_eq!((s.request, s.checking_code.as_deref()), (None, CHECKING));
        wait_for_requests(&helper, "otp", 1);
        helper.emit(state);
        let s = shell.until("the verdict", |s| s.checking_code.is_none());
        assert_eq!(s.request.is_some(), asks_again);

        // O login seguinte não herda o código deste.
        helper.emit(idle());
        helper.emit(connecting("alpha"));
        let s = shell.until("the next login", |s| status(s, "alpha") == Some(("Connecting…", Tone::Busy)));
        assert_eq!(s.checking_code, None);
    }
}

#[test]
fn cancel_while_the_code_is_checked_cancels_the_login() {
    let (shell, helper) = asked_for_a_code(accepts_the_code());
    let request = shell.until_request();
    shell.facade.submit_code(request.id, "0000".into());
    wait_for_requests(&helper, "otp", 1);
    shell.facade.cancel_request(request.id);
    shell.until("the cancel", |s| s.checking_code.is_none());
    wait_for_requests(&helper, "disconnect", 1);
}

#[test]
fn a_second_code_is_asked_even_if_the_channel_lost_what_came_between() {
    // O Helper aceita o código, e o `connecting` não chega à janela.
    let (shell, helper) = asked_for_a_code(vec![response(json!({}))]);
    let first = shell.until_request().id;
    shell.facade.submit_code(first, "0000".into());
    // A resposta aceita tira o painel da espera do código.
    shell.until("the answer", |s| status(s, "alpha") == Some(("Connecting…", Tone::Busy)));
    helper.emit(waiting_otp("alpha", PROMPT));
    assert_ne!(shell.until_request().id, first);
}

#[test]
fn a_code_the_helper_did_not_take_is_asked_again_with_the_reason() {
    let (shell, helper) = asked_for_a_code(vec![refusal("Not now")]);
    let first = shell.until_request().id;
    shell.facade.submit_code(first, "0000".into());
    let again = shell.until("the error", |s| s.request.as_ref().is_some_and(|r| r.error.is_some())).request.unwrap();
    assert_eq!(again.error.as_deref(), Some("Couldn’t send the code: Not now"));
    assert_ne!(again.id, first);
    assert_eq!(codes(&helper), ["0000"]);
}

#[test]
fn cancel_on_the_code_cancels_the_login() {
    let (shell, helper) = asked_for_a_code(accepts_the_code());
    let request = shell.until_request();
    shell.facade.cancel_request(request.id);
    assert_eq!(shell.next().request, None);
    wait_for_requests(&helper, "disconnect", 1);
    assert!(codes(&helper).is_empty());
}

#[test]
fn the_code_request_ends_with_the_login_or_with_an_answer_from_elsewhere() {
    // A CLI respondeu (`vpnconnect otp`), o login falhou, a Sessão subiu.
    for state in [connecting("alpha"), failed("Login failed: wrong code"), connected("alpha")] {
        let (shell, helper) = asked_for_a_code(accepts_the_code());
        shell.until_request();
        helper.emit(state);
        assert_eq!(shell.next().request, None);
    }

    let (shell, helper) = asked_for_a_code(accepts_the_code());
    shell.until_request();
    helper.vanish();
    assert_eq!(shell.next().request, None);
}

#[test]
fn the_code_of_a_login_the_window_did_not_start_is_asked_here_too() {
    // A CLI conectou, ou o app reabriu no meio do login.
    let dir = home(&[browser("alpha")]);
    let helper = FakeHelper::start(&dir.join("helper.sock"), waiting_otp("alpha", PROMPT), |r| match r["cmd"].as_str() {
        Some("otp") => accepts_the_code(),
        _ => vec![current_state()],
    });
    let shell = Shell::open_in(dir);
    let s = shell.until("a request", |s| s.request.is_some());
    assert_eq!(header(&s).subtitle, "alpha.example is waiting for a code.");
    let request = s.request.unwrap();
    assert_eq!(request.message, format!("{PROMPT}\nSigning in to alpha."));

    shell.facade.submit_code(request.id, "9876".into());
    wait_for_requests(&helper, "otp", 1);
    assert_eq!(codes(&helper), ["9876"]);
}

#[test]
fn a_cancel_the_helper_refused_brings_the_code_back_with_the_reason() {
    let dir = home(&[browser("alpha")]);
    let helper = FakeHelper::start(&dir.join("helper.sock"), waiting_otp("alpha", PROMPT), |r| match r["cmd"].as_str() {
        Some("disconnect") => vec![refusal("Not now")],
        _ => vec![current_state()],
    });
    let shell = Shell::open_in(dir);
    let first = shell.until_request().id;
    shell.facade.cancel_request(first);
    // Com o Disconnect pendente não há o que responder.
    assert_eq!(shell.next().request, None);
    let again = shell.until_request();
    assert_eq!(again.error.as_deref(), Some("Couldn’t disconnect: Not now"));
    assert_ne!(again.id, first);
    wait_for_requests(&helper, "disconnect", 1);
}

/// Um sha256 de mentira: o byte repetido.
fn digest(byte: &str) -> String {
    byte.repeat(32)
}

fn untrusted(digest: &str) -> Value {
    json!({"state": "disconnected", "reason": "TLS handshake failed: invalid peer certificate", "cert_digest": digest})
}

/// A janela conecta o `alpha` e o gateway apresenta o certificado `digest`.
fn refused_certificate(profiles: &[VpnProfile], digest: &str) -> (Shell, FakeHelper) {
    let (shell, helper) = Shell::with_helper(profiles, idle());
    shell.next();
    helper.wait_for("status");
    shell.press("Connect");
    wait_for_requests(&helper, "connect", 1);
    helper.emit(untrusted(digest));
    (shell, helper)
}

fn trusted(shell: &Shell, id: &str) -> Vec<String> {
    let store = ProfileStore::with_path(shell.dir.join("profiles.json"));
    store.get_by_id(id).unwrap().unwrap().trusted_certs
}

#[test]
fn an_untrusted_certificate_is_shown_whole_and_trusted_only_on_request() {
    let (shell, helper) = refused_certificate(&[browser("alpha")], &digest("9f"));
    let s = shell.until("a request", |s| s.request.is_some());
    assert_eq!((face(&s).0, status(&s, "alpha")), ("Couldn’t connect", Some(("Couldn’t connect", Tone::Failed))));
    let request = s.request.unwrap();
    assert_eq!(
        (request.title.as_str(), request.message.as_str(), request.cancel.as_str(), request.confirm.as_str()),
        (
            "Trust this gateway’s certificate?",
            per_system(
                "alpha.example presented a certificate this Mac can’t verify. Trust it only if the fingerprint matches the one your administrator gave you.",
                "alpha.example presented a certificate this PC can’t verify. Trust it only if the fingerprint matches the one your administrator gave you.",
            ),
            "Cancel",
            "Trust and Connect",
        )
    );
    let line = ["9F"; 8].join(":");
    let fingerprint = [line.as_str(); 4].join(":\n");
    assert_eq!(request.input, LoginInput::Certificate { label: "SHA-256 fingerprint".into(), fingerprint });
    assert!(trusted(&shell, "alpha").is_empty());

    shell.facade.trust_certificate(request.id);
    let s = shell.until_title("Connecting…");
    assert_eq!(s.request, None);
    assert_eq!(trusted(&shell, "alpha"), [digest("9f")]);
    wait_for_requests(&helper, "connect", 2);
    let requests = helper.requests();
    let second = requests.iter().filter(|r| r["cmd"] == "connect").nth(1).unwrap();
    assert_eq!(second["profile"]["trusted_certs"], json!([digest("9f")]));
}

#[test]
fn cancel_on_the_certificate_trusts_nothing_and_does_not_come_back() {
    let (shell, helper) = refused_certificate(&[browser("alpha")], &digest("9f"));
    let request = shell.until_request();

    // Sem resposta, o canal que reabre mantém o mesmo pedido. A reconexão relê o arquivo mais de uma
    // vez: ele não muda de novo até o fim do teste.
    write(&shell.dir, &[browser("alpha"), browser("mike")]);
    let file = std::fs::read(shell.dir.join("profiles.json")).unwrap();
    helper.drop_connections();
    let s = shell.until("the reread", |s| s.profiles.len() == 2);
    assert_eq!(s.request.map(|r| r.id), Some(request.id));

    shell.facade.cancel_request(request.id);
    let s = shell.until("no request", |s| s.request.is_none());
    assert_eq!(face(&s).0, "Couldn’t connect");
    // O Trust atrasado da sheet fechada não vale. A seleção, pedida depois, marca que ele já passou.
    shell.facade.trust_certificate(request.id);
    select(&shell, "mike");
    assert_eq!(std::fs::read(shell.dir.join("profiles.json")).unwrap(), file);
    assert_eq!((shell.shown.borrow().as_ref().unwrap().request.as_ref(), connects(&helper).len()), (None, 1));
}

#[test]
fn only_the_digest_field_makes_it_a_certificate_question() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    shell.next();
    helper.wait_for("status");
    shell.press("Connect");
    wait_for_requests(&helper, "connect", 1);
    helper.emit(failed("TLS handshake failed: untrusted certificate"));
    assert_eq!(shell.until_title("Couldn’t connect").request, None);
}

#[test]
fn a_certificate_that_changed_is_said_so_and_the_trusted_ones_are_kept() {
    let pinned = VpnProfile { trusted_certs: vec![digest("aa")], ..browser("alpha") };
    let (shell, _helper) = refused_certificate(&[pinned.clone()], &digest("bb"));
    let request = shell.until_request();
    assert_eq!(
        request.message,
        per_system(
            "alpha.example presented a certificate that is not the one this Profile trusts, and this Mac can’t verify it. \
             The gateway may have a new one, or someone may be intercepting the connection. \
             Trust it only if the fingerprint matches the one your administrator gave you.",
            "alpha.example presented a certificate that is not the one this Profile trusts, and this PC can’t verify it. \
             The gateway may have a new one, or someone may be intercepting the connection. \
             Trust it only if the fingerprint matches the one your administrator gave you."
        )
    );
    // A CLI mudou o Profile enquanto a sheet estava aberta.
    let renamed = VpnProfile { name: "Acme".into(), trusted_certs: vec![digest("aa"), digest("cc")], ..pinned };
    write(&shell.dir, &[renamed]);
    shell.facade.trust_certificate(request.id);
    shell.until_title("Connecting…");
    assert_eq!(trusted(&shell, "alpha"), [digest("aa"), digest("cc"), digest("bb")]);
    assert_eq!(shell.shown.borrow().as_ref().unwrap().title, "Acme");
}

#[test]
fn a_certificate_is_not_trusted_for_a_profile_that_now_points_elsewhere() {
    let pinned = VpnProfile { trusted_certs: vec![digest("aa")], ..browser("alpha") };
    let elsewhere = VpnProfile { host: "other.example".into(), ..pinned.clone() };
    let another_port = VpnProfile { port: pinned.port + 1, ..pinned.clone() };
    for now in [vec![elsewhere], vec![another_port], vec![]] {
        let (shell, helper) = refused_certificate(&[pinned.clone()], &digest("bb"));
        let request = shell.until_request();
        write(&shell.dir, &now);
        let file = std::fs::read(shell.dir.join("profiles.json")).unwrap();
        // A sheet segue falando do gateway que apresentou o certificado.
        helper.drop_connections();
        let s = shell.next();
        let message = s.request.expect("the request").message;
        assert!(message.starts_with("alpha.example presented "), "{message}");

        shell.facade.trust_certificate(request.id);
        shell.until("no request", |s| s.request.is_none());
        assert_eq!(std::fs::read(shell.dir.join("profiles.json")).unwrap(), file);
        assert_eq!(connects(&helper).len(), 1);
    }
}

#[test]
fn another_certificate_after_trusting_is_asked_again() {
    let (shell, helper) = refused_certificate(&[browser("alpha")], &digest("aa"));
    let first = shell.until_request();
    shell.facade.trust_certificate(first.id);
    wait_for_requests(&helper, "connect", 2);
    helper.emit(untrusted(&digest("bb")));
    let second = shell.until_request();
    assert_ne!(second.id, first.id);
    let LoginInput::Certificate { fingerprint, .. } = second.input else { panic!("not a certificate") };
    assert_eq!(fingerprint.replace('\n', ""), ["BB"; 32].join(":"));
    assert_eq!(trusted(&shell, "alpha"), [digest("aa")]);
}

#[test]
fn a_certificate_the_profile_cannot_keep_is_a_failure() {
    let (shell, helper) = refused_certificate(&[browser("alpha")], &digest("aa"));
    let request = shell.until_request();
    host::lock(&shell.dir);
    shell.facade.trust_certificate(request.id);
    let s = shell.next();
    host::unlock(&shell.dir);
    assert_eq!((&s.request, face(&s).0), (&None, "Couldn’t connect"));
    assert!(header(&s).subtitle.starts_with("Couldn’t save the certificate: "), "{}", header(&s).subtitle);
    assert_eq!(connects(&helper).len(), 1);
}

#[test]
fn trusting_a_certificate_of_a_profile_with_otp_asks_for_a_new_code() {
    let (shell, helper) = with_otp_profile(idle());
    shell.next();
    helper.wait_for("status");
    select(&shell, "mike");
    shell.press("Connect");
    let otp = shell.until_request().id;
    shell.facade.submit_code(otp, "111111".into());
    wait_for_requests(&helper, "connect", 1);
    helper.emit(untrusted(&digest("aa")));
    let cert = shell.until("the certificate", |s| s.request.as_ref().is_some_and(|r| r.confirm == "Trust and Connect"));
    shell.facade.trust_certificate(cert.request.unwrap().id);
    let again = shell.until("the OTP", |s| s.request.as_ref().is_some_and(|r| r.title == "One-time password"));
    assert_eq!(connects(&helper).len(), 1);
    shell.facade.submit_code(again.request.unwrap().id, "222222".into());
    wait_for_requests(&helper, "connect", 2);
}

#[test]
fn the_certificate_of_a_login_started_elsewhere_is_left_to_where_it_started() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], connecting("alpha"));
    shell.until_title("Connecting…");
    helper.emit(untrusted(&digest("aa")));
    let s = shell.until_title("Couldn’t connect");
    assert_eq!((&s.request, face(&s).2), (&None, vec!["Show Log", "Connect"]));
}

#[test]
fn the_certificate_request_goes_away_with_a_new_login_or_the_helper() {
    let (shell, helper) = refused_certificate(&[browser("alpha"), browser("mike")], &digest("aa"));
    shell.until_request();
    helper.emit(connected("mike"));
    let s = shell.until("the session of the CLI", |s| status(s, "mike").is_some());
    assert_eq!(s.request, None);

    let (shell, helper) = refused_certificate(&[browser("alpha")], &digest("aa"));
    let request = shell.until_request();
    helper.vanish();
    assert_eq!(shell.next().request, None);
    shell.facade.trust_certificate(request.id);
    shell.next();
    assert!(trusted(&shell, "alpha").is_empty());

    // Um Connect em outro Profile é outro login.
    let (shell, _helper) = refused_certificate(&[browser("alpha"), browser("mike")], &digest("aa"));
    shell.until_request();
    shell.connect("mike");
    assert_eq!(shell.next().request, None);
}

#[test]
fn an_attempt_that_ended_while_the_channel_was_down_still_asks_about_its_certificate() {
    let (shell, helper) = with_silent_connect(untrusted(&digest("aa")));
    helper.emit(failed("Login failed: old"));
    let request = shell.until_request();
    assert_eq!(request.confirm, "Trust and Connect");
}

/// Um Profile Check Point por senha, sem opção de login, com a senha gravada pelo [`asked_for_an_option`].
fn checkpoint(name: &str) -> VpnProfile {
    VpnProfile { engine: Engine::Checkpoint, port: 443, username: Some("alex".into()), ..profile(name) }
}

const SEVERAL: &str = "The gateway offers several password logins; set the login option to one of: vpn_Username_Password, vpn";

/// O fim de um login por senha num gateway com duas opções.
fn several_options() -> Value {
    json!({"state": "disconnected", "reason": SEVERAL, "login_options": [
        {"id": "vpn_Username_Password", "name": "Username Password"},
        {"id": "vpn", "name": "Standard"},
    ]})
}

/// A janela conecta o primeiro Profile, e o gateway dele oferece duas opções de login.
fn asked_for_an_option(profiles: &[VpnProfile]) -> (Shell, FakeHelper) {
    let dir = home(profiles);
    for p in profiles {
        std::fs::write(dir.join(format!("vpn-{}", p.id)), "s3cret").unwrap();
    }
    let helper = FakeHelper::with_state(&dir.join("helper.sock"), idle());
    let shell = Shell::open_in(dir);
    shell.next();
    helper.wait_for("status");
    shell.press("Connect");
    wait_for_requests(&helper, "connect", 1);
    helper.emit(several_options());
    (shell, helper)
}

/// A opção de login de cada `connect` que chegou ao Helper.
fn sent_options(helper: &FakeHelper) -> Vec<Option<String>> {
    let requests = helper.requests();
    requests.iter().filter(|r| r["cmd"] == "connect").map(|r| r["profile"]["realm"].as_str().map(str::to_string)).collect()
}

fn saved_option(shell: &Shell, id: &str) -> Option<String> {
    let store = ProfileStore::with_path(shell.dir.join("profiles.json"));
    store.get_by_id(id).unwrap().unwrap().realm
}

#[test]
fn several_login_options_are_asked_and_the_one_chosen_connects() {
    let (shell, helper) = asked_for_an_option(&[checkpoint("alpha")]);
    let s = shell.until("a request", |s| s.request.is_some());
    // À espera da pessoa, e não uma falha.
    assert_eq!((face(&s), status(&s, "alpha")), (("Connecting…", Tone::Busy, vec!["Cancel"]), Some(("Connecting…", Tone::Busy))));
    assert_eq!(header(&s).subtitle, "alpha.example is waiting for a login option.");
    let request = s.request.unwrap();
    assert_eq!(
        (request.title.as_str(), request.message.as_str(), request.cancel.as_str(), request.confirm.as_str()),
        (
            "Choose a login option",
            "alpha.example offers more than one way to sign in with a password. Your choice is saved once you’re connected.",
            "Cancel",
            "Connect",
        )
    );
    let option = |id: &str, name: &str| LoginOption { id: id.into(), name: name.into() };
    let options = vec![option("vpn_Username_Password", "Username Password"), option("vpn", "Standard")];
    assert_eq!(request.input, LoginInput::Choice { label: "Login options".into(), options });

    shell.facade.choose_login_option(request.id, "vpn".into());
    let s = shell.next();
    assert_eq!((&s.request, face(&s).0), (&None, "Connecting…"));
    wait_for_requests(&helper, "connect", 2);
    assert_eq!(sent_options(&helper), [None, Some("vpn".into())]);
    assert_eq!(saved_option(&shell, "alpha"), None);
}

/// A escolha de `option` no pedido que a janela mostra, já no Helper.
fn choose(shell: &Shell, helper: &FakeHelper, option: &str) {
    let request = shell.until_request();
    let sent = connects(helper).len();
    shell.facade.choose_login_option(request.id, option.into());
    wait_for_requests(helper, "connect", sent + 1);
}

#[test]
fn the_login_option_is_saved_only_when_the_session_comes_up() {
    let (shell, helper) = asked_for_an_option(&[checkpoint("alpha")]);
    choose(&shell, &helper, "vpn");
    helper.emit(connecting("alpha"));
    helper.emit(failed("Login failed: Wrong user name or password"));
    shell.until_title("Couldn’t connect");
    assert_eq!(saved_option(&shell, "alpha"), None);

    // O Connect seguinte pergunta de novo, e a que serve fica.
    shell.press("Connect");
    wait_for_requests(&helper, "connect", 3);
    helper.emit(several_options());
    choose(&shell, &helper, "vpn_Username_Password");
    helper.emit(connecting("alpha"));
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    assert_eq!(saved_option(&shell, "alpha").as_deref(), Some("vpn_Username_Password"));
    assert_eq!(sent_options(&helper), [None, Some("vpn".into()), None, Some("vpn_Username_Password".into())]);

    shell.press("Disconnect");
    wait_for_requests(&helper, "disconnect", 1);
    helper.emit(idle());
    shell.until_title("Not connected");
    shell.press("Connect");
    wait_for_requests(&helper, "connect", 5);
    assert_eq!(sent_options(&helper)[4].as_deref(), Some("vpn_Username_Password"));
}

#[test]
fn what_the_cli_changed_during_the_login_is_kept_when_the_option_is_saved() {
    // O nome novo fica, e a opção entra.
    let (shell, helper) = asked_for_an_option(&[checkpoint("alpha")]);
    choose(&shell, &helper, "vpn");
    write(&shell.dir, &[VpnProfile { name: "Acme".into(), ..checkpoint("alpha") }]);
    helper.emit(connected("alpha"));
    let s = shell.until_title("Connected");
    assert_eq!((s.title.as_str(), saved_option(&shell, "alpha").as_deref()), ("Acme", Some("vpn")));

    // Outro gateway, outra forma de login ou uma opção já preenchida: esta não serve.
    let now = [
        VpnProfile { host: "other.example".into(), ..checkpoint("alpha") },
        VpnProfile { port: 4433, ..checkpoint("alpha") },
        VpnProfile { auth_type: AuthType::Saml, username: None, ..checkpoint("alpha") },
        VpnProfile { realm: Some("vpn_Corp".into()), ..checkpoint("alpha") },
    ];
    for now in now {
        let (shell, helper) = asked_for_an_option(&[checkpoint("alpha")]);
        choose(&shell, &helper, "vpn");
        write(&shell.dir, std::slice::from_ref(&now));
        helper.emit(connected("alpha"));
        shell.until_title("Connected");
        assert_eq!(saved_option(&shell, "alpha"), now.realm);
    }
}

#[test]
fn a_login_option_that_could_not_be_saved_is_told_in_the_log() {
    let (shell, helper) = asked_for_an_option(&[checkpoint("alpha")]);
    choose(&shell, &helper, "vpn");
    host::lock(&shell.dir);
    helper.emit(connected("alpha"));
    shell.until_title("Connected");
    host::unlock(&shell.dir);
    let log = shell.facade.log_text();
    assert!(log.contains("Warning: couldn’t save the login option: "), "{log}");
}

#[test]
fn cancel_on_the_login_options_leaves_no_error_and_answers_late_are_ignored() {
    let (shell, helper) = asked_for_an_option(&[checkpoint("alpha"), checkpoint("mike")]);
    let request = shell.until_request();
    // Uma opção que o gateway não ofereceu não fecha o pedido.
    shell.facade.choose_login_option(request.id, "vpn_Missing".into());
    assert_eq!(shell.next().request.as_ref(), Some(&request));

    shell.facade.cancel_request(request.id);
    let s = shell.next();
    assert_eq!((&s.request, face(&s), status(&s, "alpha")), (&None, ("Not connected", Tone::Off, vec!["Connect"]), None));
    assert_eq!(header(&s).subtitle, "Ready to connect.");
    shell.facade.choose_login_option(request.id, "vpn".into());
    select(&shell, "mike");
    assert_eq!(connects(&helper).len(), 1);
}

#[test]
fn a_profile_changed_while_the_options_were_asked_does_not_connect_with_the_one_chosen() {
    let choose_after = |now: &[VpnProfile]| {
        let (shell, helper) = asked_for_an_option(&[checkpoint("alpha")]);
        let request = shell.until_request();
        write(&shell.dir, now);
        shell.facade.choose_login_option(request.id, "vpn".into());
        let s = shell.next();
        assert_eq!((&s.request, connects(&helper).len()), (&None, 1));
        s
    };
    // A opção gravada no meio também é uma mudança: a escolhida não passa por cima dela.
    for now in [
        VpnProfile { host: "other.example".into(), ..checkpoint("alpha") },
        VpnProfile { realm: Some("vpn_Corp".into()), ..checkpoint("alpha") },
    ] {
        let s = choose_after(&[now]);
        let why = "The Profile changed while the app waited for a login option. Connect again.";
        assert_eq!((header(&s).title.as_str(), header(&s).subtitle.as_str()), ("Couldn’t connect", why));
    }
    assert_eq!(choose_after(&[]).menu.state, "Not connected");
}

#[test]
fn the_login_options_go_away_with_a_new_login_or_the_helper() {
    let (shell, helper) = asked_for_an_option(&[checkpoint("alpha"), checkpoint("mike")]);
    shell.until_request();
    helper.emit(connected("mike"));
    let s = shell.until("the session of the CLI", |s| status(s, "mike").is_some());
    assert_eq!((&s.request, status(&s, "alpha")), (&None, None));

    let (shell, helper) = asked_for_an_option(&[checkpoint("alpha")]);
    shell.until_request();
    helper.vanish();
    let s = shell.next();
    assert_eq!((&s.request, face(&s).0), (&None, "Couldn’t connect"));

    // Um Connect em outro Profile é outro login.
    let (shell, helper) = asked_for_an_option(&[checkpoint("alpha"), checkpoint("mike")]);
    shell.until_request();
    shell.connect("mike");
    let s = shell.next();
    assert_eq!((&s.request, status(&s, "alpha")), (&None, None));
    wait_for_requests(&helper, "connect", 2);
    assert_eq!(connects(&helper), ["alpha", "mike"]);
}

#[test]
fn login_options_that_arrive_late_do_not_replace_a_newer_connect() {
    let dir = home(&[]);
    std::fs::write(dir.join("vpn-alpha"), "s3cret").unwrap();
    write(&dir, &[checkpoint("alpha"), otp_profile(&dir, "mike")]);
    let helper = FakeHelper::with_state(&dir.join("helper.sock"), idle());
    let shell = Shell::open_in(dir);
    shell.next();
    helper.wait_for("status");
    shell.press("Connect");
    wait_for_requests(&helper, "connect", 1);
    helper.emit(connecting("alpha"));
    shell.until_title("Connecting…");
    shell.connect("mike");
    let asked = shell.until_request();
    helper.emit(several_options());
    let s = shell.until("the end of the first login", |s| status(s, "alpha").is_some_and(|(text, _)| text != "Connecting…"));
    assert_eq!(s.request, Some(asked));
}

#[test]
fn the_login_options_stay_through_a_reopened_channel_and_show_the_window_once() {
    let (shell, helper) = asked_for_an_option(&[checkpoint("alpha")]);
    let request = shell.until_request();
    assert_eq!(shell.raised(), 1);
    write(&shell.dir, &[checkpoint("alpha"), checkpoint("mike")]);
    helper.drop_connections();
    let s = shell.until("the reread", |s| s.profiles.len() == 2);
    assert_eq!((s.request.map(|r| r.id), shell.raised()), (Some(request.id), 0));
}

#[test]
fn the_login_options_of_a_login_started_elsewhere_are_left_to_where_it_started() {
    let (shell, helper) = Shell::with_helper(&[checkpoint("alpha")], connecting("alpha"));
    shell.until_title("Connecting…");
    helper.emit(several_options());
    let s = shell.until_title("Couldn’t connect");
    assert_eq!((&s.request, header(&s).subtitle.as_str()), (&None, SEVERAL));
}

#[test]
fn the_login_options_of_an_identity_provider_say_so() {
    let (shell, helper) = Shell::with_helper(&[VpnProfile { engine: Engine::Checkpoint, ..browser("alpha") }], idle());
    shell.next();
    helper.wait_for("status");
    shell.press("Connect");
    wait_for_requests(&helper, "connect", 1);
    helper.emit(several_options());
    let message = shell.until_request().message;
    assert!(message.starts_with("alpha.example offers more than one way to sign in with an identity provider."), "{message}");
}

impl Shell {
    /// Quantas vezes a casca foi mandada mostrar a janela até o último snapshot lido: o efeito sai antes dele.
    fn raised(&self) -> usize {
        self.windows.try_iter().count()
    }
}

#[test]
fn each_request_asks_the_shell_to_show_the_window_once() {
    let (shell, helper) = asked_for_a_code(accepts_the_code());
    let first = shell.until_request().id;
    assert_eq!(shell.raised(), 1);
    // O mesmo pedido, num canal reaberto ou noutra ação, não mostra de novo.
    select(&shell, "mike");
    write(&shell.dir, &[browser("alpha"), browser("mike"), browser("zulu")]);
    helper.drop_connections();
    shell.until("the reread", |s| s.profiles.len() == 3);
    assert_eq!(shell.raised(), 0);

    shell.facade.submit_code(first, "0000".into());
    assert_eq!(shell.next().request, None);
    wait_for_requests(&helper, "otp", 1);
    helper.emit(waiting_otp("alpha", PROMPT));
    shell.until_request();
    assert_eq!(shell.raised(), 1);
}

#[test]
fn every_kind_of_request_shows_the_window_and_so_does_the_code_of_a_login_from_elsewhere() {
    let (shell, _helper) = with_otp_profile(idle());
    shell.next();
    shell.connect("mike");
    shell.until_request();
    assert_eq!(shell.raised(), 1);

    let (shell, _helper) = refused_certificate(&[browser("alpha")], &digest("aa"));
    shell.until_request();
    assert_eq!(shell.raised(), 1);

    let (shell, _helper) = Shell::with_helper(&[browser("alpha")], waiting_otp("alpha", PROMPT));
    shell.until_request();
    assert_eq!(shell.raised(), 1);
}
