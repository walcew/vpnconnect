//! A fachada da ponte (ADR 0006): o que uma casca nativa enxerga do Rust. A casca cria a
//! [`Facade`] com um observador, desenha cada [`Snapshot`] que chega nele e devolve ações. Nada
//! aqui é de um toolkit, e todo texto já vem pronto.

use std::sync::mpsc::{self, Sender};
use std::sync::Arc;

use crate::cli;
use crate::models::{AuthType, Engine, VpnProfile};
use crate::profile_store::ProfileStore;

/// Tudo o que a janela desenha.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Snapshot {
    pub title: String,
    pub sidebar_title: String,
    /// Na ordem de criação.
    pub profiles: Vec<ProfileRow>,
    pub selected_id: Option<String>,
    pub panel: Panel,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct ProfileRow {
    pub id: String,
    pub name: String,
    pub host: String,
    pub engine: Engine,
    pub engine_label: String,
}

#[derive(Debug, Clone, PartialEq, uniffi::Enum)]
pub enum Panel {
    /// Os dados do Profile selecionado.
    Profile { section: InfoSection },
    /// Sem Profile para mostrar: por que, e o que fazer.
    Message { title: String, text: String },
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct InfoSection {
    pub title: String,
    pub fields: Vec<InfoField>,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct InfoField {
    pub label: String,
    pub value: String,
}

/// Quem desenha. É chamado sempre da mesma thread do Rust, nunca a da casca, que leva o snapshot
/// para a thread dela.
#[uniffi::export(callback_interface)]
pub trait FacadeObserver: Send {
    fn on_snapshot(&self, snapshot: Snapshot);
}

enum Action {
    SelectProfile(String),
    Reload,
}

/// As ações voltam na hora: quem as aplica é a thread da fachada, dona do estado e das gravações.
/// Ela termina quando a casca solta a fachada.
#[derive(uniffi::Object)]
pub struct Facade {
    actions: Sender<Action>,
}

#[uniffi::export]
impl Facade {
    /// Abre os Profiles deste usuário; o primeiro snapshot chega em seguida ao observador.
    #[uniffi::constructor]
    pub fn new(observer: Box<dyn FacadeObserver>) -> Arc<Self> {
        Self::start(ProfileStore::new(), observer)
    }

    pub fn select_profile(&self, id: String) {
        let _ = self.actions.send(Action::SelectProfile(id));
    }

    /// Relê os Profiles, que a CLI também grava.
    pub fn reload(&self) {
        let _ = self.actions.send(Action::Reload);
    }
}

impl Facade {
    fn start(store: Result<ProfileStore, String>, observer: Box<dyn FacadeObserver>) -> Arc<Self> {
        let (actions, inbox) = mpsc::channel();
        std::thread::spawn(move || {
            let mut state = State::new(store);
            observer.on_snapshot(state.snapshot());
            for action in inbox {
                state.apply(action);
                observer.on_snapshot(state.snapshot());
            }
        });
        Arc::new(Self { actions })
    }
}

/// O estado, só da thread da fachada: ela aplica uma ação por vez, na ordem em que chegam.
struct State {
    store: Result<ProfileStore, String>,
    profiles: Result<Vec<VpnProfile>, String>,
    selected_id: Option<String>,
}

impl State {
    fn new(store: Result<ProfileStore, String>) -> Self {
        let mut state = Self { store, profiles: Ok(Vec::new()), selected_id: None };
        state.reload();
        state
    }

    fn apply(&mut self, action: Action) {
        match action {
            Action::SelectProfile(id) if self.has(&id) => self.selected_id = Some(id),
            // A linha clicada sumiu numa releitura: fica a seleção de antes.
            Action::SelectProfile(_) => {}
            Action::Reload => self.reload(),
        }
    }

    fn reload(&mut self) {
        self.profiles = self.store.as_ref().map_err(Clone::clone).and_then(ProfileStore::get_all);
        // Uma leitura que falhou não diz que o Profile sumiu.
        if self.profiles.is_ok() && !self.selected_id.as_ref().is_some_and(|id| self.has(id)) {
            self.selected_id = self.list().first().map(|p| p.id.clone());
        }
    }

    fn list(&self) -> &[VpnProfile] {
        self.profiles.as_deref().unwrap_or_default()
    }

    fn has(&self, id: &str) -> bool {
        self.list().iter().any(|p| p.id == id)
    }

    fn snapshot(&self) -> Snapshot {
        let profiles = self.list();
        let selected = profiles.iter().find(|p| Some(&p.id) == self.selected_id.as_ref());
        Snapshot {
            title: selected.map_or("VPN Connect", |p| &p.name).into(),
            sidebar_title: "Profiles".into(),
            profiles: profiles.iter().map(row).collect(),
            selected_id: selected.map(|p| p.id.clone()),
            panel: match (selected, &self.profiles) {
                (Some(p), _) => Panel::Profile { section: profile_section(p) },
                (None, Err(e)) => Panel::Message { title: "Couldn’t read your Profiles".into(), text: e.clone() },
                (None, Ok(_)) => Panel::Message {
                    title: "No Profiles yet".into(),
                    text: "A Profile keeps the gateway address and how you sign in. Add one to connect.".into(),
                },
            },
        }
    }
}

fn row(p: &VpnProfile) -> ProfileRow {
    ProfileRow {
        id: p.id.clone(),
        name: p.name.clone(),
        host: p.host.clone(),
        engine: p.engine,
        engine_label: engine_label(p.engine).into(),
    }
}

fn engine_label(engine: Engine) -> &'static str {
    match engine {
        Engine::Fortinet => "Fortinet SSL VPN",
        Engine::Checkpoint => "Check Point",
    }
}

fn profile_section(p: &VpnProfile) -> InfoSection {
    let list_or = |items: &[String], empty: &str| if items.is_empty() { empty.into() } else { items.join(", ") };
    let certificate = match p.trusted_certs.len() {
        _ if p.ignore_cert_errors => "Auto-trust".into(),
        0 => "System trust".into(),
        1 => "1 trusted certificate".into(),
        n => format!("{n} trusted certificates"),
    };
    let fields = [
        ("Gateway", format!("{}:{}", p.host, p.port)),
        ("Engine", engine_label(p.engine).into()),
        ("Sign-in", sign_in(p)),
        ("Networks through the VPN", list_or(&p.tunnel_routes, "Routes from the gateway")),
        ("DNS domains", list_or(&p.dns_match_domains, "From the gateway")),
        ("Certificate", certificate),
    ];
    InfoSection { title: "Profile".into(), fields: fields.map(|(label, value)| InfoField { label: label.into(), value }).into() }
}

/// A forma de login e o usuário, que só a senha usa.
fn sign_in(p: &VpnProfile) -> String {
    let method = match (&p.auth_type, p.engine) {
        (AuthType::Saml, Engine::Fortinet) => return "Browser (SAML)".into(),
        (AuthType::Saml, Engine::Checkpoint) => return "Browser (identity provider)".into(),
        (AuthType::Password, Engine::Checkpoint) => "Password, code sent by the gateway",
        (AuthType::Password, Engine::Fortinet) if p.needs_otp() => "Password + OTP",
        (AuthType::Password, Engine::Fortinet) => "Password",
    };
    match p.username.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        Some(user) => format!("{method} · {user}"),
        None => method.into(),
    }
}

/// O executável foi chamado como CLI. A casca pergunta antes de criar a aplicação (ADR 0003).
#[uniffi::export]
pub fn wants_cli() -> bool {
    cli::wants_cli()
}

/// Roda a CLI e encerra o processo com o código de saída dela.
#[uniffi::export]
pub fn run_cli() {
    // O pânico (stdout fechada no meio da saída, por exemplo) já se explicou na stderr. Sai com 101
    // como num executável Rust; atravessando a ponte, derrubaria o processo com um crash report.
    let code = std::panic::catch_unwind(cli::main).unwrap_or(101);
    std::process::exit(code.into())
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::mpsc::Receiver;
    use std::time::Duration;

    use super::*;

    impl FacadeObserver for Sender<Snapshot> {
        fn on_snapshot(&self, snapshot: Snapshot) {
            let _ = self.send(snapshot);
        }
    }

    /// A fachada sobre um diretório próprio.
    struct Shell {
        dir: PathBuf,
        facade: Arc<Facade>,
        snapshots: Receiver<Snapshot>,
    }

    impl Shell {
        fn open(profiles: &[VpnProfile]) -> Self {
            let dir = std::env::temp_dir().join(format!("vpnconnect-test-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            write(&dir, profiles);
            let (tx, snapshots) = mpsc::channel();
            let facade = Facade::start(Ok(ProfileStore::with_path(dir.join("profiles.json"))), Box::new(tx));
            Self { dir, facade, snapshots }
        }

        fn next(&self) -> Snapshot {
            self.snapshots.recv_timeout(Duration::from_secs(5)).expect("no snapshot")
        }
    }

    impl Drop for Shell {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Grava a lista como a CLI o faria, por fora da fachada.
    fn write(dir: &Path, profiles: &[VpnProfile]) {
        std::fs::write(dir.join("profiles.json"), serde_json::to_string(profiles).unwrap()).unwrap();
    }

    /// Um Profile com o id igual ao nome.
    fn profile(name: &str) -> VpnProfile {
        VpnProfile { id: name.into(), name: name.into(), host: format!("{name}.example"), ..VpnProfile::default() }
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
        assert_eq!((s.profiles[1].host.as_str(), s.profiles[1].engine_label.as_str()), ("alpha.example", "Fortinet SSL VPN"));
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
        let Panel::Profile { section } = Shell::open(&[profile]).next().panel else { panic!("no Profile in the panel") };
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
        let Panel::Profile { section } = Shell::open(&[acme]).next().panel else { panic!("no Profile in the panel") };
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
        assert_eq!(field(checkpoint(AuthType::Password), "Sign-in"), "Password, code sent by the gateway");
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
}
