//! Settings: o DNS fallback e o Helper.

use super::*;
use crate::helper_installer::{AdminError, HelperStatus};
use vpnconnect_fake_helper::{change_to, hang_up, refusal};

fn dns(s: &Snapshot) -> (bool, Option<&str>) {
    (s.settings.dns_fallback.on, s.settings.general_error.as_deref())
}

fn set_dns(shell: &Shell, on: bool) -> Snapshot {
    shell.facade.perform(Command::SetDnsFallback { on });
    shell.next()
}

fn stored(shell: &Shell) -> Value {
    serde_json::from_str(&std::fs::read_to_string(shell.dir.join("settings.json")).unwrap()).unwrap()
}

fn set_file(shell: &Shell, content: &str) {
    std::fs::write(shell.dir.join("settings.json"), content).unwrap();
}

#[test]
fn the_dns_fallback_is_written_at_once_and_keeps_what_the_cli_changed() {
    let shell = Shell::open(&[]);
    let s = shell.next();
    assert_eq!((s.settings.title.as_str(), s.settings.general_title.as_str(), dns(&s)), ("Settings", "General", (true, None)));
    assert_eq!(s.settings.current_page, "Current page");
    assert_eq!(s.settings.dns_fallback.label, "DNS fallback");

    // Mudado pela CLI depois que a janela abriu: a gravação parte do arquivo atual.
    set_file(&shell, r#"{"auto_reconnect": false, "helper_install_declined": true}"#);
    assert_eq!(dns(&set_dns(&shell, false)), (false, None));
    assert_eq!(stored(&shell), json!({"dns_fallback": false, "auto_reconnect": false, "helper_install_declined": true}));
    assert_eq!(dns(&set_dns(&shell, true)), (true, None));
    assert_eq!(stored(&shell)["dns_fallback"], true);
}

fn auto_reconnect(s: &Snapshot) -> bool {
    s.settings.auto_reconnect.on
}

#[test]
fn the_auto_reconnect_switch_is_written_at_once_and_follows_the_cli() {
    let (shell, helper) = Shell::with_helper(&[browser("alpha")], idle());
    let s = shell.next();
    let row = &s.settings.auto_reconnect;
    assert_eq!((row.label.as_str(), row.on), ("Reconnect automatically", true));
    assert_eq!(
        row.help,
        "When the tunnel drops or the session expires, VPN Connect brings it back if it can do so without you. \
         If that needs the browser, a code or a phone approval, it stays disconnected. Applies from the next connection."
    );

    // A gravação parte do arquivo atual, sem desfazer o que a CLI mudou.
    set_file(&shell, r#"{"dns_fallback": false}"#);
    shell.facade.perform(Command::SetAutoReconnect { on: false });
    let s = shell.until("the switch off", |s| !auto_reconnect(s));
    assert_eq!(stored(&shell), json!({"auto_reconnect": false, "dns_fallback": false, "helper_install_declined": false}));
    assert_eq!(dns(&s), (false, None));

    // É o valor gravado que vai no `connect`.
    shell.press("Connect");
    helper.wait_for("connect");
    let sent = helper.requests().into_iter().find(|r| r["cmd"] == "connect").unwrap();
    assert_eq!(sent["auto_reconnect"], false);

    // O que a CLI grava aparece quando a janela volta a ficar ativa.
    set_file(&shell, r#"{"auto_reconnect": true}"#);
    shell.facade.reload();
    shell.until("the switch on", auto_reconnect);
}

#[test]
fn a_reload_shows_what_the_cli_changed_in_the_settings() {
    let shell = Shell::open(&[]);
    shell.next();
    set_file(&shell, r#"{"dns_fallback": false}"#);
    shell.facade.reload();
    assert_eq!(dns(&shell.next()), (false, None));
}

#[test]
fn a_setting_that_cannot_be_written_goes_back_with_the_reason() {
    let shell = Shell::open(&[]);
    shell.next();
    // Sem escrita no diretório o temporário não nasce; a leitura continua.
    host::lock(&shell.dir);
    let s = set_dns(&shell, false);
    host::unlock(&shell.dir);
    let (on, error) = dns(&s);
    assert!(on && error.is_some_and(|e| e.starts_with("Failed to write settings")), "{on} {error:?}");

    // A tentativa seguinte que dá certo apaga o motivo.
    assert_eq!(dns(&set_dns(&shell, false)), (false, None));
}

#[test]
fn an_unreadable_settings_file_is_not_overwritten() {
    let shell = Shell::open(&[]);
    shell.next();
    assert!(!dns(&set_dns(&shell, false)).0);
    set_file(&shell, "{");
    // A conexão usa o padrão quando não lê o arquivo, e a tela diz o mesmo.
    shell.facade.reload();
    assert!(dns(&shell.next()).0);
    let s = set_dns(&shell, false);
    assert!(dns(&s).0 && dns(&s).1.is_some_and(|e| e.starts_with("Failed to parse settings")), "{:?}", dns(&s));
    assert_eq!(std::fs::read_to_string(shell.dir.join("settings.json")).unwrap(), "{");
}

const APP: &str = env!("CARGO_PKG_VERSION");
const CHECKING: &str = "Checking…";

fn status_of(installed: bool, version: Option<&str>) -> HelperStatus {
    HelperStatus {
        installed,
        running: version.is_some(),
        version: version.map(str::to_string),
        needs_update: version.is_some_and(|v| v != APP),
    }
}

pub(super) fn running() -> HelperStatus {
    status_of(true, Some(APP))
}

pub(super) fn outdated() -> HelperStatus {
    status_of(true, Some("0.0.1"))
}

fn stopped() -> HelperStatus {
    status_of(true, None)
}

pub(super) fn missing() -> HelperStatus {
    status_of(false, None)
}

/// O instalador falso: o estado que o teste escolhe, o registro das chamadas e o fim de cada uma quando
/// o teste manda.
pub(super) struct Mac {
    status: Arc<Mutex<HelperStatus>>,
    calls: Arc<Mutex<Vec<&'static str>>>,
    /// Um sinal por leitura do estado.
    reads: Receiver<()>,
    answers: Sender<Result<(), AdminError>>,
}

impl Mac {
    pub(super) fn new(status: HelperStatus) -> (Self, Installer) {
        let status = Arc::new(Mutex::new(status));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (answers, inbox) = mpsc::channel();
        let inbox = Arc::new(Mutex::new(inbox));
        let step = |name: &'static str| -> crate::helper_installer::AdminStep {
            let (calls, inbox) = (calls.clone(), inbox.clone());
            Box::new(move || {
                calls.lock().unwrap().push(name);
                inbox.lock().unwrap().recv().unwrap_or(Ok(()))
            })
        };
        let (install, uninstall) = (step("install"), step("uninstall"));
        let shared = status.clone();
        let (read, reads) = mpsc::channel();
        let check = move || {
            let now = shared.lock().unwrap().clone();
            let _ = read.send(());
            now
        };
        let installer = Installer { status: Box::new(check), install, uninstall };
        (Self { status, calls, reads, answers }, installer)
    }

    fn set(&self, status: HelperStatus) {
        *self.status.lock().unwrap() = status;
    }

    /// Responde o diálogo de administrador: o Helper fica em `status`.
    pub(super) fn answer(&self, result: Result<(), AdminError>, status: HelperStatus) {
        self.set(status);
        self.answers.send(result).unwrap();
    }

    /// Espera a próxima leitura do estado.
    fn read(&self) {
        self.reads.recv_timeout(Duration::from_secs(5)).expect("no check");
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }
}

/// A fachada com o Helper em `status`, já conferido.
pub(super) fn open_on(dir: PathBuf, status: HelperStatus) -> (Shell, Mac) {
    let (mac, installer) = Mac::new(status);
    let keychain = file_keychain(&dir);
    let shell = Shell::open_with(dir, keychain, installer);
    shell.until("the Helper to be checked", |s| s.settings.helper.state != CHECKING);
    (shell, mac)
}

fn shown(shell: &Shell) -> Snapshot {
    shell.shown.borrow().clone().expect("nothing shown yet")
}

fn labels(buttons: &[PanelButton]) -> Vec<(&str, bool)> {
    buttons.iter().map(|b| (b.label.as_str(), b.enabled)).collect()
}

fn notice(s: &Snapshot) -> Option<(&str, &str, &str, bool)> {
    s.helper_notice.as_ref().map(|n| (n.title.as_str(), n.text.as_str(), n.button.label.as_str(), n.button.enabled))
}

fn connect_button(s: &Snapshot) -> bool {
    header(s).buttons.iter().find(|b| b.label == "Connect").expect("no Connect").enabled
}

/// Aciona um comando e devolve o snapshot que responde a ele.
fn perform(shell: &Shell, command: Command) -> Snapshot {
    shell.facade.perform(command);
    shell.next()
}

/// Espera a linha de estado do Helper.
pub(super) fn until_helper(shell: &Shell, state: &str) -> Snapshot {
    shell.until(state, |s| s.settings.helper.state == state)
}

#[test]
fn until_the_first_check_answers_nothing_is_said_about_the_helper() {
    let shell = Shell::open(&[profile("alpha")]);
    let s = shell.next();
    let helper = &s.settings.helper;
    assert_eq!((helper.title.as_str(), helper.state.as_str(), helper.buttons.len()), ("Helper", CHECKING, 0));
    assert_eq!((notice(&s), connect_button(&s)), (None, true));
    // Nem um pedido atrasado instala sem saber o que há.
    assert_eq!(perform(&shell, Command::InstallHelper).settings.helper.progress, None);
}

#[test]
fn each_state_of_the_helper_has_words_an_action_and_its_say_on_connect() {
    let check = |status: HelperStatus| {
        let (shell, _mac) = open_on(home(&[profile("alpha")]), status);
        shown(&shell)
    };

    let s = check(running());
    let helper = &s.settings.helper;
    assert_eq!((helper.state.as_str(), helper.tone, helper.buttons[0].prominent), ("Running", Tone::Connected, false));
    assert_eq!(helper.detail, Some(format!("Version {APP}")));
    assert_eq!(
        helper.help,
        per_system(
            "The Helper is the background service that creates the tunnel and sets routes and DNS. \
             Installing, updating or removing it asks for an administrator password.",
            "The Helper is the background service that creates the tunnel and sets routes and DNS. \
             Installing, updating or removing it asks for administrator permission.",
        )
    );
    assert_eq!(labels(&helper.buttons), [("Reinstall…", true), ("Uninstall…", true)]);
    assert_eq!((notice(&s), connect_button(&s), header(&s).subtitle.as_str()), (None, true, "Ready to connect."));

    let s = check(outdated());
    let helper = &s.settings.helper;
    assert_eq!((helper.state.as_str(), helper.tone, helper.buttons[0].prominent), ("Update available", Tone::Busy, true));
    assert_eq!(helper.detail, Some(format!("Installed 0.0.1, this app includes {APP}")));
    assert_eq!(labels(&helper.buttons), [("Update…", true), ("Uninstall…", true)]);
    let asks = per_system("an administrator password", "administrator permission");
    let text = format!("Installed 0.0.1, this app includes {APP}. Updating asks for {asks}.");
    assert_eq!(notice(&s), Some(("The Helper is out of date", text.as_str(), "Update Helper…", true)));
    assert_eq!((connect_button(&s), header(&s).subtitle.as_str()), (false, "Not ready to connect."));

    // Um Helper mais novo que o app não é uma atualização à espera.
    let s = check(status_of(true, Some("99.0.0")));
    let helper = &s.settings.helper;
    assert_eq!((helper.state.as_str(), labels(&helper.buttons)[0]), ("Different version", ("Reinstall…", true)));
    // Reinstalar aqui anda para trás, e o texto diz.
    let detail = format!("Installed 99.0.0, this app includes {APP}. Reinstalling goes back to the older version");
    assert_eq!(helper.detail, Some(detail));
    let text = format!("Installed 99.0.0, this app includes {APP}. Reinstalling replaces it with this app’s older version and asks for {asks}.");
    assert_eq!(notice(&s), Some(("The Helper doesn’t match this app", text.as_str(), "Reinstall Helper…", true)));
    assert!(!connect_button(&s));

    let s = check(stopped());
    let helper = &s.settings.helper;
    assert_eq!((helper.state.as_str(), helper.tone, helper.buttons[0].prominent), ("Installed, but not running", Tone::Failed, true));
    assert_eq!(helper.detail.as_deref(), Some("Reinstalling usually fixes it"));
    assert_eq!(labels(&helper.buttons), [("Reinstall…", true), ("Uninstall…", true)]);
    let text = "It is installed, but not answering. Reinstalling usually fixes it.";
    assert_eq!(notice(&s), Some(("The Helper isn’t running", text, "Reinstall Helper…", true)));
    assert!(!connect_button(&s));

    // No ar, mas recusa este usuário: não está parado, e o texto não manda reinstalar.
    let s = check(HelperStatus { running: true, ..stopped() });
    let helper = &s.settings.helper;
    assert_eq!((helper.state.as_str(), helper.tone), ("Running, but not for this user", Tone::Failed));
    let refusal = crate::helper_client::HelperError::Unauthorized.to_string();
    assert_eq!(helper.detail.as_deref(), Some(refusal.as_str()));
    assert_eq!(notice(&s), Some(("VPN Connect can’t use the Helper", format!("{refusal}.").as_str(), "Reinstall Helper…", true)));
    assert!(!s.helper_notice.as_ref().unwrap().button.prominent);
    assert!(!connect_button(&s));

    let s = check(missing());
    let helper = &s.settings.helper;
    assert_eq!((helper.state.as_str(), helper.tone, helper.buttons[0].prominent), ("Not installed", Tone::Off, true));
    assert_eq!(helper.detail.as_deref(), Some("VPN Connect can’t connect without it"));
    assert_eq!(labels(&helper.buttons), [("Install…", true)]);
    let text = format!("VPN Connect needs it to create the tunnel. Installing asks for {asks}.");
    assert_eq!(notice(&s), Some(("The Helper isn’t installed", text.as_str(), "Install Helper…", true)));
    assert!(!connect_button(&s));
    assert_eq!(s.helper_notice.map(|n| (n.button.command, n.button.prominent)), Some((Command::InstallHelper, true)));
}

#[test]
fn without_profiles_the_notice_is_there_too() {
    let (shell, _mac) = open_on(home(&[]), missing());
    let s = shown(&shell);
    assert!(matches!(s.panel, Panel::Message { .. }));
    assert_eq!(notice(&s).map(|n| n.0), Some("The Helper isn’t installed"));
}

#[test]
fn connect_without_a_usable_helper_is_refused_also_away_from_the_button() {
    let dir = home(&[browser("alpha")]);
    let helper = FakeHelper::with_state(&dir.join("helper.sock"), idle());
    let (shell, mac) = open_on(dir, outdated());
    // O duplo clique e o Return na barra lateral não passam pelo botão.
    let s = perform(&shell, Command::Connect { profile_id: "alpha".into() });
    assert_eq!((header(&s).title.as_str(), status(&s, "alpha")), ("Not connected", None));

    // Com o Helper em dia, o mesmo comando chega a ele, e é o primeiro que chega.
    mac.set(running());
    shell.facade.reload();
    until_helper(&shell, "Running");
    shell.facade.perform(Command::Connect { profile_id: "alpha".into() });
    helper.wait_for("connect");
    assert_eq!(asked(&helper), ["connect"]);
}

#[test]
fn a_session_in_the_air_keeps_the_helper_where_it_is_and_says_why() {
    let dir = home(&[browser("alpha"), browser("mike")]);
    let helper = FakeHelper::with_state(&dir.join("helper.sock"), connected("alpha"));
    let (shell, mac) = open_on(dir, outdated());
    let s = shell.reached("the session", |s| header(s).title == "Connected");
    // Sobre o dono da Sessão não há aviso: não há Connect para explicar.
    assert_eq!(notice(&s), None);
    let h = &s.settings.helper;
    assert_eq!(labels(&h.buttons), [("Update…", false), ("Uninstall…", false)]);
    assert_eq!(h.hint.as_deref(), Some("Disconnect to change the Helper."));

    let s = select(&shell, "mike");
    // Com o Connect desligado, o subtítulo não promete o que ele faria.
    assert_eq!((connect_button(&s), header(&s).subtitle.as_str()), (false, "Not ready to connect."));
    let n = s.helper_notice.expect("why Connect is off");
    assert!(n.text.ends_with("\nDisconnect alpha before changing the Helper.") && !n.button.enabled, "{n:?}");

    // Recusadas pela fachada, não só pelos botões: a troca não começa e nada é instalado.
    for command in [Command::InstallHelper, Command::AskUninstallHelper, Command::UninstallHelper, Command::Connect { profile_id: "mike".into() }] {
        let s = perform(&shell, command);
        assert_eq!((s.settings.helper.progress.clone(), s.settings.helper.confirmation.clone(), status(&s, "alpha")), (None, None, Some(("Connected", Tone::Connected))));
    }
    assert_eq!((mac.calls(), asked(&helper)), (vec![], Vec::<String>::new()));
}

#[test]
fn a_session_opened_by_the_cli_before_its_event_arrives_is_not_dropped_either() {
    let dir = home(&[browser("alpha")]);
    let asked_status = std::sync::atomic::AtomicUsize::new(0);
    // O canal de eventos vê o Helper parado; a pergunta seguinte, a sessão que a CLI abriu.
    let _helper = FakeHelper::start(&dir.join("helper.sock"), idle(), move |req| match req["cmd"].as_str() {
        Some("status") if asked_status.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 => vec![response(connected("alpha"))],
        Some("status") => vec![current_state()],
        _ => vec![response(json!({}))],
    });
    let (shell, mac) = open_on(dir, running());
    // O canal já pediu o seu `status` quando a fachada soube que ele abriu.
    wait_for_requests(&_helper, "status", 1);
    perform(&shell, Command::InstallHelper);
    let s = shell.until("the refusal", |s| s.settings.helper.error.is_some());
    assert_eq!(s.settings.helper.error.as_deref(), Some("A session is active: disconnect before changing the Helper."));
    assert_eq!(mac.calls(), Vec::<&str>::new());
}

#[test]
fn install_runs_once_and_shows_it_is_running() {
    let (shell, mac) = open_on(home(&[profile("alpha")]), missing());
    let s = perform(&shell, Command::InstallHelper);
    let h = &s.settings.helper;
    assert_eq!((h.progress.as_deref(), labels(&h.buttons)), (Some("Installing the Helper…"), vec![("Install…", false)]));
    assert_eq!(h.announcement, h.progress);
    let text = per_system("Type your administrator password in the system dialog.", "Answer the Windows prompt for administrator permission.");
    assert_eq!((notice(&s), connect_button(&s)), (Some(("Installing the Helper…", text, "Install Helper…", false)), false));

    // O segundo clique, com o diálogo aberto.
    perform(&shell, Command::InstallHelper);
    mac.answer(Ok(()), running());
    let s = until_helper(&shell, "Running");
    assert_eq!((s.settings.helper.progress.as_deref(), s.settings.helper.error.as_deref(), notice(&s), connect_button(&s)), (None, None, None, true));
    assert_eq!(s.settings.helper.announcement.as_deref(), Some("The Helper was installed."));

    // Um segundo pedido estaria na fila antes desta checagem.
    mac.set(stopped());
    shell.facade.reload();
    until_helper(&shell, "Installed, but not running");
    assert_eq!(mac.calls(), ["install"]);
}

#[test]
fn a_cancelled_dialog_changes_nothing_and_says_so_until_the_next_try() {
    let (shell, mac) = open_on(home(&[profile("alpha")]), missing());
    perform(&shell, Command::InstallHelper);
    mac.answer(Err(AdminError::Cancelled("Installation cancelled by user".into())), missing());
    let s = shell.until("the line", |s| s.settings.helper.error.is_some());
    assert_eq!(s.settings.helper.state, "Not installed");
    assert_eq!(s.settings.helper.error.as_deref(), Some("Installation cancelled by user"));
    // O motivo é anunciado como erro, e não como fim de instalação.
    assert_eq!(s.settings.helper.announcement, None);
    assert!(notice(&s).is_some_and(|n| n.1.ends_with("\nInstallation cancelled by user") && n.3));

    // Uma releitura sem mudança não apaga a linha; a tentativa seguinte, sim.
    shell.facade.reload();
    assert!(shell.next().settings.helper.error.is_some());
    assert_eq!(perform(&shell, Command::InstallHelper).settings.helper.error, None);
    let long = format!("Installation failed: {}", "launchctl: Bootstrap failed. ".repeat(30));
    mac.answer(Err(AdminError::Failed(long.clone())), stopped());
    let s = shell.until("the failure", |s| s.settings.helper.error.is_some());
    assert_eq!((s.settings.helper.state.as_str(), s.settings.helper.error.as_deref()), ("Installed, but not running", Some(long.as_str())));
    // No painel vai um resumo, para o motivo não empurrar o Connect e o Profile para fora da tela.
    let text = notice(&s).expect("a notice").1;
    assert!(text.len() < 300 && text.contains("\nInstallation failed: ") && text.ends_with("\nOpen Settings to read the whole message."), "{text}");

    // Um Helper que mudou por fora torna a falha assunto passado.
    mac.set(running());
    shell.facade.reload();
    assert_eq!(until_helper(&shell, "Running").settings.helper.error, None);
}

#[test]
fn a_denied_elevation_changes_nothing_and_says_why() {
    let (shell, mac) = open_on(home(&[profile("alpha")]), missing());
    perform(&shell, Command::InstallHelper);
    mac.answer(Err(AdminError::ElevationDenied("Installation needs administrator permission, and it was refused".into())), missing());
    let s = shell.until("the line", |s| s.settings.helper.error.is_some());
    assert_eq!(s.settings.helper.state, "Not installed");
    assert_eq!(s.settings.helper.error.as_deref(), Some("Installation needs administrator permission, and it was refused"));
    assert_eq!((notice(&s).is_some_and(|n| n.3), connect_button(&s)), (true, false));
}

#[test]
fn uninstall_asks_first() {
    let (shell, mac) = open_on(home(&[profile("alpha")]), running());
    // Sem a pergunta aberta, confirmar não faz nada.
    assert_eq!(perform(&shell, Command::UninstallHelper).settings.helper.progress, None);

    let s = perform(&shell, Command::AskUninstallHelper);
    let asked = s.settings.helper.confirmation.expect("no confirmation");
    assert_eq!(
        (asked.title.as_str(), asked.message.as_str(), asked.cancel.as_str(), asked.confirm.as_str()),
        ("Uninstall the Helper?", "VPN Connect can’t connect until you install it again.", "Cancel", "Uninstall")
    );
    assert_eq!(perform(&shell, Command::CancelUninstallHelper).settings.helper.confirmation, None);

    perform(&shell, Command::AskUninstallHelper);
    let s = perform(&shell, Command::UninstallHelper);
    assert_eq!((s.settings.helper.confirmation.as_ref(), s.settings.helper.progress.as_deref()), (None, Some("Uninstalling the Helper…")));
    assert_eq!(notice(&s).map(|n| (n.0, n.2, n.3)), Some(("Uninstalling the Helper…", "Uninstall Helper…", false)));
    mac.answer(Ok(()), missing());
    let s = until_helper(&shell, "Not installed");
    assert_eq!((labels(&s.settings.helper.buttons), mac.calls()), (vec![("Install…", true)], vec!["uninstall"]));
    assert_eq!(s.settings.helper.announcement.as_deref(), Some("The Helper was removed."));
}

#[test]
fn a_cancelled_uninstall_leaves_the_helper_running() {
    let (shell, mac) = open_on(home(&[profile("alpha")]), running());
    perform(&shell, Command::AskUninstallHelper);
    perform(&shell, Command::UninstallHelper);
    mac.answer(Err(AdminError::Cancelled("Uninstall cancelled by user".into())), running());
    let s = shell.until("the line", |s| s.settings.helper.error.is_some());
    assert_eq!((s.settings.helper.state.as_str(), s.settings.helper.error.as_deref()), ("Running", Some("Uninstall cancelled by user")));
    assert_eq!((notice(&s), connect_button(&s)), (None, true));
}

#[test]
fn a_session_that_starts_closes_the_uninstall_question() {
    let dir = home(&[browser("alpha")]);
    let helper = FakeHelper::with_state(&dir.join("helper.sock"), idle());
    let (shell, mac) = open_on(dir, running());
    wait_for_requests(&helper, "status", 1);
    assert!(perform(&shell, Command::AskUninstallHelper).settings.helper.confirmation.is_some());
    helper.emit(connected("alpha"));
    let s = shell.reached("the session", |s| header(s).title == "Connected");
    assert_eq!(s.settings.helper.confirmation, None);
    // O Uninstall atrasado, do alerta que se fechou.
    assert_eq!(perform(&shell, Command::UninstallHelper).settings.helper.progress, None);
    assert_eq!(mac.calls(), Vec::<&str>::new());
}

#[test]
fn the_helper_is_checked_again_when_it_comes_and_goes_outside_the_app() {
    let dir = home(&[profile("alpha")]);
    let socket = dir.join("helper.sock");
    let (shell, mac) = open_on(dir, missing());

    // Instalado pela CLI: o canal de eventos abre.
    mac.set(running());
    let helper = FakeHelper::with_state(&socket, idle());
    until_helper(&shell, "Running");

    // Reiniciado em outra versão: o canal reabre. O `status` diz que o Helper já tem a conexão a derrubar.
    wait_for_requests(&helper, "status", 1);
    mac.set(outdated());
    helper.drop_connections();
    until_helper(&shell, "Update available");

    // Desinstalado pela CLI: o canal cai e não reabre.
    wait_for_requests(&helper, "status", 2);
    mac.set(missing());
    helper.vanish();
    until_helper(&shell, "Not installed");
}

/// Um instalador cuja checagem avisa que começou e só responde quando o teste manda.
fn slow_checks() -> (Installer, Receiver<()>, Sender<HelperStatus>) {
    let (start, started) = mpsc::channel();
    let (answers, inbox) = mpsc::channel::<HelperStatus>();
    let status = move || {
        let _ = start.send(());
        inbox.recv().unwrap_or_else(|_| missing())
    };
    (Installer { status: Box::new(status), ..unanswered_installer() }, started, answers)
}

#[test]
fn an_old_check_that_answers_late_does_not_cover_a_newer_one() {
    let dir = home(&[profile("alpha")]);
    let (installer, started, answers) = slow_checks();
    let keychain = file_keychain(&dir);
    let shell = Shell::open_with(dir, keychain, installer);
    assert_eq!(shell.next().settings.helper.state, CHECKING);
    started.recv_timeout(Duration::from_secs(5)).expect("the first check");
    // A segunda checagem é pedida com a primeira ainda sem resposta.
    shell.facade.reload();
    assert_eq!(shell.next().settings.helper.state, CHECKING);
    answers.send(missing()).unwrap();
    answers.send(running()).unwrap();
    assert_eq!(shell.next().settings.helper.state, "Not installed");
    assert_eq!(shell.next().settings.helper.state, "Running");
}

#[test]
fn an_enormous_name_of_the_session_owner_does_not_stretch_the_notice() {
    let long = VpnProfile { name: "x".repeat(400), ..browser("alpha") };
    let dir = home(&[long, browser("mike")]);
    let _helper = FakeHelper::with_state(&dir.join("helper.sock"), connected("alpha"));
    let (shell, _mac) = open_on(dir, outdated());
    shell.reached("the session", |s| header(s).title == "Connected");
    shell.facade.select_profile("mike".into());
    let s = shell.until("mike", |s| s.title == "mike");
    let text = notice(&s).expect("a notice").1;
    assert!(text.len() < 300 && text.contains('…'), "{text}");
}

#[test]
fn a_session_the_window_does_not_list_is_disconnected_from_the_notice() {
    // Excluído por fora (a 0.9.0 deixava), ou um profiles.json que não dá para ler.
    for unreadable in [false, true] {
        let dir = home(&[browser("alpha")]);
        if unreadable {
            std::fs::write(dir.join("profiles.json"), "{").unwrap();
        }
        let refused = std::sync::atomic::AtomicBool::new(true);
        let helper = FakeHelper::start(&dir.join("helper.sock"), connected("gone"), move |req| match req["cmd"].as_str() {
            Some("status") => vec![current_state()],
            Some("disconnect") if refused.swap(false, std::sync::atomic::Ordering::SeqCst) => vec![refusal("busy")],
            Some("disconnect") => vec![change_to(idle()), response(json!({}))],
            _ => vec![response(json!({}))],
        });
        let (shell, _mac) = open_on(dir, outdated());
        let disconnect = |s: &Snapshot| s.helper_notice.as_ref().is_some_and(|n| n.button.command == Command::Disconnect && n.button.enabled);
        let s = shell.reached("the way out", disconnect);
        let (title, text, label, _) = notice(&s).unwrap();
        assert_eq!((title, label), ("The Helper is out of date", "Disconnect"));
        assert!(text.ends_with("\nDisconnect the session before changing the Helper."), "{text}");

        // Recusado, o motivo aparece no próprio aviso: não há painel desse Profile.
        shell.facade.perform(Command::Disconnect);
        shell.until("the reason", |s| disconnect(s) && notice(s).unwrap().1.contains("\nCouldn’t disconnect: busy"));

        shell.facade.perform(Command::Disconnect);
        shell.until("the update", |s| notice(s).is_some_and(|n| (n.2, n.3) == ("Update Helper…", true)));
        assert_eq!(helper.commands().iter().filter(|c| *c == "disconnect").count(), 2);
    }
}

#[test]
fn a_helper_that_stopped_answering_can_be_replaced_even_with_a_session_known() {
    let dir = home(&[browser("alpha"), browser("mike")]);
    // Travado: o canal segue aberto com a Sessão, e as perguntas novas ficam sem resposta.
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let helper = FakeHelper::start(&dir.join("helper.sock"), connected("alpha"), move |req| match req["cmd"].as_str() {
        Some("status") if asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0 => vec![hang_up()],
        Some("status") => vec![current_state()],
        _ => vec![response(json!({}))],
    });
    let (shell, mac) = open_on(dir, stopped());
    wait_for_requests(&helper, "status", 1);
    let s = shell.reached("the session", |s| header(s).title == "Connected");
    let h = &s.settings.helper;
    assert_eq!((labels(&h.buttons), h.hint.as_deref()), (vec![("Reinstall…", true), ("Uninstall…", true)], None));

    let s = select(&shell, "mike");
    let (_, text, label, enabled) = notice(&s).expect("a notice");
    assert_eq!((label, enabled), ("Reinstall Helper…", true));
    assert!(!text.contains("Disconnect"), "{text}");

    perform(&shell, Command::InstallHelper);
    mac.answer(Ok(()), stopped());
    shell.until("the install to end", |s| s.settings.helper.progress.is_none());
    assert!(perform(&shell, Command::AskUninstallHelper).settings.helper.confirmation.is_some());
    perform(&shell, Command::UninstallHelper);
    mac.answer(Ok(()), missing());
    until_helper(&shell, "Not installed");
    assert_eq!(mac.calls(), ["install", "uninstall"]);
}

#[test]
fn the_event_channel_does_not_wait_out_its_backoff_after_an_install() {
    let dir = home(&[browser("alpha")]);
    let socket = dir.join("helper.sock");
    let (mac, installer) = Mac::new(missing());
    let keychain = file_keychain(&dir);
    // O canal esperaria uma hora entre as tentativas: só o fim da instalação o acorda.
    let (waiting, waits) = mpsc::channel();
    let patience: Patience = Box::new(move |_| {
        let _ = waiting.send(());
        Duration::from_secs(3600)
    });
    let shell = Shell::open_patient(dir, keychain, installer, patience);
    waits.recv_timeout(Duration::from_secs(5)).expect("the channel to fail once");
    until_helper(&shell, "Not installed");

    perform(&shell, Command::InstallHelper);
    let helper = FakeHelper::with_state(&socket, idle());
    mac.answer(Ok(()), running());
    until_helper(&shell, "Running");
    // Só o canal de eventos conta a Sessão.
    helper.emit(connected("alpha"));
    shell.reached("the session", |s| header(s).title == "Connected");
}

#[test]
fn checks_do_not_pile_up_ahead_of_an_install() {
    let (installer, started, answers) = slow_checks();
    let (install, installed) = mpsc::channel();
    let step = move || {
        let _ = install.send(());
        Ok(())
    };
    let installer = Installer { install: Box::new(step), ..installer };
    let dir = home(&[profile("alpha")]);
    let keychain = file_keychain(&dir);
    let shell = Shell::open_with(dir, keychain, installer);
    let check = || started.recv_timeout(Duration::from_secs(5)).expect("a check");
    check();
    answers.send(missing()).unwrap();
    until_helper(&shell, "Not installed");

    // Uma checagem em curso e três voltas à janela.
    shell.facade.reload();
    check();
    for _ in 0..3 {
        shell.facade.reload();
    }
    shell.facade.perform(Command::InstallHelper);
    shell.until("the install to be asked", |s| s.settings.helper.progress.is_some());
    // A instalação passa depois da que corre e de uma só à espera.
    answers.send(missing()).unwrap();
    check();
    answers.send(missing()).unwrap();
    installed.recv_timeout(Duration::from_secs(5)).expect("the install waited behind a queue of checks");
    answers.send(running()).unwrap();
    until_helper(&shell, "Running");
}

#[test]
fn a_check_that_found_no_answer_is_repeated_once() {
    let (shell, mac) = open_on(home(&[profile("alpha")]), stopped());
    mac.read();
    assert!(!connect_button(&shown(&shell)));
    // A checagem pode só ter vencido o prazo: sem a pessoa fazer nada, pergunta de novo.
    let (wait, expire) = shell.timer();
    assert_eq!(wait, Duration::from_secs(5));
    mac.set(running());
    expire();
    mac.read();
    assert!(connect_button(&until_helper(&shell, "Running")));

    mac.set(stopped());
    shell.facade.reload();
    mac.read();
    until_helper(&shell, "Installed, but not running");
    let (_, expire) = shell.timer();
    expire();
    mac.read();
    // A repetição não pede outra. O marco é a checagem seguinte, que já vê o Helper de volta.
    mac.set(running());
    shell.facade.reload();
    until_helper(&shell, "Running");
    shell.assert_no_timer();
}

#[test]
fn trusting_a_certificate_without_a_usable_helper_saves_it_and_says_so() {
    let dir = home(&[browser("alpha")]);
    let helper = FakeHelper::with_state(&dir.join("helper.sock"), idle());
    let (shell, mac) = open_on(dir, running());
    wait_for_requests(&helper, "status", 1);
    shell.facade.perform(Command::Connect { profile_id: "alpha".into() });
    wait_for_requests(&helper, "connect", 1);
    helper.emit(untrusted(&digest("9f")));
    let request = shell.until_request();
    // Com a sheet aberta, o Helper deixa de servir.
    mac.set(outdated());
    shell.facade.reload();
    until_helper(&shell, "Update available");

    shell.facade.trust_certificate(request.id);
    let s = shell.until("the sheet to close", |s| s.request.is_none());
    assert_eq!(trusted(&shell, "alpha"), [digest("9f")]);
    assert_eq!(header(&s).subtitle, "The certificate was saved. Connect once the Helper is ready.");
    assert_eq!((notice(&s).map(|n| n.0), connect_button(&s)), (Some("The Helper is out of date"), false));
    assert_eq!(connects(&helper).len(), 1);
}

#[test]
fn the_button_of_the_notice_keeps_its_name_while_it_runs() {
    let (shell, _mac) = open_on(home(&[profile("alpha")]), outdated());
    let s = perform(&shell, Command::InstallHelper);
    assert_eq!(notice(&s).map(|n| (n.2, n.3)), Some(("Update Helper…", false)));
}
