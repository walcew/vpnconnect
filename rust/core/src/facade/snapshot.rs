//! O [`Snapshot`]: tudo o que a janela desenha, com os textos prontos.

use chrono::{DateTime, Local};

use super::editor::{Editor, ProfileEditor};
use super::from_file::{panel_texts, sign_in_method};
use super::menu::{menu, Menu};
use super::session::{Asking, Before, Session, Status, Up};
use super::settings::{Holder, Settings, SettingsPanel};
use crate::models::{is_web_url, AuthType, Engine, LoginOption, VpnProfile};
use crate::profile_file;
use crate::wording::this_computer;

/// Tudo o que a janela desenha.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Snapshot {
    pub title: String,
    pub sidebar_title: String,
    /// Na ordem de criação.
    pub profiles: Vec<ProfileRow>,
    pub selected_id: Option<String>,
    pub panel: Panel,
    pub new_profile: PanelButton,
    /// Edita o Profile selecionado; desabilitado sem um.
    pub edit: PanelButton,
    /// Só existe um por vez, e é do login em curso.
    pub request: Option<LoginRequest>,
    /// O código do último pedido está no gateway, que pode recusá-lo e pedir outro: a casca que não quer fechar
    /// o pedido até lá mostra este texto nele. O Cancel dele ainda vale.
    pub checking_code: Option<String>,
    /// A sheet de Profile aberta. Um login pode pedir algo com ela aberta: o pedido vai por cima.
    pub editor: Option<ProfileEditor>,
    /// Por que o Connect está desligado pelo Helper, com o que fazer; vai no topo do painel.
    pub helper_notice: Option<Notice>,
    pub settings: SettingsPanel,
    /// O item na barra de menus, que segue lá com a janela fechada.
    pub menu: Menu,
    /// Os menus do app.
    pub commands: AppCommands,
}

/// Os comandos dos menus do app. Connect, Edit, Export e Delete valem para o Profile selecionado.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct AppCommands {
    pub new_profile: PanelButton,
    pub import_profile: PanelButton,
    pub connect: PanelButton,
    /// O da Sessão ou do login, seja qual for o Profile selecionado.
    pub disconnect: PanelButton,
    pub edit: PanelButton,
    pub export: PanelButton,
    pub delete: PanelButton,
    pub show_log: PanelButton,
}

/// O que um login pede à pessoa antes de seguir.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct LoginRequest {
    /// Volta em cada resposta: a de um pedido que já passou é ignorada.
    pub id: u64,
    pub title: String,
    pub message: String,
    /// Por que a resposta anterior não saiu.
    pub error: Option<String>,
    pub input: LoginInput,
    pub cancel: String,
    pub confirm: String,
}

#[derive(Debug, Clone, PartialEq, uniffi::Enum)]
pub enum LoginInput {
    /// Um código a digitar, devolvido em `Facade::submit_code`. Com `hidden`, ele não aparece enquanto se digita.
    Code { label: String, placeholder: String, hidden: bool },
    /// A impressão digital inteira, para conferir antes de `Facade::trust_certificate`.
    Certificate { label: String, fingerprint: String },
    /// Uma das opções, com a primeira já marcada, devolvida em `Facade::choose_login_option`. Nunca vazia.
    Choice { label: String, options: Vec<LoginOption> },
}

/// Se o código digitado pode ser enviado, e o que há de errado nele.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct CodeCheck {
    pub ready: bool,
    pub problem: Option<String>,
}

/// A regra do Helper para o código: até 256 caracteres de ASCII visível ou espaço.
#[uniffi::export]
pub fn check_code(code: String) -> CodeCheck {
    let code = code.trim();
    let valid = code.len() <= 256 && code.bytes().all(|b| b.is_ascii_graphic() || b == b' ');
    CodeCheck {
        ready: valid && !code.is_empty(),
        problem: (!valid).then(|| "Use only letters, numbers and symbols, up to 256 characters.".into()),
    }
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct ProfileRow {
    pub id: String,
    pub name: String,
    pub host: String,
    pub engine: Engine,
    /// Só no Profile da Sessão, ou da última tentativa: vai no lugar do host.
    pub status: Option<RowStatus>,
    /// A linha lida pelo leitor de tela.
    pub spoken_label: String,
    pub menu: RowMenu,
}

/// O menu de contexto de uma linha, que age sobre o Profile dela.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct RowMenu {
    /// Connect ou Disconnect.
    pub session: PanelButton,
    pub edit: PanelButton,
    pub export: PanelButton,
    pub delete: PanelButton,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct RowStatus {
    pub text: String,
    pub tone: Tone,
}

/// O tom de um estado, que a casca traduz em cor e símbolo, sempre ao lado do texto.
#[derive(Debug, Clone, Copy, PartialEq, uniffi::Enum)]
pub enum Tone {
    Off,
    /// Em andamento, ou à espera de alguém.
    Busy,
    Connected,
    Failed,
}

#[derive(Debug, Clone, PartialEq, uniffi::Enum)]
pub enum Panel {
    /// O Profile selecionado: o estado, com o que dá para fazer agora, a Sessão dele, se está no ar, e
    /// os dados dele.
    Profile { header: PanelHeader, session: Option<SessionPanel>, section: InfoSection },
    /// Sem Profile para mostrar: por que, e o que fazer.
    Message { title: String, text: String, button: Option<PanelButton> },
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct PanelHeader {
    pub tone: Tone,
    pub title: String,
    pub subtitle: String,
    /// O subtítulo envelhece: ver [`TimeText`].
    pub subtitle_time: Option<TimeText>,
    /// Por que o Disconnect da Sessão no ar não saiu: vai sob o subtítulo, que segue com a duração.
    pub error: Option<String>,
    pub buttons: Vec<PanelButton>,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct PanelButton {
    pub label: String,
    pub enabled: bool,
    pub command: Command,
    /// O que o estado pede: a casca o destaca.
    pub prominent: bool,
}

/// O que um botão pede. A casca o devolve em `Facade::perform` como o recebeu.
#[derive(Debug, Clone, PartialEq, uniffi::Enum)]
pub enum Command {
    Connect { profile_id: String },
    /// Encerra a Sessão ou cancela o login em curso.
    Disconnect,
    /// Desiste do login deste Profile, tenha ou não saído para o Helper. Numa troca, a Sessão que já está
    /// terminando não volta.
    CancelConnect { profile_id: String },
    /// Abre de novo o navegador no login deste Profile.
    OpenBrowser { profile_id: String },
    /// Abre a janela de Log. É a casca quem abre: a fachada não tem o que fazer com ele.
    ShowLog,
    NewProfile,
    /// Escolher um Arquivo de Profile e entregá-lo a `Facade::import_profile`. Quem abre o seletor é a casca: a
    /// fachada não tem o que fazer com ele.
    ImportProfile,
    /// Escolher onde gravar, com este nome sugerido, e entregar o caminho a `Facade::export_profile`. Também é da
    /// casca.
    ExportProfile { profile_id: String, file_name: String },
    /// `focus_networks`: para escolher as redes que passam pela VPN.
    EditProfile { profile_id: String, focus_networks: bool },
    /// Abre a sheet do Profile já na confirmação da exclusão; o Cancel dela fecha a sheet.
    DeleteProfile { profile_id: String },
    /// Liga ou desliga a Reconexão automática, gravando na hora.
    SetAutoReconnect { on: bool },
    /// Liga ou desliga o DNS fallback, gravando na hora.
    SetDnsFallback { on: bool },
    /// Instala, atualiza ou reinstala o Helper: o sistema pede a senha de administrador.
    InstallHelper,
    /// Abre a confirmação do Uninstall.
    AskUninstallHelper,
    CancelUninstallHelper,
    /// Só vale com a confirmação aberta.
    UninstallHelper,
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
    /// O valor envelhece: ver [`TimeText`].
    pub time: Option<TimeText>,
}

/// A Sessão no ar do Profile selecionado. A banda dela vem à parte, por [`super::Throughput`].
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct SessionPanel {
    /// Só em full tunnel.
    pub notice: Option<Notice>,
    pub section: InfoSection,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Notice {
    pub title: String,
    pub text: String,
    pub button: PanelButton,
}

/// Um texto que muda só com o passar do tempo, em Unix segundos. Em vez de um snapshot a cada mudança, a
/// casca o pede de novo a [`time_text`] enquanto a janela está aberta.
#[derive(Debug, Clone, Copy, PartialEq, uniffi::Enum)]
pub enum TimeText {
    /// "Since 09:12 · 01:42:17": o começo, com o dia se não for hoje, e há quanto tempo. Muda a cada segundo,
    /// e o `value` junto dele fica só no começo, para o snapshot não mudar sozinho.
    Since { at: i64 },
    /// "Today, 09:12", ou a data completa.
    ConnectedSince { at: i64 },
    /// A hora da expiração e o que falta para ela.
    Expires { at: i64 },
}

#[uniffi::export]
pub fn time_text(time: TimeText) -> String {
    time_text_at(time, Local::now())
}

pub(super) fn time_text_at(time: TimeText, now: DateTime<Local>) -> String {
    let (TimeText::Since { at } | TimeText::ConnectedSince { at } | TimeText::Expires { at }) = time;
    let at = local(at);
    match time {
        TimeText::Since { at: since } => format!("{} · {}", since_text(at, now), duration((now.timestamp() - since).max(0))),
        TimeText::ConnectedSince { .. } => {
            let format = if at.date_naive() == now.date_naive() { "Today, %H:%M" } else { "%b %-d, %Y, %H:%M" };
            at.format(format).to_string()
        }
        TimeText::Expires { .. } => format!("{} ({})", short_time(at, now), time_left((at - now).num_seconds())),
    }
}

/// A hora, com o dia se não for hoje.
fn short_time(at: DateTime<Local>, now: DateTime<Local>) -> String {
    at.format(if at.date_naive() == now.date_naive() { "%H:%M" } else { "%b %-d, %H:%M" }).to_string()
}

fn since_text(at: DateTime<Local>, now: DateTime<Local>) -> String {
    format!("Since {}", short_time(at, now))
}

fn local(at: i64) -> DateTime<Local> {
    DateTime::from_timestamp(at, 0).unwrap_or_default().with_timezone(&Local)
}

/// HH:MM:SS, com as horas passando de 99 sem virar dias.
// shortcut: sai do relógio de parede, que conta o sono do Mac e ignora fuso e horário de verão, mas um acerto
// manual do relógio desloca a duração (nunca abaixo de zero); um relógio monotônico pediria código por sistema.
fn duration(secs: i64) -> String {
    format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

/// O que falta, em minutos inteiros já completos.
fn time_left(secs: i64) -> String {
    let minutes = secs / 60;
    let (days, hours, minutes) = (minutes / 1440, minutes / 60 % 24, minutes % 60);
    match (days, hours, minutes) {
        _ if secs <= 0 => "now".into(),
        (0, 0, 0) => "in less than 1 min".into(),
        (0, 0, m) => format!("in {m} min"),
        (0, h, 0) => format!("in {h} h"),
        (0, h, m) => format!("in {h} h {m} min"),
        (d, 0, _) => format!("in {d} d"),
        (d, h, _) => format!("in {d} d {h} h"),
    }
}

const PUSH_HINT: &str = "Waiting for authentication. If your gateway uses FortiToken push, approve it on your phone.";

pub(super) const UNREADABLE: &str = "Couldn’t read your Profiles";
pub(super) const NO_PROFILES: &str = "No Profiles yet";

/// `push_hint` é o Profile cujo login já passou do prazo da dica do push.
pub(super) fn snapshot(
    profiles: Result<&[VpnProfile], &String>,
    selected_id: Option<&str>,
    session: &Session,
    push_hint: Option<&str>,
    editor: Option<&Editor>,
    settings: &Settings,
) -> Snapshot {
    let list = profiles.unwrap_or_default();
    let selected = list.iter().find(|p| Some(p.id.as_str()) == selected_id);
    let sheet_opens = can_open_editor(editor, session);
    let new_profile = PanelButton { enabled: sheet_opens, ..button("New Profile", Command::NewProfile) };
    let blocked = settings.blocks_connect();
    let holder = session.holder();
    let held_by = holder.map(|id| match list.iter().find(|p| p.id == id) {
        Some(p) => Holder::Listed(&p.name),
        None => Holder::Unlisted {
            leaving: session.live().is_some_and(|(_, status)| matches!(status, Status::Disconnecting)),
            error: session.disconnect_error().filter(|e| e.owner == id).map(|e| e.reason.as_str()),
        },
    });
    let menu = menu(profiles, session, editor, settings);
    let rows: Vec<_> = list.iter().map(|p| row(p, session, blocked, sheet_opens)).collect();
    let commands = app_commands(selected, session, blocked, sheet_opens, new_profile.clone(), menu.disconnect.clone());
    let panel = match (selected, profiles) {
        (Some(p), _) => {
            let header = header(p, list, session, push_hint == Some(p.id.as_str()), blocked);
            Panel::Profile { header, session: session_panel(p, session, sheet_opens), section: profile_section(p) }
        }
        (None, Err(e)) => Panel::Message { title: UNREADABLE.into(), text: e.clone(), button: None },
        (None, Ok(_)) => Panel::Message {
            title: NO_PROFILES.into(),
            text: "A Profile keeps the gateway address and how you sign in. Add one to connect.".into(),
            button: Some(PanelButton { prominent: true, ..new_profile.clone() }),
        },
    };
    // Só onde há um Connect a explicar: sobre o dono da Sessão, o aviso não ajuda em nada.
    let explains = match &panel {
        Panel::Profile { header, .. } => header.buttons.iter().any(|b| matches!(b.command, Command::Connect { .. })),
        Panel::Message { .. } => true,
    };
    Snapshot {
        title: selected.map_or("VPN Connect", |p| &p.name).into(),
        sidebar_title: "Profiles".into(),
        profiles: rows,
        request: session.asking().map(|asking| login_request(asking, list)),
        checking_code: session.checking_code().map(|_| "Checking the code…".into()),
        editor: editor.map(|e| e.view(list.iter().find(|p| p.id == e.profile_id), session.uses(&e.profile_id))),
        selected_id: selected.map(|p| p.id.clone()),
        panel,
        new_profile,
        helper_notice: settings.notice(held_by).filter(|_| explains),
        settings: settings.view(holder.is_some()),
        menu,
        edit: PanelButton { label: "Edit".into(), ..commands.edit.clone() },
        commands,
    }
}

/// O Connect, o Edit e o Delete valem como no menu de contexto do Profile selecionado.
fn app_commands(
    selected: Option<&VpnProfile>,
    session: &Session,
    blocked: bool,
    sheet_opens: bool,
    new_profile: PanelButton,
    disconnect: PanelButton,
) -> AppCommands {
    let connect = selected
        .map(|p| session_item(p, session, blocked, sheet_opens))
        .filter(|item| matches!(item.command, Command::Connect { .. }))
        .unwrap_or_else(|| {
            let profile_id = selected.map(|p| p.id.clone()).unwrap_or_default();
            PanelButton { enabled: false, ..button("Connect", Command::Connect { profile_id }) }
        });
    AppCommands {
        new_profile,
        import_profile: PanelButton { enabled: sheet_opens, ..button("Import Profile…", Command::ImportProfile) },
        connect,
        disconnect,
        edit: edit_button("Edit Profile…", selected, sheet_opens),
        export: export_button("Export Profile…", selected, sheet_opens),
        delete: delete_button("Delete Profile…", selected, session, sheet_opens),
        show_log: button("Show Log", Command::ShowLog),
    }
}

/// Sem um Profile, ou com uma sheet ou um pedido no ar, desligado.
fn edit_button(label: &str, profile: Option<&VpnProfile>, sheet_opens: bool) -> PanelButton {
    let profile_id = profile.map(|p| p.id.clone()).unwrap_or_default();
    let command = Command::EditProfile { profile_id, focus_networks: false };
    PanelButton { enabled: sheet_opens && profile.is_some(), ..button(label, command) }
}

/// Como o Edit: o que está digitado numa sheet ainda não é do Profile. Desligado também no OpenVPN, que não tem Arquivo
/// de Profile.
fn export_button(label: &str, profile: Option<&VpnProfile>, sheet_opens: bool) -> PanelButton {
    let (profile_id, file_name) = profile.map(|p| (p.id.clone(), profile_file::name(&p.name))).unwrap_or_default();
    PanelButton { enabled: sheet_opens && profile.is_some_and(|p| profile_file::shareable(p.engine)), ..button(label, Command::ExportProfile { profile_id, file_name }) }
}

/// Como o Edit, e desligado também no Profile em uso.
fn delete_button(label: &str, profile: Option<&VpnProfile>, session: &Session, sheet_opens: bool) -> PanelButton {
    let command = Command::DeleteProfile { profile_id: profile.map(|p| p.id.clone()).unwrap_or_default() };
    PanelButton { enabled: sheet_opens && profile.is_some_and(|p| !session.uses(&p.id)), ..button(label, command) }
}

/// Uma sheet por vez, e nunca por baixo de um pedido de login.
pub(super) fn can_open_editor(editor: Option<&Editor>, session: &Session) -> bool {
    editor.is_none() && session.asking().is_none()
}

pub(super) fn button(label: &str, command: Command) -> PanelButton {
    // O Connect é o botão principal.
    let prominent = matches!(command, Command::Connect { .. });
    PanelButton { label: label.into(), enabled: true, command, prominent }
}

fn login_request(asking: Asking, profiles: &[VpnProfile]) -> LoginRequest {
    let id = asking.id();
    let code = |hidden| LoginInput::Code { label: "Code".into(), placeholder: "123456".into(), hidden };
    let (title, message, error, input, confirm) = match asking {
        Asking::Otp(_, to) => {
            let challenge = to.openvpn.as_ref().and_then(|o| o.static_challenge.as_ref());
            let message = match challenge {
                // O texto do arquivo primeiro, como o do gateway.
                Some(c) => format!("{}\nSigning in to {}.", c.text, to.name),
                None => format!("Enter the code from your authenticator app to connect to {}.", to.name),
            };
            ("One-time password", message, None, code(challenge.is_some_and(|c| !c.echo)), "Connect")
        }
        Asking::Code { profile_id, prompt, hidden, error, .. } => {
            let name = profiles.iter().find(|p| p.id == profile_id).map_or("this Profile", |p| &p.name);
            // O texto do gateway primeiro: um nome comprido não o empurra para fora da vista.
            let message = format!("{prompt}\nSigning in to {name}.");
            ("Enter the code from the gateway", message, error.map(str::to_string), code(hidden), "Continue")
        }
        Asking::Certificate { profile_id, digest, host, .. } => {
            let profile = profiles.iter().find(|p| p.id == profile_id);
            let message = certificate_message(host, profile, digest);
            let input = LoginInput::Certificate { label: "SHA-256 fingerprint".into(), fingerprint: fingerprint(digest) };
            ("Trust this gateway’s certificate?", message, None, input, "Trust and Connect")
        }
        Asking::LoginOption(_, to, options) => {
            let how = match to.auth_type {
                AuthType::Saml => "an identity provider",
                AuthType::Password | AuthType::Certificate => "a password",
            };
            let message = format!("{} offers more than one way to sign in with {how}. Your choice is saved once you’re connected.", to.host);
            let input = LoginInput::Choice { label: "Login options".into(), options: options.to_vec() };
            ("Choose a login option", message, None, input, "Connect")
        }
    };
    LoginRequest { id, title: title.into(), message, error, input, cancel: "Cancel".into(), confirm: confirm.into() }
}

/// Em pares, oito por linha: a quebra automática cortaria um par ao meio, ruim de conferir.
pub(super) fn fingerprint(digest: &str) -> String {
    let pairs: Vec<_> = digest.as_bytes().chunks(2).map(String::from_utf8_lossy).collect();
    let lines: Vec<_> = pairs.chunks(8).map(|line| line.join(":")).collect();
    lines.join(":\n").to_uppercase()
}

/// Quem já confia num certificado precisa saber que este é outro.
fn certificate_message(host: &str, profile: Option<&VpnProfile>, digest: &str) -> String {
    let changed = profile.is_some_and(|p| !p.trusted_certs.is_empty() && !p.trusted_certs.iter().any(|t| t == digest));
    let what = if changed {
        concat!(
            "a certificate that is not the one this Profile trusts, and ",
            this_computer!(),
            " can’t verify it. The gateway may have a new one, or someone may be intercepting the connection."
        )
    } else {
        concat!("a certificate ", this_computer!(), " can’t verify.")
    };
    format!("{host} presented {what} Trust it only if the fingerprint matches the one your administrator gave you.")
}

fn row(p: &VpnProfile, session: &Session, blocked: bool, sheet_opens: bool) -> ProfileRow {
    let status = session.status_of(&p.id).and_then(|status| row_status(&status));
    let state = status.as_ref().map_or("Not connected", |s| &s.text);
    ProfileRow {
        id: p.id.clone(),
        name: p.name.clone(),
        host: p.host.clone(),
        engine: p.engine,
        spoken_label: format!("{}, {}, {state}", p.name, engine_label(p.engine)),
        status,
        menu: row_menu(p, session, blocked, sheet_opens),
    }
}

fn row_menu(p: &VpnProfile, session: &Session, blocked: bool, sheet_opens: bool) -> RowMenu {
    RowMenu {
        session: session_item(p, session, blocked, sheet_opens),
        edit: edit_button("Edit…", Some(p), sheet_opens),
        export: export_button("Export…", Some(p), sheet_opens),
        delete: delete_button("Delete…", Some(p), session, sheet_opens),
    }
}

/// O Connect ou Disconnect dos menus. Uma sheet cobre o Connect; desistir e desconectar seguem valendo.
fn session_item(p: &VpnProfile, session: &Session, blocked: bool, sheet_opens: bool) -> PanelButton {
    match session_button(p, session.status_of(&p.id).as_ref(), blocked, "Disconnect") {
        Some(b) if matches!(b.command, Command::Connect { .. }) => PanelButton { enabled: sheet_opens && b.enabled, ..b },
        Some(b) => b,
        // Já desconectando.
        None => PanelButton { enabled: false, ..button("Disconnect", Command::Disconnect) },
    }
}

fn row_status(status: &Status) -> Option<RowStatus> {
    let text = match status {
        Status::Waiting | Status::Connecting => "Connecting…",
        Status::WaitingSignIn(_) => "Waiting for sign-in…",
        Status::WaitingApproval => "Waiting for approval…",
        Status::WaitingCode => "Waiting for code…",
        Status::Connected(_) => "Connected",
        Status::Reconnecting(_) => "Reconnecting…",
        Status::Disconnecting => "Disconnecting…",
        Status::Failed(_) => "Couldn’t connect",
        Status::Dropped(at, _) => return Some(RowStatus { text: format!("Tunnel dropped · {at}"), tone: tone(status) }),
        Status::Expired(at, _) => return Some(RowStatus { text: format!("Session expired · {at}"), tone: tone(status) }),
        Status::Ended(_) => return None,
    };
    Some(RowStatus { text: text.into(), tone: tone(status) })
}

pub(super) fn tone(status: &Status) -> Tone {
    match status {
        Status::Connected(_) => Tone::Connected,
        Status::Failed(_) | Status::Dropped(..) => Tone::Failed,
        Status::Expired(..) | Status::Ended(_) => Tone::Off,
        Status::Waiting
        | Status::Connecting
        | Status::WaitingSignIn(_)
        | Status::WaitingApproval
        | Status::WaitingCode
        | Status::Reconnecting(_)
        | Status::Disconnecting => Tone::Busy,
    }
}

fn header(p: &VpnProfile, profiles: &[VpnProfile], session: &Session, push_hint: bool, blocked: bool) -> PanelHeader {
    let name_of = |id: &str| profiles.iter().find(|p| p.id == id).map(|p| p.name.as_str());
    // Com o Connect desligado não há o que avisar: o motivo está no aviso do Helper.
    let warning = || connect_warning(name_of, session).filter(|_| !blocked);
    // Um motivo não tira o aviso: o Connect daqui ainda encerra a Sessão de outro Profile.
    let with_warning = |reason: String| match warning() {
        Some(warning) => format!("{reason}\n{warning}"),
        None => reason,
    };
    let (mut subtitle_time, mut error) = (None, None);
    let status = session.status_of(&p.id);
    let buttons = header_buttons(p, status.as_ref(), blocked);
    let (tone, title, mut subtitle) = match status {
        None => {
            let ready = if blocked { "Not ready to connect." } else { "Ready to connect." };
            let subtitle = warning().unwrap_or_else(|| ready.into());
            (Tone::Off, "Not connected", subtitle)
        }
        Some(status) => {
            let (title, subtitle) = match &status {
                Status::Waiting => ("Connecting…", waiting(p, name_of, session)),
                Status::Connecting => {
                    let signing = format!("Signing in to {}", p.host);
                    ("Connecting…", if push_hint { format!("{signing}\n{PUSH_HINT}") } else { signing })
                }
                Status::WaitingSignIn(url) => {
                    let subtitle = if is_web_url(url) {
                        format!("Finish signing in to {} in your browser.", p.name)
                    } else {
                        "The gateway sent a sign-in address that is not a web page, so it was not opened.".into()
                    };
                    ("Waiting for sign-in", subtitle)
                }
                Status::WaitingApproval => ("Waiting for approval on your phone", format!("Approve the FortiToken push to sign in to {}.", p.name)),
                Status::WaitingCode => ("Connecting…", format!("{} is waiting for a code.", p.host)),
                Status::Connected(up) => {
                    let at = up.since.timestamp();
                    subtitle_time = Some(TimeText::Since { at });
                    ("Connected", since_text(local(at), Local::now()))
                }
                Status::Reconnecting(before) => ("Reconnecting…", reconnecting(&p.host, before.as_ref())),
                Status::Disconnecting => ("Disconnecting…", format!("Ending the session with {}", p.host)),
                Status::Failed(reason) => ("Couldn’t connect", with_warning(reason.to_string())),
                Status::Dropped(at, why) => {
                    let what = format!("The tunnel dropped at {at}.");
                    ("Not connected", with_warning(ending(what, *why, "Connect to start a new session.")))
                }
                Status::Expired(at, why) => {
                    let what = format!("The session expired at {at}.");
                    ("Not connected", with_warning(ending(what, *why, "Connect to sign in again.")))
                }
                Status::Ended(reason) => ("Not connected", reason.to_string()),
            };
            (tone(&status), title, subtitle)
        }
    };
    if let Some(e) = session.disconnect_error().filter(|e| e.asked_on == p.id) {
        let refusal = if e.owner == p.id {
            format!("Couldn’t disconnect: {}", e.reason)
        } else {
            with_warning(format!("Couldn’t disconnect {}: {}", name_of(&e.owner).unwrap_or("the other Profile"), e.reason))
        };
        // Com o começo e a duração no subtítulo (a Sessão deste Profile no ar), a recusa vai abaixo deles.
        if subtitle_time.is_some() {
            error = Some(refusal);
        } else {
            subtitle = refusal;
        }
    }
    PanelHeader { tone, title: title.into(), subtitle, subtitle_time, error, buttons }
}

/// A ação da Sessão que um Profile oferece, no painel e nos menus: conectar, desconectar, desistir do login
/// ou, enquanto ela desconecta, nenhuma. `gives_up` é o rótulo de desistir: Cancel no painel, Disconnect nos menus.
fn session_button(p: &VpnProfile, status: Option<&Status>, blocked: bool, gives_up: &str) -> Option<PanelButton> {
    let profile_id = p.id.clone();
    Some(match status {
        None | Some(Status::Failed(_) | Status::Dropped(..) | Status::Expired(..) | Status::Ended(_)) => {
            PanelButton { enabled: !blocked, ..button("Connect", Command::Connect { profile_id }) }
        }
        Some(Status::Connected(_) | Status::Reconnecting(_)) => button("Disconnect", Command::Disconnect),
        Some(Status::Disconnecting) => return None,
        Some(Status::Waiting | Status::Connecting | Status::WaitingSignIn(_) | Status::WaitingApproval | Status::WaitingCode) => {
            button(gives_up, Command::CancelConnect { profile_id })
        }
    })
}

fn header_buttons(p: &VpnProfile, status: Option<&Status>, blocked: bool) -> Vec<PanelButton> {
    let before = match status {
        // Fim anormal: o log diz o que houve. O disconnect pedido não deixa fim nenhum.
        Some(Status::Failed(_) | Status::Dropped(..) | Status::Expired(_, Some(_)) | Status::Ended(_)) => {
            Some(button("Show Log", Command::ShowLog))
        }
        Some(Status::WaitingSignIn(url)) if is_web_url(url) => {
            Some(button("Open Browser Again", Command::OpenBrowser { profile_id: p.id.clone() }))
        }
        _ => None,
    };
    before.into_iter().chain(session_button(p, status, blocked, "Cancel")).collect()
}

/// O fim de uma Sessão: de uma reconexão que desistiu, o motivo do Helper vai no lugar do convite a
/// conectar, que com a senha salva recusada levaria a repeti-la.
fn ending(what: String, why: Option<&str>, next: &str) -> String {
    match why {
        Some(why) => format!("{what}\n{why}"),
        None => format!("{what} {next}"),
    }
}

/// Não promete a volta, nem como: o Helper reabre o túnel ou refaz o login, e desiste se precisar de gente.
fn reconnecting(host: &str, before: Option<&Before>) -> String {
    let trying = format!("Trying to reconnect to {host}.");
    let Some(before) = before else { return trying };
    let (what, at) = match before.expired() {
        Some(due) => ("The session expired", due),
        None => ("The tunnel dropped", before.at),
    };
    format!("{what} at {}. {trying}", at.format("%H:%M"))
}

/// O que o Connect que ainda não saiu espera.
fn waiting<'a>(p: &VpnProfile, name_of: impl Fn(&str) -> Option<&'a str>, session: &Session) -> String {
    if matches!(session.asking(), Some(Asking::LoginOption(..))) {
        return format!("{} is waiting for a login option.", p.host);
    }
    let Some((owner, status)) = session.live() else { return format!("Signing in to {}", p.host) };
    let owner = name_of(owner);
    if matches!(status, Status::Disconnecting) {
        format!("Waiting for {} to disconnect.", owner.unwrap_or("the other Profile"))
    } else {
        format!("{} will be disconnected first.", owner.unwrap_or("Another Profile"))
    }
}

/// O que o Connect de um Profile fará com o que está em curso em outro; `None` se não há nada.
fn connect_warning<'a>(name_of: impl Fn(&str) -> Option<&'a str>, session: &Session) -> Option<String> {
    if let Some(to) = session.waiting() {
        return Some(match session.live() {
            Some((owner, _)) => {
                let owner = name_of(owner).unwrap_or("the other Profile");
                format!("{} will connect after {owner} disconnects. Connecting here replaces it.", to.name)
            }
            None => format!("{} is connecting. Connecting here cancels it first.", to.name),
        });
    }
    let (owner, status) = session.live()?;
    let owner = name_of(owner).unwrap_or("Another Profile");
    Some(match status {
        Status::Connected(_) => format!("{owner} is connected. Connecting here disconnects it first."),
        Status::Reconnecting(_) => format!("{owner} is reconnecting. Connecting here disconnects it first."),
        Status::Disconnecting => format!("{owner} is disconnecting. Connecting here waits for it."),
        Status::Connecting | Status::WaitingSignIn(_) | Status::WaitingApproval | Status::WaitingCode => {
            format!("{owner} is connecting. Connecting here cancels it first.")
        }
        Status::Waiting | Status::Failed(_) | Status::Dropped(..) | Status::Expired(..) | Status::Ended(_) => return None,
    })
}

fn session_panel(p: &VpnProfile, session: &Session, sheet_opens: bool) -> Option<SessionPanel> {
    let (up, reconnecting) = match session.status_of(&p.id)? {
        Status::Connected(up) => (up, false),
        Status::Reconnecting(Some(before)) => (before.up, true),
        _ => return None,
    };
    let choose = Command::EditProfile { profile_id: p.id.clone(), focus_networks: true };
    let notice = (up.full_tunnel && !reconnecting).then(|| Notice {
        title: concat!("Full tunnel: all of ", this_computer!(), "'s traffic goes through the VPN").into(),
        text: "The organization behind the VPN can see all of it.".into(),
        button: PanelButton { enabled: sheet_opens, ..button("Choose Networks…", choose) },
    });
    Some(SessionPanel { notice, section: session_section(&up, reconnecting) })
}

/// Na Reconexão automática a rede está desfeita: o DNS da VPN não vale, e o tráfego sai pela local.
fn session_section(up: &Up, reconnecting: bool) -> InfoSection {
    let timed = |label, time| InfoField { time: Some(time), ..field(label, time_text(time)) };
    // No ar, são os domínios que valem agora, não a configuração do Profile: sem servidor nenhum vale,
    // e sem sufixos o DNS da VPN resolve todos os nomes.
    let mut dns_domains = match (up.dns_domains, up.dns_servers) {
        (_, []) => "None".into(),
        ([], _) if up.full_tunnel => "All names (full tunnel)".into(),
        ([], _) => "All names".into(),
        (domains, _) => domains.join(", "),
    };
    let mut dns_servers = if up.dns_servers.is_empty() { "None".into() } else { up.dns_servers.join(", ") };
    if reconnecting {
        (dns_servers, dns_domains) = ("Not in use while reconnecting".into(), "Not in use while reconnecting".into());
    }
    let traffic = match (reconnecting, up.full_tunnel) {
        (true, _) => "Not through the VPN while reconnecting",
        (false, true) => "All traffic (full tunnel)",
        (false, false) => "Only the VPN networks",
    };
    let expires = "Session expires";
    let fields = vec![
        field("IP address", up.ip.into()),
        timed("Connected since", TimeText::ConnectedSince { at: up.since.timestamp() }),
        up.expires_at.map_or_else(
            || field(expires, "Not reported by the gateway".into()),
            |at| timed(expires, TimeText::Expires { at: at.timestamp() }),
        ),
        field("DNS servers", dns_servers),
        field("DNS domains", dns_domains),
        field("Traffic", traffic.into()),
    ];
    InfoSection { title: "Session".into(), fields }
}

fn field(label: &str, value: String) -> InfoField {
    InfoField { label: label.into(), value, time: None }
}

pub(super) fn engine_label(engine: Engine) -> &'static str {
    match engine {
        Engine::Fortinet => "Fortinet SSL VPN",
        Engine::Checkpoint => "Check Point",
        Engine::Openvpn => "OpenVPN",
    }
}

pub(super) const CERTIFICATE_SIGN_IN: &str = "Client certificate";

pub(super) fn browser_label(engine: Engine) -> &'static str {
    match engine {
        Engine::Fortinet => "Browser (SAML)",
        Engine::Checkpoint | Engine::Openvpn => "Browser (identity provider)",
    }
}

fn profile_section(p: &VpnProfile) -> InfoSection {
    let list_or = |items: &[String], empty: &str| if items.is_empty() { empty.into() } else { items.join(", ") };
    let (gateway, authority) = p.openvpn.as_ref().map(panel_texts).unzip();
    let certificate = match p.trusted_certs.len() {
        _ if p.ignore_cert_errors => "Auto-trust".into(),
        0 => "System trust".into(),
        1 => "1 trusted certificate".into(),
        n => format!("{n} trusted certificates"),
    };
    let fields = [
        ("Gateway", gateway.unwrap_or_else(|| format!("{}:{}", p.host, p.port))),
        ("Engine", engine_label(p.engine).into()),
        ("Sign-in", sign_in(p)),
        ("Networks through the VPN", list_or(&p.tunnel_routes, "Routes from the gateway")),
        ("DNS domains", list_or(&p.dns_match_domains, "From the gateway")),
        ("Certificate", authority.unwrap_or(certificate)),
    ];
    InfoSection { title: "Profile".into(), fields: fields.map(|(label, value)| field(label, value)).into() }
}

/// A forma de login e o usuário, que só a senha usa.
fn sign_in(p: &VpnProfile) -> String {
    let method = match (&p.auth_type, p.engine) {
        (AuthType::Saml, engine) => return browser_label(engine).into(),
        (AuthType::Certificate, _) => return CERTIFICATE_SIGN_IN.into(),
        (AuthType::Password, _) => sign_in_method(p),
    };
    match p.username.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        Some(user) => format!("{method} · {user}"),
        None => method,
    }
}
