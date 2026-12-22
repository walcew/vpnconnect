//! O [`Snapshot`]: tudo o que a janela desenha, com os textos prontos.

use chrono::{DateTime, Local, Utc};

use super::session::{Session, Status};
use crate::models::{AuthType, Engine, VpnProfile};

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
    /// Só no Profile da Sessão, ou da última tentativa: vai no lugar do host.
    pub status: Option<RowStatus>,
    /// A linha lida pelo leitor de tela.
    pub spoken_label: String,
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
    /// O Profile selecionado: o estado, com o que dá para fazer agora, e os dados dele.
    Profile { header: PanelHeader, section: InfoSection },
    /// Sem Profile para mostrar: por que, e o que fazer.
    Message { title: String, text: String },
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct PanelHeader {
    pub tone: Tone,
    pub title: String,
    pub subtitle: String,
    pub buttons: Vec<PanelButton>,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct PanelButton {
    pub label: String,
    pub enabled: bool,
    pub command: Command,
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

pub(super) fn snapshot(profiles: Result<&[VpnProfile], &String>, selected_id: Option<&str>, session: &Session) -> Snapshot {
    let list = profiles.unwrap_or_default();
    let selected = list.iter().find(|p| Some(p.id.as_str()) == selected_id);
    Snapshot {
        title: selected.map_or("VPN Connect", |p| &p.name).into(),
        sidebar_title: "Profiles".into(),
        profiles: list.iter().map(|p| row(p, session)).collect(),
        selected_id: selected.map(|p| p.id.clone()),
        panel: match (selected, profiles) {
            (Some(p), _) => Panel::Profile { header: header(p, list, session), section: profile_section(p) },
            (None, Err(e)) => Panel::Message { title: "Couldn’t read your Profiles".into(), text: e.clone() },
            (None, Ok(_)) => Panel::Message {
                title: "No Profiles yet".into(),
                text: "A Profile keeps the gateway address and how you sign in. Add one to connect.".into(),
            },
        },
    }
}

fn row(p: &VpnProfile, session: &Session) -> ProfileRow {
    let status = session.status_of(&p.id).and_then(|status| row_status(&status));
    let state = status.as_ref().map_or("Not connected", |s| &s.text);
    ProfileRow {
        id: p.id.clone(),
        name: p.name.clone(),
        host: p.host.clone(),
        engine: p.engine,
        spoken_label: format!("{}, {}, {state}", p.name, engine_label(p.engine)),
        status,
    }
}

fn row_status(status: &Status) -> Option<RowStatus> {
    let text = match status {
        Status::Waiting | Status::Connecting => "Connecting…",
        Status::WaitingSignIn => "Waiting for sign-in…",
        Status::WaitingApproval => "Waiting for approval…",
        Status::WaitingCode => "Waiting for code…",
        Status::Connected(_) => "Connected",
        Status::Reconnecting => "Reconnecting…",
        Status::Disconnecting => "Disconnecting…",
        Status::Failed(_) => "Couldn’t connect",
        Status::Ended(_) => return None,
    };
    Some(RowStatus { text: text.into(), tone: tone(status) })
}

fn tone(status: &Status) -> Tone {
    match status {
        Status::Connected(_) => Tone::Connected,
        Status::Failed(_) => Tone::Failed,
        Status::Ended(_) => Tone::Off,
        Status::Waiting
        | Status::Connecting
        | Status::WaitingSignIn
        | Status::WaitingApproval
        | Status::WaitingCode
        | Status::Reconnecting
        | Status::Disconnecting => Tone::Busy,
    }
}

fn header(p: &VpnProfile, profiles: &[VpnProfile], session: &Session) -> PanelHeader {
    let button = |label: &str, command| PanelButton { label: label.into(), enabled: true, command };
    let connect = || button("Connect", Command::Connect { profile_id: p.id.clone() });
    let name_of = |id: &str| profiles.iter().find(|p| p.id == id).map(|p| p.name.as_str());
    // Um motivo não tira o aviso: o Connect daqui ainda encerra a Sessão de outro Profile.
    let with_warning = |reason: String| match connect_warning(name_of, session) {
        Some(warning) => format!("{reason}\n{warning}"),
        None => reason,
    };
    let (tone, title, mut subtitle, buttons) = match session.status_of(&p.id) {
        None => {
            let subtitle = connect_warning(name_of, session).unwrap_or_else(|| "Ready to connect.".into());
            (Tone::Off, "Not connected", subtitle, vec![connect()])
        }
        Some(status) => {
            let (title, subtitle) = match &status {
                Status::Waiting => ("Connecting…", waiting(p, name_of, session)),
                Status::Connecting => ("Connecting…", format!("Signing in to {}", p.host)),
                Status::WaitingSignIn => ("Waiting for sign-in", format!("Finish signing in to {} in your browser.", p.name)),
                Status::WaitingApproval => ("Waiting for approval on your phone", format!("Approve the FortiToken push to sign in to {}.", p.name)),
                Status::WaitingCode => ("Connecting…", format!("{} is waiting for a code.", p.host)),
                Status::Connected(since) => ("Connected", format!("Since {}", local_time(*since))),
                Status::Reconnecting => ("Reconnecting…", format!("Bringing the session with {} back.", p.host)),
                Status::Disconnecting => ("Disconnecting…", format!("Ending the session with {}", p.host)),
                Status::Failed(reason) => ("Couldn’t connect", with_warning(reason.to_string())),
                Status::Ended(reason) => ("Not connected", reason.to_string()),
            };
            let buttons = match &status {
                Status::Connected(_) | Status::Reconnecting => vec![button("Disconnect", Command::Disconnect)],
                Status::Disconnecting => vec![],
                Status::Failed(_) | Status::Ended(_) => vec![connect()],
                Status::Waiting | Status::Connecting | Status::WaitingSignIn | Status::WaitingApproval | Status::WaitingCode => {
                    vec![button("Cancel", Command::CancelConnect { profile_id: p.id.clone() })]
                }
            };
            (tone(&status), title, subtitle, buttons)
        }
    };
    if let Some(e) = session.disconnect_error().filter(|e| e.asked_on == p.id) {
        subtitle = if e.owner == p.id {
            format!("Couldn’t disconnect: {}", e.reason)
        } else {
            with_warning(format!("Couldn’t disconnect {}: {}", name_of(&e.owner).unwrap_or("the other Profile"), e.reason))
        };
    }
    PanelHeader { tone, title: title.into(), subtitle, buttons }
}

/// O que o Connect que ainda não saiu espera.
fn waiting<'a>(p: &VpnProfile, name_of: impl Fn(&str) -> Option<&'a str>, session: &Session) -> String {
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
        Status::Reconnecting => format!("{owner} is reconnecting. Connecting here disconnects it first."),
        Status::Disconnecting => format!("{owner} is disconnecting. Connecting here waits for it."),
        Status::Connecting | Status::WaitingSignIn | Status::WaitingApproval | Status::WaitingCode => {
            format!("{owner} is connecting. Connecting here cancels it first.")
        }
        Status::Waiting | Status::Failed(_) | Status::Ended(_) => return None,
    })
}

/// A hora no fuso do Mac, com o dia se não for hoje.
fn local_time(at: DateTime<Utc>) -> String {
    let at = at.with_timezone(&Local);
    let format = if at.date_naive() == Local::now().date_naive() { "%H:%M" } else { "%b %-d, %H:%M" };
    at.format(format).to_string()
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
        (AuthType::Password, _) if p.needs_otp() => "Password + OTP",
        (AuthType::Password, _) => "Password",
    };
    match p.username.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        Some(user) => format!("{method} · {user}"),
        None => method.into(),
    }
}
