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
    let status = session.status().filter(|(owner, _)| *owner == p.id).and_then(|(_, status)| row_status(&status));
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
        Status::Connecting => "Connecting…",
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
        Status::Connecting
        | Status::WaitingSignIn
        | Status::WaitingApproval
        | Status::WaitingCode
        | Status::Reconnecting
        | Status::Disconnecting => Tone::Busy,
    }
}

fn header(p: &VpnProfile, profiles: &[VpnProfile], session: &Session) -> PanelHeader {
    let connect = |enabled| PanelButton { label: "Connect".into(), enabled, command: Command::Connect { profile_id: p.id.clone() } };
    let status = match session.status() {
        Some((owner, status)) if owner == p.id => status,
        other => {
            let blocked = other.and_then(|(owner, status)| {
                let owner = profiles.iter().find(|p| p.id == owner).map_or("Another Profile", |p| &p.name);
                blocked_by(owner, &status)
            });
            return PanelHeader {
                tone: Tone::Off,
                title: "Not connected".into(),
                buttons: vec![connect(blocked.is_none())],
                subtitle: blocked.unwrap_or_else(|| "Ready to connect.".into()),
            };
        }
    };
    let (title, subtitle) = match &status {
        Status::Connecting => ("Connecting…", format!("Signing in to {}", p.host)),
        Status::WaitingSignIn => ("Waiting for sign-in", format!("Finish signing in to {} in your browser.", p.name)),
        Status::WaitingApproval => ("Waiting for approval on your phone", format!("Approve the FortiToken push to sign in to {}.", p.name)),
        Status::WaitingCode => ("Connecting…", format!("{} is waiting for a code.", p.host)),
        Status::Connected(since) => ("Connected", format!("Since {}", local_time(*since))),
        Status::Reconnecting => ("Reconnecting…", format!("Bringing the session with {} back.", p.host)),
        Status::Disconnecting => ("Disconnecting…", format!("Ending the session with {}", p.host)),
        Status::Failed(reason) => ("Couldn’t connect", reason.to_string()),
        Status::Ended(reason) => ("Not connected", reason.to_string()),
    };
    let end = |label: &str| PanelButton { label: label.into(), enabled: true, command: Command::Disconnect };
    let buttons = match &status {
        Status::Connected(_) | Status::Reconnecting => vec![end("Disconnect")],
        Status::Disconnecting => vec![],
        Status::Failed(_) | Status::Ended(_) => vec![connect(true)],
        Status::Connecting | Status::WaitingSignIn | Status::WaitingApproval | Status::WaitingCode => vec![end("Cancel")],
    };
    let subtitle = session.disconnect_error().map_or(subtitle, |e| format!("Couldn’t disconnect: {e}"));
    PanelHeader { tone: tone(&status), title: title.into(), subtitle, buttons }
}

/// Por que o Connect de um Profile espera o de outro; `None` se não espera.
fn blocked_by(owner: &str, status: &Status) -> Option<String> {
    Some(match status {
        Status::Connected(_) => format!("{owner} is connected. Disconnect it to connect here."),
        Status::Reconnecting => format!("{owner} is reconnecting. Disconnect it to connect here."),
        Status::Disconnecting => format!("{owner} is disconnecting."),
        Status::Connecting | Status::WaitingSignIn | Status::WaitingApproval | Status::WaitingCode => {
            format!("{owner} is connecting. Cancel it to connect here.")
        }
        Status::Failed(_) | Status::Ended(_) => return None,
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
