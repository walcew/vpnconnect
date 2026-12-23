//! O menu da barra de menus: o estado numa linha, os Profiles e as ações gerais.

use super::editor::{cut, Editor, Phase};
use super::session::{Session, Status};
use super::settings::Settings;
use super::snapshot::{button, tone, Command, PanelButton, Tone, NO_PROFILES, UNREADABLE};
use crate::models::VpnProfile;

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Menu {
    /// O do ícone: sem Sessão, em andamento ou conectado. Nunca [`Tone::Failed`]: uma falha é não ter Sessão.
    pub tone: Tone,
    /// O ícone lido pelo leitor de tela.
    pub spoken_label: String,
    pub state: String,
    pub profiles_title: String,
    pub profiles: Vec<MenuProfile>,
    /// Por que a lista está vazia.
    pub empty: Option<String>,
    pub disconnect: PanelButton,
    pub open: String,
    pub settings: String,
    pub quit: String,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct MenuProfile {
    pub id: String,
    pub label: String,
    /// Tem a Sessão, ou o login em curso.
    pub checked: bool,
    pub enabled: bool,
    pub command: Command,
}

pub(super) fn menu(profiles: Result<&[VpnProfile], &String>, session: &Session, editor: Option<&Editor>, settings: &Settings) -> Menu {
    let list = profiles.unwrap_or_default();
    let holder = session.holder();
    // Sem Sessão a mostrar, vale mais dizer por que os Profiles estão desligados.
    let blocked = settings.notice(None).map(|notice| notice.title).filter(|_| holder.is_none());
    let state = blocked.unwrap_or_else(|| state_line(list, session));
    let deleting = editor.filter(|e| matches!(e.phase, Phase::Deleting { .. })).map(|e| e.profile_id.as_str());
    let leaving = matches!(session.live(), Some((_, Status::Disconnecting))) && session.waiting().is_none();
    Menu {
        tone: if session.waiting().is_some() { Tone::Busy } else { session.live().map_or(Tone::Off, |(_, status)| tone(&status)) },
        spoken_label: format!("VPN Connect, {state}"),
        state,
        profiles_title: "Profiles".into(),
        profiles: list
            .iter()
            .map(|p| MenuProfile {
                id: p.id.clone(),
                label: fitted(&p.name),
                checked: holder == Some(&p.id),
                enabled: !settings.blocks_connect() && deleting != Some(&p.id),
                command: Command::Connect { profile_id: p.id.clone() },
            })
            .collect(),
        empty: match profiles {
            Err(_) => Some(UNREADABLE.into()),
            Ok([]) => Some(NO_PROFILES.into()),
            Ok(_) => None,
        },
        disconnect: PanelButton { enabled: holder.is_some() && !leaving, ..button("Disconnect", Command::Disconnect) },
        open: "Open VPN Connect".into(),
        settings: "Settings…".into(),
        quit: "Quit VPN Connect".into(),
    }
}

/// O menu alarga até caber o item mais comprido, sem truncar sozinho.
fn fitted(name: &str) -> String {
    cut(name, 40, 26, 13)
}

fn state_line(list: &[VpnProfile], session: &Session) -> String {
    let name = |id: &str| list.iter().find(|p| p.id == id).map_or("another Profile".into(), |p| fitted(&p.name));
    if let Some(e) = session.disconnect_error() {
        return format!("Couldn’t disconnect {}", name(&e.owner));
    }
    let Some((id, status)) = session.subject().and_then(|id| Some((id, session.status_of(id)?))) else { return "Not connected".into() };
    let name = name(id);
    match status {
        Status::Waiting | Status::Connecting => format!("Connecting to {name}…"),
        Status::WaitingSignIn(_) => format!("Waiting for sign-in to {name}…"),
        Status::WaitingApproval => "Waiting for approval on your phone…".into(),
        Status::WaitingCode => format!("Waiting for a code for {name}…"),
        Status::Connected(up) if up.full_tunnel => format!("Connected to {name} (full tunnel)"),
        Status::Connected(_) => format!("Connected to {name}"),
        Status::Reconnecting => format!("Reconnecting to {name}…"),
        Status::Disconnecting => format!("Disconnecting from {name}…"),
        Status::Failed(_) => format!("Couldn’t connect to {name}"),
        Status::Dropped(at) => format!("The tunnel to {name} dropped · {at}"),
        Status::Expired(at) => format!("The session with {name} expired · {at}"),
        Status::Ended(_) => format!("The session with {name} ended"),
    }
}
