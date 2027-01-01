//! O menu da barra de menus (o estado numa linha, os Profiles e as ações gerais) e os textos fixos dos menus
//! do app.

use super::editor::{cut, Editor};
use super::session::{Session, Status};
use super::settings::Settings;
use super::snapshot::{button, Command, PanelButton, NO_PROFILES, UNREADABLE};
use crate::models::{AuthType, VpnProfile, FULL_TUNNEL_NOTICE};
use crate::plain_text::plain;

/// Os textos dos menus do app que não esperam um snapshot: menu que nasce vazio não é criado.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct AppMenuTexts {
    pub close_window: String,
    pub show_sidebar: String,
    pub hide_sidebar: String,
    pub help: String,
    /// O botão só com ícone que abre os comandos que não cabem na barra do painel.
    pub more: String,
    /// O que o item de ajuda abre no navegador.
    pub help_url: String,
    pub about: String,
    pub credits: AboutCredits,
}

/// O que o About do sistema mostra além do nome e da versão, e o que a seção About do Windows, que não tem um,
/// mostra inteiro.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct AboutCredits {
    pub author: String,
    pub link: String,
    pub url: String,
    pub disclaimer: String,
    /// O título da seção.
    pub title: String,
    pub name: String,
    /// A versão e o autor numa linha.
    pub summary: String,
}

#[uniffi::export]
pub fn app_menu_texts() -> AppMenuTexts {
    let author = "Created by Wallacy Santos Ferreira";
    AppMenuTexts {
        close_window: "Close Window".into(),
        show_sidebar: "Show Sidebar".into(),
        hide_sidebar: "Hide Sidebar".into(),
        help: "VPN Connect Help".into(),
        more: "More".into(),
        help_url: "https://github.com/walcew/vpnconnect#readme".into(),
        about: "About VPN Connect".into(),
        credits: AboutCredits {
            author: author.into(),
            link: "View on GitHub".into(),
            url: "https://github.com/walcew/vpnconnect".into(),
            disclaimer: "This project is not affiliated with Fortinet, FortiClient, Check Point or OpenVPN. This is an independent \
                         open-source project. All trademarks belong to their respective owners."
                .into(),
            title: "About".into(),
            name: "VPN Connect".into(),
            summary: format!("Version {} · {author}", env!("CARGO_PKG_VERSION")),
        },
    }
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Menu {
    pub icon: MenuIcon,
    /// O ícone lido pelo leitor de tela.
    pub spoken_label: String,
    pub state: String,
    /// Sob a linha de estado, um item cada: o motivo que o painel mostra, encurtado, o IP da Sessão no ar e,
    /// se a linha não o diz, o full tunnel.
    pub details: Vec<String>,
    pub profiles_title: String,
    pub profiles: Vec<MenuProfile>,
    /// Por que a lista está vazia.
    pub empty: Option<String>,
    pub disconnect: PanelButton,
    pub open: String,
    pub settings: String,
    pub quit: String,
}

/// O que o ícone na barra de menus mostra; a casca dá uma forma a cada um. Uma falha é não ter Sessão.
#[derive(Debug, Clone, Copy, PartialEq, uniffi::Enum)]
pub enum MenuIcon {
    Off,
    /// Em andamento, ou à espera de alguém.
    Busy,
    Connected,
    /// Todo o tráfego passa pela VPN: forma própria, para se notar com o menu fechado.
    FullTunnel,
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
    let (state, reason, says_full_tunnel) = blocked.map_or_else(|| state_line(list, session), |title| (title, None, false));
    let leaving = matches!(session.live(), Some((_, Status::Disconnecting))) && session.waiting().is_none();
    // Da Sessão no ar, e não da linha: numa recusa ou numa troca à espera, a linha fala de outra coisa.
    let up = match session.live() {
        Some((_, Status::Connected(up))) => Some(up),
        _ => None,
    };
    let full_tunnel = up.as_ref().is_some_and(|up| up.full_tunnel);
    let mut details: Vec<String> = reason.into_iter().collect();
    if let Some(up) = up {
        details.push(format!("IP address: {}", up.ip));
        if up.full_tunnel && !says_full_tunnel {
            details.push(FULL_TUNNEL_NOTICE.into());
        }
    }
    // Sem o full tunnel na linha, o rótulo do leitor de tela o diz à parte.
    let spoken_label = if full_tunnel && !says_full_tunnel {
        format!("VPN Connect, full tunnel, {state}")
    } else {
        format!("VPN Connect, {state}")
    };
    Menu {
        // O full tunnel no ar vem antes da troca à espera: é por onde o tráfego sai agora.
        icon: match session.live() {
            Some((_, Status::Connected(up))) if up.full_tunnel => MenuIcon::FullTunnel,
            _ if session.waiting().is_some() => MenuIcon::Busy,
            Some((_, Status::Connected(_))) => MenuIcon::Connected,
            Some(_) => MenuIcon::Busy,
            None => MenuIcon::Off,
        },
        spoken_label,
        state,
        details,
        profiles_title: "Profiles".into(),
        profiles: list
            .iter()
            .map(|p| MenuProfile {
                id: p.id.clone(),
                // Curto, porque divide a linha do menu com o nome.
                label: format!("{} ({})", fitted(&p.name), match p.auth_type {
                    AuthType::Saml => "SAML",
                    AuthType::Password => "Pass",
                    AuthType::Certificate => "Cert",
                }),
                checked: holder == Some(&p.id),
                enabled: !settings.blocks_connect() && !editor.is_some_and(|e| e.deletes(&p.id)),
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

/// O motivo do gateway é longo e de várias linhas: no menu vai numa só, com o começo e o fim.
fn brief(reason: &str) -> String {
    let words: Vec<_> = plain(reason).split_whitespace().map(str::to_string).collect();
    cut(&words.join(" "), 60, 40, 19)
}

/// A linha de estado, o motivo que o painel mostra e se a linha já diz o full tunnel.
fn state_line(list: &[VpnProfile], session: &Session) -> (String, Option<String>, bool) {
    let name = |id: &str| list.iter().find(|p| p.id == id).map_or("another Profile".into(), |p| fitted(&p.name));
    if let Some(e) = session.disconnect_error() {
        return (format!("Couldn’t disconnect {}", name(&e.owner)), Some(brief(&e.reason)), false);
    }
    let Some((id, status)) = session.current().or(session.last()).and_then(|id| Some((id, session.status_of(id)?))) else {
        return ("Not connected".into(), session.unowned_failure().map(brief), false);
    };
    let name = name(id);
    let reason = match &status {
        Status::Failed(reason) | Status::Ended(reason) => Some(brief(reason)),
        Status::Dropped(_, why) | Status::Expired(_, why) => why.map(brief),
        _ => None,
    };
    let says_full_tunnel = matches!(&status, Status::Connected(up) if up.full_tunnel);
    let line = match status {
        Status::Waiting | Status::Connecting => format!("Connecting to {name}…"),
        Status::WaitingSignIn(_) => format!("Waiting for sign-in to {name}…"),
        Status::WaitingApproval => "Waiting for approval on your phone…".into(),
        Status::WaitingCode => format!("Waiting for a code for {name}…"),
        Status::Connected(up) if up.full_tunnel => format!("Connected to {name} (full tunnel)"),
        Status::Connected(_) => format!("Connected to {name}"),
        Status::Reconnecting(_) => format!("Reconnecting to {name}…"),
        Status::Disconnecting => format!("Disconnecting from {name}…"),
        Status::Failed(_) => format!("Couldn’t connect to {name}"),
        Status::Dropped(at, _) => format!("The tunnel to {name} dropped · {at}"),
        Status::Expired(at, _) => format!("The session with {name} expired · {at}"),
        Status::Ended(_) => format!("The session with {name} ended"),
    };
    (line, reason, says_full_tunnel)
}
