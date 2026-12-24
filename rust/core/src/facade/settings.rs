//! Settings: os ajustes do app, gravados um a um no mesmo arquivo que a CLI usa, e o Helper, com o aviso
//! do painel enquanto ele não serve para conectar.

use super::editor::{shortened, Confirmation};
use super::snapshot::{Command, Notice, PanelButton, Tone};
use crate::helper_client::HelperError;
use crate::helper_installer::HelperStatus;
use crate::settings_store::{AppSettings, SettingsStore};
use crate::wording::{admin, admin_prompt};

const APP: &str = env!("CARGO_PKG_VERSION");

/// A janela de Settings.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct SettingsPanel {
    pub title: String,
    /// O que o leitor de tela diz, no botão que abre a página, enquanto ela está aberta.
    pub current_page: String,
    pub general_title: String,
    pub auto_reconnect: Switch,
    pub dns_fallback: Switch,
    /// Por que os ajustes não foram lidos ou gravados.
    pub general_error: Option<String>,
    pub helper: HelperPanel,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct HelperPanel {
    pub title: String,
    /// Acompanha o `state`, que diz o mesmo em palavras.
    pub tone: Tone,
    pub state: String,
    pub detail: Option<String>,
    pub help: String,
    pub buttons: Vec<PanelButton>,
    /// A instalação ou remoção em andamento.
    pub progress: Option<String>,
    /// O começo ou o fim com sucesso de uma delas, que o leitor de tela diz sem o foco estar ali.
    pub announcement: Option<String>,
    /// Por que os botões estão desligados.
    pub hint: Option<String>,
    /// Como a última instalação ou remoção deu errado.
    pub error: Option<String>,
    /// A confirmação do Uninstall, enquanto está aberta.
    pub confirmation: Option<Confirmation>,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Switch {
    pub label: String,
    pub help: String,
    pub on: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum HelperJob {
    Install,
    Uninstall,
}

impl HelperJob {
    fn progress(self) -> &'static str {
        match self {
            Self::Install => "Installing the Helper…",
            Self::Uninstall => "Uninstalling the Helper…",
        }
    }

    fn success(self) -> &'static str {
        match self {
            Self::Install => "The Helper was installed.",
            Self::Uninstall => "The Helper was removed.",
        }
    }
}

/// O que o estado do Helper quer dizer para a pessoa.
enum Health<'a> {
    /// A primeira checagem não voltou.
    Unknown,
    Running(&'a str),
    /// Responde em outra versão: a de antes, na atualização, ou uma mais nova que a do app.
    Outdated(&'a str),
    Newer(&'a str),
    /// No ar, mas não atende este usuário.
    Refusing,
    /// Instalado, mas sem responder.
    Stopped,
    Missing,
}

/// A Sessão ou o login no ar, para o aviso dizer o que fazer com eles.
pub(super) enum Holder<'a> {
    /// Um Profile da lista, que tem o Disconnect dele.
    Listed(&'a str),
    /// Excluído por fora, ou a lista não foi lida: só o aviso pode oferecer o Disconnect.
    Unlisted { leaving: bool, error: Option<&'a str> },
}

impl Health<'_> {
    /// Há o bastante para dizer que o Helper não serve.
    fn unusable(&self) -> bool {
        !matches!(self, Self::Unknown | Self::Running(_))
    }

    /// Há um Helper para remover.
    fn installed(&self) -> bool {
        !matches!(self, Self::Unknown | Self::Missing)
    }

    /// O verbo de quem instala por cima; `None` enquanto não se sabe o que há.
    fn action(&self) -> Option<&'static str> {
        match self {
            Self::Unknown => None,
            Self::Running(_) | Self::Newer(_) | Self::Refusing | Self::Stopped => Some("Reinstall"),
            Self::Outdated(_) => Some("Update"),
            Self::Missing => Some("Install"),
        }
    }
}

fn versions(installed: &str) -> String {
    format!("Installed {installed}, this app includes {APP}")
}

/// Os números da versão, sem o sufixo de pré-release.
fn release(version: &str) -> Vec<u64> {
    let core = version.split('-').next().unwrap_or_default();
    core.split('.').map(|n| n.parse().unwrap_or(0)).collect()
}

/// O que a janela de Settings mostra, só da thread da fachada.
pub(super) struct Settings {
    store: Result<SettingsStore, String>,
    stored: AppSettings,
    error: Option<String>,
    helper: Option<HelperStatus>,
    job: Option<HelperJob>,
    helper_error: Option<String>,
    succeeded: Option<&'static str>,
    /// A confirmação do Uninstall está aberta.
    confirming: bool,
    /// A última checagem achou o Helper instalado e calado.
    was_stopped: bool,
}

impl Settings {
    pub fn new(store: Result<SettingsStore, String>) -> Self {
        let mut settings = Self { store, stored: AppSettings::default(), error: None, helper: None, job: None, helper_error: None, succeeded: None, confirming: false, was_stopped: false };
        settings.read();
        settings
    }

    /// Relê o arquivo, que a CLI também grava. Sem conseguir, vale o padrão, o mesmo que a conexão usa.
    pub fn read(&mut self) {
        match self.store.as_ref().map_err(Clone::clone).and_then(SettingsStore::get) {
            Ok(stored) => (self.stored, self.error) = (stored, None),
            Err(e) => (self.stored, self.error) = (AppSettings::default(), Some(e)),
        }
    }

    /// Parte do arquivo como está agora, para não desfazer o que a CLI mudou.
    pub fn change(&mut self, change: impl FnOnce(&mut AppSettings)) {
        let written = self.store.as_ref().map_err(Clone::clone).and_then(|store| {
            let mut stored = store.get()?;
            change(&mut stored);
            store.save(&stored).map(|()| stored)
        });
        match written {
            Ok(stored) => (self.stored, self.error) = (stored, None),
            // O switch volta ao que o arquivo diz agora.
            Err(e) => {
                self.read();
                self.error = Some(e);
            }
        }
    }

    fn health(&self) -> Health<'_> {
        let Some(status) = &self.helper else { return Health::Unknown };
        match status.version.as_deref() {
            Some(v) if status.needs_update && release(v) > release(APP) => Health::Newer(v),
            Some(v) if status.needs_update => Health::Outdated(v),
            Some(v) => Health::Running(v),
            None if status.running => Health::Refusing,
            None if status.installed => Health::Stopped,
            None => Health::Missing,
        }
    }

    /// Não dá para conectar: o Helper não serve, ou está sendo trocado. Sem saber, não impede.
    pub fn blocks_connect(&self) -> bool {
        self.job.is_some() || self.health().unusable()
    }

    /// A Sessão no ar impede trocar o Helper, a não ser que ele não responda: aí trocá-lo é a única saída,
    /// e a instalação ainda pergunta a ele antes.
    pub fn locked(&self, in_session: bool) -> bool {
        in_session && !matches!(self.health(), Health::Stopped)
    }

    /// Começa a instalação ou a remoção, se não há outra; quem chama já conferiu a Sessão.
    pub fn start(&mut self, job: HelperJob) -> bool {
        // Sem a primeira checagem não há o que instalar por cima.
        if self.job.is_some() || (job == HelperJob::Install && self.health().action().is_none()) {
            return false;
        }
        self.job = Some(job);
        (self.helper_error, self.succeeded) = (None, None);
        self.confirming = false;
        true
    }

    fn removable(&self) -> bool {
        self.job.is_none() && self.health().installed()
    }

    pub fn ask_uninstall(&mut self) {
        self.confirming = self.removable();
    }

    pub fn cancel_uninstall(&mut self) {
        self.confirming = false;
    }

    /// A confirmação dada: começa a remoção, se a pergunta está aberta.
    pub fn confirm_uninstall(&mut self) -> bool {
        self.confirming && self.start(HelperJob::Uninstall)
    }

    /// Uma Sessão que começou, ou um Helper que sumiu, fecha a pergunta: ela não volta sozinha.
    pub fn watch_confirmation(&mut self, in_session: bool) {
        self.confirming &= !self.locked(in_session) && self.removable();
    }

    /// O estado conferido e, no fim de uma instalação ou remoção, como ela terminou.
    pub fn on_checked(&mut self, done: Option<Result<(), String>>, status: HelperStatus) {
        match done {
            Some(result) => {
                self.succeeded = self.job.take().filter(|_| result.is_ok()).map(HelperJob::success);
                self.helper_error = result.err();
            }
            // Um Helper que mudou por fora torna o fim da última instalação assunto passado.
            None if self.helper.as_ref().is_some_and(|before| *before != status) => (self.helper_error, self.succeeded) = (None, None),
            None => {}
        }
        self.helper = Some(status);
    }

    /// Instalado e calado pode ser só uma checagem que venceu o prazo: vale perguntar de novo, uma vez, sem
    /// esperar a pessoa voltar à janela.
    pub fn wants_recheck(&mut self) -> bool {
        let stopped = matches!(self.health(), Health::Stopped);
        stopped & !std::mem::replace(&mut self.was_stopped, stopped)
    }

    /// O aviso do painel; `holder` é a Sessão no ar.
    pub fn notice(&self, holder: Option<Holder>) -> Option<Notice> {
        let (title, mut text) = match (self.job, self.health()) {
            (Some(job), _) => (job.progress(), admin_prompt!().into()),
            (None, Health::Unknown | Health::Running(_)) => return None,
            (None, Health::Outdated(v)) => (
                "The Helper is out of date",
                format!("{}. Updating asks for {}.", versions(v), admin!()),
            ),
            (None, Health::Newer(v)) => (
                "The Helper doesn’t match this app",
                format!("{}. Reinstalling replaces it with this app’s older version and asks for {}.", versions(v), admin!()),
            ),
            // Reinstalar não muda quem ele atende.
            (None, Health::Refusing) => ("VPN Connect can’t use the Helper", format!("{}.", HelperError::Unauthorized)),
            (None, Health::Stopped) => (
                "The Helper isn’t running",
                "It is installed, but not answering. Reinstalling usually fixes it.".into(),
            ),
            (None, Health::Missing) => (
                "The Helper isn’t installed",
                concat!("VPN Connect needs it to create the tunnel. Installing asks for ", admin!(), ".").into(),
            ),
        };
        // O nome do botão é o da ação, também enquanto ela corre.
        let verb = match self.job {
            Some(HelperJob::Uninstall) => "Uninstall",
            _ => self.health().action()?,
        };
        let mut button = PanelButton {
            label: format!("{verb} Helper…"),
            enabled: self.job.is_none(),
            command: Command::InstallHelper,
            // Com o Connect desligado, é ele que resolve, a não ser que o Helper não atenda este usuário.
            prominent: !matches!(self.health(), Health::Refusing),
        };
        match holder.filter(|_| self.locked(true)) {
            Some(Holder::Listed(owner)) => {
                button.enabled = false;
                text = format!("{text}\nDisconnect {} before changing the Helper.", shortened(owner));
            }
            Some(Holder::Unlisted { leaving, error }) => {
                button = PanelButton { label: "Disconnect".into(), enabled: !leaving, command: Command::Disconnect, prominent: false };
                text = format!("{text}\nDisconnect the session before changing the Helper.");
                if let Some(error) = error {
                    text = format!("{text}\nCouldn’t disconnect: {}", shortened(error));
                }
            }
            None => {}
        }
        if let Some(error) = &self.helper_error {
            let short = shortened(error);
            let more = if short == *error { "" } else { "\nOpen Settings to read the whole message." };
            text = format!("{text}\n{short}{more}");
        }
        Some(Notice { title: title.into(), text, button })
    }

    fn helper_panel(&self, in_session: bool) -> HelperPanel {
        let locked = self.locked(in_session);
        let health = self.health();
        let (tone, state, detail) = match health {
            Health::Unknown => (Tone::Off, "Checking…", None),
            Health::Running(v) => (Tone::Connected, "Running", Some(format!("Version {v}"))),
            Health::Outdated(v) => (Tone::Busy, "Update available", Some(versions(v))),
            Health::Newer(v) => {
                (Tone::Busy, "Different version", Some(format!("{}. Reinstalling goes back to the older version", versions(v))))
            }
            Health::Refusing => (Tone::Failed, "Running, but not for this user", Some(HelperError::Unauthorized.to_string())),
            Health::Stopped => (Tone::Failed, "Installed, but not running", Some("Reinstalling usually fixes it".into())),
            Health::Missing => (Tone::Off, "Not installed", Some("VPN Connect can’t connect without it".into())),
        };
        let button = |label: String, command, prominent| PanelButton { label, enabled: self.job.is_none() && !locked, command, prominent };
        let action = health.action();
        let install = action.map(|verb| button(format!("{verb}…"), Command::InstallHelper, health.unusable()));
        let mut buttons: Vec<_> = install.into_iter().collect();
        if health.installed() {
            buttons.push(button("Uninstall…".into(), Command::AskUninstallHelper, false));
        }
        HelperPanel {
            title: "Helper".into(),
            tone,
            state: state.into(),
            detail,
            help: concat!(
                "The Helper is the background service that creates the tunnel and sets routes and DNS. \
                 Installing, updating or removing it asks for ",
                admin!(),
                "."
            )
            .into(),
            buttons,
            progress: self.job.map(|job| job.progress().into()),
            announcement: self.job.map(HelperJob::progress).or(self.succeeded).map(Into::into),
            hint: (locked && action.is_some() && self.job.is_none()).then(|| "Disconnect to change the Helper.".into()),
            error: self.helper_error.clone(),
            confirmation: self.confirming.then(|| Confirmation {
                title: "Uninstall the Helper?".into(),
                message: "VPN Connect can’t connect until you install it again.".into(),
                cancel: "Cancel".into(),
                confirm: "Uninstall".into(),
            }),
        }
    }

    pub fn view(&self, in_session: bool) -> SettingsPanel {
        SettingsPanel {
            title: "Settings".into(),
            current_page: "Current page".into(),
            general_title: "General".into(),
            auto_reconnect: Switch {
                label: "Reconnect automatically".into(),
                help: "When the tunnel drops or the session expires, VPN Connect brings it back if it can do so without you. \
                       If that needs the browser, a code or a phone approval, it stays disconnected. Applies from the next connection."
                    .into(),
                on: self.stored.auto_reconnect,
            },
            dns_fallback: Switch {
                label: "DNS fallback".into(),
                help: "Keeps your current DNS servers as a fallback when a full tunnel VPN doesn’t provide DNS servers of its own.".into(),
                on: self.stored.dns_fallback,
            },
            general_error: self.error.clone(),
            helper: self.helper_panel(in_session),
        }
    }
}
