//! Settings: os ajustes do app, gravados um a um no mesmo arquivo que a CLI usa, e o Helper, com o aviso
//! do painel enquanto ele não serve para conectar.

use super::editor::{shortened, Confirmation};
use super::snapshot::{Command, Notice, PanelButton, Tone};
use crate::helper_installer::HelperStatus;
use crate::settings_store::{AppSettings, SettingsStore};

const APP: &str = env!("CARGO_PKG_VERSION");

/// A janela de Settings.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct SettingsPanel {
    pub title: String,
    pub general_title: String,
    pub dns_fallback: Switch,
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
    /// O primeiro botão é o que o estado pede.
    pub attention: bool,
    /// A instalação ou remoção em andamento.
    pub progress: Option<String>,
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
    /// Por que o ajuste não foi lido ou gravado.
    pub error: Option<String>,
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
}

/// O que o estado do Helper quer dizer para a pessoa.
enum Health<'a> {
    /// A primeira checagem não voltou.
    Unknown,
    Running(&'a str),
    /// Responde em outra versão: a de antes, na atualização, ou uma mais nova que a do app.
    Outdated(&'a str),
    Newer(&'a str),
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

/// Os números da versão, sem o sufixo de pré-release.
fn release(version: &str) -> Vec<u64> {
    let core = version.split('-').next().unwrap_or_default();
    core.split('.').map(|n| n.parse().unwrap_or(0)).collect()
}

/// O que a janela de Settings mostra, só da thread da fachada.
pub(super) struct Settings {
    store: Result<SettingsStore, String>,
    dns_fallback: bool,
    error: Option<String>,
    helper: Option<HelperStatus>,
    job: Option<HelperJob>,
    helper_error: Option<String>,
    /// A confirmação do Uninstall está aberta.
    confirming: bool,
    /// A última checagem achou o Helper instalado e calado.
    was_stopped: bool,
}

impl Settings {
    pub fn new(store: Result<SettingsStore, String>) -> Self {
        let mut settings = Self { store, dns_fallback: true, error: None, helper: None, job: None, helper_error: None, confirming: false, was_stopped: false };
        settings.read();
        settings
    }

    /// Relê o arquivo, que a CLI também grava. Sem conseguir, vale o padrão, o mesmo que a conexão usa.
    pub fn read(&mut self) {
        match self.store.as_ref().map_err(Clone::clone).and_then(SettingsStore::get) {
            Ok(stored) => (self.dns_fallback, self.error) = (stored.dns_fallback, None),
            Err(e) => (self.dns_fallback, self.error) = (AppSettings::default().dns_fallback, Some(e)),
        }
    }

    /// Parte do arquivo como está agora, para não desfazer o que a CLI mudou.
    pub fn set_dns_fallback(&mut self, on: bool) {
        let written = self.store.as_ref().map_err(Clone::clone).and_then(|store| {
            let mut stored = store.get()?;
            stored.dns_fallback = on;
            store.save(&stored)
        });
        match written {
            Ok(()) => (self.dns_fallback, self.error) = (on, None),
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
            None if status.installed => Health::Stopped,
            None => Health::Missing,
        }
    }

    /// Não dá para conectar: o Helper não serve, ou está sendo trocado. Sem saber, não impede.
    pub fn blocks_connect(&self) -> bool {
        self.job.is_some() || !matches!(self.health(), Health::Unknown | Health::Running(_))
    }

    /// A Sessão no ar impede trocar o Helper, a não ser que ele não responda: aí trocá-lo é a única saída,
    /// e a instalação ainda pergunta a ele antes.
    pub fn locked(&self, in_session: bool) -> bool {
        in_session && !matches!(self.health(), Health::Stopped)
    }

    /// Começa a instalação ou a remoção, se não há outra; quem chama já conferiu a Sessão.
    pub fn start(&mut self, job: HelperJob) -> bool {
        if self.job.is_some() {
            return false;
        }
        self.job = Some(job);
        self.helper_error = None;
        self.confirming = false;
        true
    }

    /// Há um Helper para remover.
    fn removable(&self) -> bool {
        self.job.is_none() && !matches!(self.health(), Health::Unknown | Health::Missing)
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
            Some(result) => (self.job, self.helper_error) = (None, result.err()),
            // Um Helper que mudou por fora torna a falha assunto passado.
            None if self.helper.as_ref().is_some_and(|before| *before != status) => self.helper_error = None,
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
        let dialog = "Type your administrator password in the system dialog.";
        let versions = |v: &str| format!("Installed {v}, this app includes {APP}.");
        let (title, mut text, label) = match (self.job, self.health()) {
            (Some(job), _) => (job.progress(), dialog.into(), "Install Helper…"),
            (None, Health::Unknown | Health::Running(_)) => return None,
            (None, Health::Outdated(v)) => (
                "The Helper is out of date",
                format!("{} Updating asks for an administrator password.", versions(v)),
                "Update Helper…",
            ),
            (None, Health::Newer(v)) => (
                "The Helper doesn’t match this app",
                format!("{} Reinstalling asks for an administrator password.", versions(v)),
                "Reinstall Helper…",
            ),
            (None, Health::Stopped) => (
                "The Helper isn’t running",
                "It is installed, but not answering. Reinstalling usually fixes it.".into(),
                "Reinstall Helper…",
            ),
            (None, Health::Missing) => (
                "The Helper isn’t installed",
                "VPN Connect needs it to create the tunnel. Installing asks for an administrator password.".into(),
                "Install Helper…",
            ),
        };
        let mut button = PanelButton {
            label: label.into(),
            enabled: self.job.is_none(),
            command: Command::InstallHelper,
        };
        match holder.filter(|_| self.locked(true)) {
            Some(Holder::Listed(owner)) => {
                button.enabled = false;
                text = format!("{text}\nDisconnect {} before changing the Helper.", shortened(owner));
            }
            Some(Holder::Unlisted { leaving, error }) => {
                button = PanelButton { label: "Disconnect".into(), enabled: !leaving, command: Command::Disconnect };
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
        let (tone, state, detail, action) = match health {
            Health::Unknown => (Tone::Off, "Checking…", None, None),
            Health::Running(v) => (Tone::Connected, "Running", Some(format!("Version {v}")), Some("Reinstall…")),
            Health::Outdated(v) => {
                (Tone::Busy, "Update available", Some(format!("Installed {v}, this app includes {APP}")), Some("Update…"))
            }
            Health::Newer(v) => {
                (Tone::Busy, "Different version", Some(format!("Installed {v}, this app includes {APP}")), Some("Reinstall…"))
            }
            Health::Stopped => (Tone::Failed, "Installed, but not running", Some("Reinstalling usually fixes it".into()), Some("Reinstall…")),
            Health::Missing => (Tone::Off, "Not installed", Some("VPN Connect can’t connect without it".into()), Some("Install…")),
        };
        let button = |label: &str, command| PanelButton { label: label.into(), enabled: self.job.is_none() && !locked, command };
        let mut buttons: Vec<_> = action.map(|label| button(label, Command::InstallHelper)).into_iter().collect();
        if !matches!(health, Health::Unknown | Health::Missing) {
            buttons.push(button("Uninstall…", Command::AskUninstallHelper));
        }
        HelperPanel {
            title: "Helper".into(),
            tone,
            state: state.into(),
            detail,
            help: "The Helper is the background service that creates the tunnel and sets routes and DNS. \
                   Installing, updating or removing it asks for an administrator password."
                .into(),
            buttons,
            attention: !matches!(health, Health::Unknown | Health::Running(_)),
            progress: self.job.map(|job| job.progress().into()),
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
            general_title: "General".into(),
            dns_fallback: Switch {
                label: "DNS fallback".into(),
                help: "Keeps your current DNS servers as a fallback when a full tunnel VPN doesn’t provide DNS servers of its own.".into(),
                on: self.dns_fallback,
                error: self.error.clone(),
            },
            helper: self.helper_panel(in_session),
        }
    }
}
