//! Settings: os ajustes do app, gravados um a um, no mesmo arquivo que a CLI usa.

use crate::settings_store::SettingsStore;

/// A janela de Settings.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct SettingsPanel {
    pub title: String,
    pub general_title: String,
    pub dns_fallback: Switch,
}

#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Switch {
    pub label: String,
    pub help: String,
    pub on: bool,
    /// Por que o ajuste não foi lido ou gravado.
    pub error: Option<String>,
}

/// O que a janela de Settings mostra, só da thread da fachada.
pub(super) struct Settings {
    store: Result<SettingsStore, String>,
    dns_fallback: bool,
    error: Option<String>,
}

impl Settings {
    pub fn new(store: Result<SettingsStore, String>) -> Self {
        let mut settings = Self { store, dns_fallback: true, error: None };
        settings.read();
        settings
    }

    /// Relê o arquivo, que a CLI também grava. Sem conseguir, fica o último valor lido.
    pub fn read(&mut self) {
        match self.store.as_ref().map_err(Clone::clone).and_then(SettingsStore::get) {
            Ok(stored) => (self.dns_fallback, self.error) = (stored.dns_fallback, None),
            Err(e) => self.error = Some(e),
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
            Err(e) => self.error = Some(e),
        }
    }

    pub fn view(&self) -> SettingsPanel {
        SettingsPanel {
            title: "Settings".into(),
            general_title: "General".into(),
            dns_fallback: Switch {
                label: "DNS fallback".into(),
                help: "Keeps your current DNS servers as a fallback when a full tunnel VPN doesn’t provide DNS servers of its own.".into(),
                on: self.dns_fallback,
                error: self.error.clone(),
            },
        }
    }
}
