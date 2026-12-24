//! A instalação do Helper: o estado, as travas e o modo de teste. Como cada sistema o instala, com o pedido de
//! administrador, fica em `system`.

use std::fmt;
use std::path::Path;

use crate::helper_client::{self, HelperError};
use crate::paths;

#[cfg_attr(windows, path = "helper_installer/windows.rs")]
mod system;

/// No modo de teste, "instalado" é este arquivo do diretório de teste.
const FAKE_INSTALLED: &str = "helper-installed";
/// Se existir, diz como o instalador falso responde: "cancel" é a recusa do diálogo, outro texto é o
/// erro, vazio é sucesso. "denied" é a elevação que o Windows recusou.
#[cfg(debug_assertions)]
const FAKE_ANSWER: &str = "helper-answer";

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct HelperStatus {
    pub installed: bool,
    pub running: bool,
    /// `None` com `running` é um Helper no ar que recusa este usuário.
    pub version: Option<String>,
    pub needs_update: bool,
}

/// Estado atual do Helper.
pub fn check_status() -> HelperStatus {
    let installed = match paths::test_home() {
        Some(home) => home.join(FAKE_INSTALLED).exists(),
        None => system::is_installed(),
    };

    let (running, version) = match helper_client::version(&helper_client::socket_path()) {
        Ok(v) => (true, Some(v)),
        Err(HelperError::Unauthorized) => (true, None),
        Err(_) => (false, None),
    };

    let update_needed = needs_update(version.as_deref(), env!("CARGO_PKG_VERSION"));

    HelperStatus {
        installed,
        running,
        version,
        needs_update: update_needed,
    }
}

/// Um Helper ativo precisa ser reinstalado quando a versão difere da do app.
pub(crate) fn needs_update(installed_version: Option<&str>, expected_version: &str) -> bool {
    installed_version.is_some_and(|v| v != expected_version)
}

/// Falha de instalar ou remover. `Cancelled` quando a pessoa recusou o diálogo de administrador.
/// O texto é o que a GUI mostra.
#[derive(Debug)]
pub enum AdminError {
    Cancelled(String),
    /// O Windows não deu a permissão de administrador: a pessoa a recusou, ou não há quem a responda.
    ElevationDenied(String),
    Failed(String),
    /// Trocar o Helper derrubaria a Sessão ou o login que ele tem.
    SessionActive,
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled(m) | Self::ElevationDenied(m) | Self::Failed(m) => f.write_str(m),
            Self::SessionActive => f.write_str("A session is active: disconnect before changing the Helper."),
        }
    }
}

/// Quem confere, instala e remove o Helper, atrás de uma interface para a fachada.
pub struct Installer {
    pub status: Box<dyn Fn() -> HelperStatus + Send>,
    pub install: AdminStep,
    pub uninstall: AdminStep,
}

/// Uma instalação ou remoção. Bloqueia enquanto o diálogo de administrador está aberto.
pub type AdminStep = Box<dyn Fn() -> Result<(), AdminError> + Send>;

impl Installer {
    /// O do sistema; com `VPNCONNECT_TEST_HOME` (só em debug), o falso, que só mexe em arquivos de lá.
    pub fn current() -> Self {
        #[cfg(debug_assertions)]
        if let Some(home) = paths::test_home() {
            let other = home.clone();
            let install: AdminStep = Box::new(move || fake_step(&home, true));
            return Self { status: Box::new(check_status), install, uninstall: Box::new(move || fake_step(&other, false)) };
        }
        Self { status: Box::new(check_status), install: Box::new(install), uninstall: Box::new(uninstall) }
    }
}

#[cfg(debug_assertions)]
fn fake_step(home: &Path, install: bool) -> Result<(), AdminError> {
    refuse_in_session(&helper_client::socket_path())?;
    match std::fs::read_to_string(home.join(FAKE_ANSWER)).unwrap_or_default().trim() {
        "" => {}
        "cancel" => {
            let what = if install { "Installation" } else { "Uninstall" };
            return Err(AdminError::Cancelled(format!("{what} cancelled by user")));
        }
        "denied" => return Err(AdminError::ElevationDenied("Administrator permission was refused".into())),
        reason => return Err(AdminError::Failed(reason.to_string())),
    }
    let marker = home.join(FAKE_INSTALLED);
    let done = if install { std::fs::write(marker, "") } else { std::fs::remove_file(marker) };
    done.map_err(|e| AdminError::Failed(e.to_string()))
}

/// A segunda trava do modo de teste: nem quem chama o do sistema direto alcança o instalador do sistema, que
/// mexeria no Helper de verdade.
fn refuse_test_home() -> Result<(), AdminError> {
    match paths::test_home() {
        Some(_) => Err(AdminError::Failed("The Helper can't be installed or removed in test mode".into())),
        None => Ok(()),
    }
}

/// A trava de Sessão de `install` e `uninstall`. Sem resposta do Helper não há o que conferir, e trocá-lo
/// pode ser a única saída. A um Helper que recusa este usuário, no Windows quem pergunta é o instalador, elevado.
// shortcut: a CLI ainda pode conectar com o diálogo de senha aberto, e a troca derruba essa Sessão; fechar isso exige o Helper recusar o `connect` durante a troca.
pub fn refuse_in_session(socket: &Path) -> Result<(), AdminError> {
    match helper_client::status_frame(socket) {
        Ok(frame) if frame["state"].as_str().is_some_and(|state| state != "disconnected") => Err(AdminError::SessionActive),
        _ => Ok(()),
    }
}

/// Instala o Helper que vem com o app, com um pedido de administrador, e confere se ele responde.
/// GUI e CLI chamam igual, por [`Installer::current`].
pub fn install() -> Result<(), AdminError> {
    refuse_in_session(&helper_client::socket_path())?;
    refuse_test_home()?;
    system::install()?;

    // Espera o daemon subir
    std::thread::sleep(std::time::Duration::from_secs(2));

    // Confere se o Helper responde
    match helper_client::version(&helper_client::socket_path()) {
        Ok(version) => {
            log::info!("Helper daemon installed and running (v{})", version);
            Ok(())
        }
        // Um Helper que recusa este usuário está no ar.
        Err(HelperError::Unauthorized) => Ok(()),
        Err(e) => Err(AdminError::Failed(format!(
            "Helper installed but not responding: {}. Check {}",
            e,
            system::LOG_PATH
        ))),
    }
}

/// Desinstala o Helper, com um pedido de administrador.
pub fn uninstall() -> Result<(), AdminError> {
    refuse_in_session(&helper_client::socket_path())?;
    refuse_test_home()?;
    system::uninstall()?;
    log::info!("Helper daemon uninstalled");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn up_to_date_helper_needs_no_update() {
        assert!(!needs_update(Some("0.4.0"), "0.4.0"));
    }

    #[test]
    fn version_mismatch_needs_update() {
        assert!(needs_update(Some("0.3.0"), "0.4.0"));
    }

    #[test]
    fn helper_not_running_is_not_an_update() {
        assert!(!needs_update(None, "0.4.0"));
    }
}
