//! `vpnconnect helper`: o Helper instalado e o instalador da GUI. `install` e `uninstall` abrem o pedido de
//! administrador do sistema, e quem o responde é a pessoa.

use serde_json::json;

use super::args::HelperCmd;
use super::{CliError, Out};
use crate::helper_installer::{AdminError, HelperStatus, Installer};

pub fn run(out: &Out, cmd: HelperCmd) -> Result<(), CliError> {
    let installer = Installer::current();
    match cmd {
        HelperCmd::Status => {}
        HelperCmd::Install => (installer.install)().map_err(admin_error)?,
        HelperCmd::Uninstall => (installer.uninstall)().map_err(admin_error)?,
    }
    print(out, &(installer.status)());
    Ok(())
}

/// O status do Helper, no JSON ou um campo por linha. Também é o resultado de `install` e `uninstall`.
fn print(out: &Out, status: &HelperStatus) {
    out.emit(&json!(status), || {
        println!("{:<13} {}", "installed:", status.installed);
        println!("{:<13} {}", "running:", status.running);
        println!("{:<13} {}", "version:", status.version.as_deref().unwrap_or("-"));
        println!("{:<13} {}", "needs_update:", status.needs_update);
    });
}

/// A recusa do diálogo sai com `HELPER_INSTALL_CANCELLED`, a da elevação do Windows com `ELEVATION_DENIED`, e outra
/// falha com `HELPER_INSTALL_FAILED`.
/// `uninstall` usa os mesmos códigos: a mensagem diz qual dos dois falhou.
fn admin_error(e: AdminError) -> CliError {
    match e {
        AdminError::Cancelled(m) => CliError::refused("HELPER_INSTALL_CANCELLED", m),
        AdminError::ElevationDenied(m) => CliError::refused("ELEVATION_DENIED", m),
        AdminError::Failed(m) => CliError::refused("HELPER_INSTALL_FAILED", m),
        AdminError::SessionActive => CliError::refused(
            "SESSION_ACTIVE",
            "A session is active or signing in: run `vpnconnect disconnect` before changing the Helper",
        ),
    }
}
