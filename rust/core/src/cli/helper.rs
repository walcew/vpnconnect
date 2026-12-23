//! `vpnconnect helper`: o Helper instalado e o instalador da GUI. `install` e `uninstall` abrem o
//! diálogo de administrador do macOS, e quem digita a senha é a pessoa.

use serde_json::json;

use super::args::HelperCmd;
use super::{CliError, Out};
use crate::helper_installer::{self, AdminError, HelperStatus};

pub fn run(out: &Out, cmd: HelperCmd) -> Result<(), CliError> {
    match cmd {
        HelperCmd::Status => print(out, &helper_installer::check_status()),
        HelperCmd::Install => {
            helper_installer::install().map_err(admin_error)?;
            print(out, &helper_installer::check_status());
        }
        HelperCmd::Uninstall => {
            helper_installer::uninstall().map_err(admin_error)?;
            print(out, &helper_installer::check_status());
        }
    }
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

/// A recusa do diálogo sai com `HELPER_INSTALL_CANCELLED`; outra falha com `HELPER_INSTALL_FAILED`.
/// `uninstall` usa os mesmos códigos: a mensagem diz qual dos dois falhou.
fn admin_error(e: AdminError) -> CliError {
    match e {
        AdminError::Cancelled(m) => CliError::refused("HELPER_INSTALL_CANCELLED", m),
        AdminError::Failed(m) => CliError::refused("HELPER_INSTALL_FAILED", m),
        AdminError::SessionActive => CliError::refused(
            "SESSION_ACTIVE",
            "A session is active or signing in: run `vpnconnect disconnect` before changing the Helper",
        ),
    }
}
