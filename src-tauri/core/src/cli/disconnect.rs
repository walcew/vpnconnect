//! `vpnconnect disconnect`: encerra a sessão conectada ou o login pendente, venha de onde vier.
//! Sem sessão, não é erro: sai com 0 e avisa na stderr.

use super::{status, CliError, Out};
use crate::helper_client::{self, End};

pub fn run(out: &Out) -> Result<(), CliError> {
    match helper_client::end_session(&helper_client::socket_path())? {
        End::NoSession(state) => {
            eprintln!("No active session");
            status::print(out, state);
        }
        End::Ended(state) => status::print(out, state),
        End::StillActive(message) => return Err(CliError::refused("TIMEOUT", message)),
    }
    Ok(())
}
