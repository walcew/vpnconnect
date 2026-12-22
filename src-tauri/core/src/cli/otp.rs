//! `vpnconnect otp`: manda ao Helper o OTP que o gateway pediu no meio do login (`waiting-otp`),
//! enquanto o `connect` de qualquer cliente espera. Imprime o estado depois de entregá-lo.

use super::{status, CliError, Out};
use crate::helper_client::{self, Channel, HelperError};

pub fn run(out: &Out, otp: &str) -> Result<(), CliError> {
    let mut channel = Channel::open(&helper_client::socket_path())?;
    channel.request(&serde_json::json!({"v": 2, "cmd": "otp", "otp": otp})).map_err(|e| match e {
        HelperError::Refused(m) if m.contains("No login is waiting") => {
            CliError::refused("NO_OTP_PENDING", format!("{m}: run `vpnconnect connect` first and wait for the gateway to ask"))
        }
        HelperError::Refused(m) if m == "Invalid OTP" => {
            CliError::failure("INVALID_ARGUMENT", "Invalid OTP: printable ASCII only, at most 256 characters")
        }
        e => e.into(),
    })?;
    status::print(out, channel.request(&helper_client::status_request())?);
    Ok(())
}
