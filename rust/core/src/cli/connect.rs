//! `vpnconnect connect`: as checagens da GUI, o `connect` ao Helper e a espera pelos eventos até
//! a sessão subir ou falhar. Conectada, a sessão vive no Helper e não depende deste processo.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::browser::BrowserCommand;
use super::profile::CHECKPOINT_OTP;
use super::{browser, console, interrupt, status, target, CliError, Out};
use crate::helper_client::{self, Cause, Channel, HelperError, Question};
use crate::models::{AuthType, Engine, VpnProfile};
use crate::settings_store::SettingsStore;
use crate::{helper_installer, keychain, preconnect};

const INSTALL_HINT: &str = "run `vpnconnect helper install`";

pub fn run(out: &Out, target: &str, otp: Option<&str>, timeout: u64, no_browser: bool, browser_command: Option<&BrowserCommand>) -> Result<(), CliError> {
    let profile = target::resolve(target)?;
    if otp.is_some() && profile.engine == Engine::Checkpoint {
        return Err(CliError::failure("INVALID_ARGUMENT", format!("--otp does not apply to a Check Point Profile: {CHECKPOINT_OTP}")));
    }
    if otp.is_some() && profile.engine == Engine::Openvpn && !profile.needs_otp() {
        let why = "its .ovpn file has no static-challenge: if the gateway asks for a code during the login, send it with `vpnconnect otp <code>`";
        return Err(CliError::failure("INVALID_ARGUMENT", format!("--otp does not apply to this OpenVPN Profile: {why}")));
    }
    preconnect::check_otp_provided(&profile, otp)
        .map_err(|m| CliError::refused("OTP_REQUIRED", format!("{m}: pass the code with --otp")))?;
    if let Some(notice) = preconnect::extra_args_notice(&profile) {
        // O aviso leva o nome do Profile, e é a primeira linha da stderr, onde a marca vale.
        eprintln!("{}warning: {notice}", console::stderr_mark(&notice));
    }
    let creds = preconnect::resolve_credentials(&profile, keychain::get_password, keychain::get).map_err(|m| CliError::refused("CREDENTIALS_MISSING", m))?;
    let socket = helper_client::socket_path();
    check_helper(&socket)?;
    let settings = SettingsStore::new().and_then(|s| s.get()).unwrap_or_default();
    let dns_fallback_servers = preconnect::fallback_dns_servers(settings.dns_fallback);

    let mut channel = Channel::open(&socket)?;
    // Como a GUI: só conecta sem sessão, para não trocar uma sessão que o usuário abriu.
    let current = channel.request(&helper_client::status_request())?;
    if current["state"] != "disconnected" {
        return Err(session_active(&format!("state {}", current["state"])));
    }
    disconnect_on_interrupt(socket.clone());
    let request = helper_client::connect_request(&profile, &creds, profile.otp_to_send(otp), &dns_fallback_servers, settings.auto_reconnect);
    channel.request(&request).map_err(|e| match e {
        HelperError::Refused(m) if m.contains("already active") => session_active(&m),
        e => e.into(),
    })?;

    let deadline = Instant::now() + Duration::from_secs(timeout);
    loop {
        let next = channel.next(deadline.saturating_duration_since(Instant::now()));
        // Com um Ctrl-C, o desfecho é o dele: nem a Sessão que subiu, nem o fim, o prazo ou o erro do canal.
        interrupt::yield_if_interrupted();
        let Some(frame) = next? else {
            let _ = helper_client::disconnect(&socket);
            return Err(CliError::refused("TIMEOUT", format!("The session did not come up in {timeout} s: login cancelled")));
        };
        if frame["event"] != "state" {
            continue;
        }
        match frame["state"].as_str() {
            Some("connected") => {
                if frame["full_tunnel"] == true {
                    eprintln!(
                        "warning: full tunnel: {}. To send only some networks through it: vpnconnect profile edit {} --route <CIDR>",
                        status::FULL_TUNNEL_WARNING,
                        frame["profile_id"].as_str().unwrap_or("<profile>")
                    );
                }
                status::print(out, frame);
                return Ok(());
            }
            Some("disconnected") => return Err(failure(&profile, &frame)),
            Some("waiting-saml") => {
                let url = frame["url"].as_str().unwrap_or_default();
                eprintln!("Log in through the browser: {url}");
                if !no_browser {
                    browser::open(url, browser_command);
                }
            }
            Some("waiting-push") => eprintln!("Waiting for you to approve the FortiToken push on your phone..."),
            Some("waiting-otp") => {
                let prompt: String = frame["prompt"].as_str().unwrap_or_default().chars().filter(|c| !c.is_control()).collect();
                eprintln!("{}The gateway asks for an OTP: {prompt}", console::stderr_mark(&prompt));
                eprintln!("Send it with: vpnconnect otp <code>");
            }
            _ => {}
        }
    }
}

fn session_active(detail: &str) -> CliError {
    CliError::refused("SESSION_ACTIVE", format!("A session is already active ({detail}): run `vpnconnect disconnect` first"))
}

/// O Helper responde e está na versão do app, o mesmo critério do `check_helper_status` da GUI.
fn check_helper(socket: &Path) -> Result<(), CliError> {
    let version = helper_client::version(socket).map_err(|e| match e {
        // Socket ausente: para quem usa a CLI, a saída é a mesma de um Helper nunca instalado.
        HelperError::Unavailable(m) => {
            CliError::failure("HELPER_NOT_INSTALLED", format!("The Helper is not installed or not running ({m}): {INSTALL_HINT}"))
        }
        e => e.into(),
    })?;
    let app = env!("CARGO_PKG_VERSION");
    if helper_installer::needs_update(Some(&version), app) {
        return Err(CliError::failure("HELPER_OUTDATED", format!("The Helper is {version} and the app is {app}: {INSTALL_HINT}")));
    }
    Ok(())
}

/// O `disconnected` que encerrou a tentativa, no código da tabela.
fn failure(profile: &VpnProfile, frame: &Value) -> CliError {
    let reason = frame["reason"].as_str().filter(|r| !r.is_empty());
    if let Some(question) = Question::parse(frame) {
        let (code, message) = match &question {
            Question::Certificate(digest) => (
                "CERT_UNTRUSTED",
                format!(
                    "{}. Only a human may trust it, after checking the digest: `vpnconnect profile trust <profile> {digest}`",
                    reason.unwrap_or("The gateway certificate is not trusted")
                ),
            ),
            Question::LoginOption(_) => {
                let kind = match profile.auth_type {
                    AuthType::Saml => "identity provider",
                    AuthType::Password | AuthType::Certificate => "password",
                };
                // O nome só se o shell o lê inteiro, sem aspas.
                let plain = profile.name.chars().all(|c| c.is_alphanumeric() || "-_.".contains(c)) && !profile.name.starts_with('-');
                let target = if plain { &profile.name } else { &profile.id };
                (
                    "LOGIN_OPTION_REQUIRED",
                    format!(
                        "The gateway offers several {kind} logins. Save one in the Profile and connect again: vpnconnect profile edit {target} --realm <id>"
                    ),
                )
            }
        };
        return CliError { question: Some(question), ..CliError::refused(code, message) };
    }
    match reason {
        Some(r) if Cause::parse(&frame["cause"]) == Some(Cause::LoginFailed) => CliError::refused("LOGIN_FAILED", r),
        Some(r) => CliError::refused("CONNECT_FAILED", r),
        None => CliError::refused("CONNECT_CANCELLED", "The login was cancelled before the session came up"),
    }
}

/// Ctrl-C com o login pendente manda `disconnect` ao Helper e sai com 130.
fn disconnect_on_interrupt(socket: PathBuf) {
    interrupt::runs(move || {
        let _ = helper_client::disconnect(&socket);
        eprintln!("Interrupted: login cancelled");
    });
}
