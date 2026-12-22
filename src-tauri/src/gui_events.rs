//! Camada Tauri sobre o cliente do Helper: liga o canal de eventos ao manager, aos eventos
//! do front, às notificações e à tray.

use std::sync::Mutex;
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager};

use crate::bandwidth::bandwidth_update;
use crate::helper_client::{run_events, socket_path, Incoming};
use crate::models::*;
use crate::notices::SessionNotices;
use crate::vpn_manager::VpnManager;

/// Os eventos são a única fonte da verdade do estado. O lock é
/// bloqueante (e não `try_lock`) para que um evento chegando durante um
/// connect/disconnect em andamento espere o comando soltar o manager em vez de se perder.
fn apply_state(manager: &Mutex<VpnManager>, state: &ConnectionState) {
    manager
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .sync_state_from_payload(&ConnectionStatusPayload::from(state));
}

/// Evento do Tauri que uma transição de estado pede além do próprio estado: `saml-url` na
/// transição `connecting` -> `waiting-saml`, `gateway-otp` na `connecting` -> `waiting-otp` e
/// `cert-warning` na `connecting` -> erro por
/// certificado não confiável. `connecting` guarda o Profile da tentativa em curso, então o
/// estado inicial repetido de uma reconexão do canal não reabre a aba nem o diálogo.
fn transition(connecting: &mut Option<String>, state: &ConnectionState, cert_digest: Option<&str>) -> Option<(&'static str, Value)> {
    if let ConnectionState::Connecting { profile_id, .. } = state {
        *connecting = Some(profile_id.clone());
        return None;
    }
    let profile_id = connecting.take()?;
    match (state, cert_digest) {
        // O front abre a URL no navegador padrão e mostra o diálogo "Trust & Reconnect".
        (ConnectionState::WaitingSaml { url, .. }, _) => Some(("saml-url", json!({"url": url}))),
        // O diálogo do OTP fica na janela; ela aparece mesmo se o connect saiu da tray.
        (ConnectionState::WaitingOtp { .. }, _) => Some(("gateway-otp", json!({"profile_id": profile_id}))),
        (ConnectionState::Error { .. }, Some(digest)) => Some(("cert-warning", json!({"digest": digest, "profile_id": profile_id}))),
        _ => None,
    }
}

const EXPIRING_HINT: &str = "Reconnect afterwards to keep using the VPN.";

/// Título do aviso de expiração, no horário local.
fn expiring_notice(expires_at: &str) -> Option<String> {
    let at = DateTime::parse_from_rfc3339(expires_at).ok()?.with_timezone(&chrono::Local);
    Some(format!("Session expires at {}", at.format("%H:%M")))
}

fn notify(app: &AppHandle, title: &str, body: &str) {
    use tauri_plugin_notification::NotificationExt;
    if let Err(e) = app.notification().builder().title(title).body(body).show() {
        log::warn!("Failed to show notification: {}", e);
    }
}

/// Liga o canal de eventos ao manager, aos eventos do Tauri e à tray.
pub fn start(app: AppHandle) {
    std::thread::spawn(move || {
        let mut connecting = None;
        let mut notices = SessionNotices::default();
        let mut sample = None;
        run_events(&socket_path(), |incoming| {
            if let Some(payload) = bandwidth_update(&mut sample, &incoming, Instant::now()) {
                let _ = app.emit("bandwidth-update", payload);
            }
            match incoming {
                Incoming::State { state, cert_digest, cause } => {
                    if let Some((event, payload)) = transition(&mut connecting, &state, cert_digest.as_deref()) {
                        if event == "gateway-otp" {
                            let handle = app.clone();
                            let _ = app.run_on_main_thread(move || crate::show_main_window(&handle));
                        }
                        let _ = app.emit(event, payload);
                    }
                    // Desktop não tem botão de ação na notificação: reconectar é o Connect da janela e da tray.
                    for (title, body) in notices.on_state(&state, cause) {
                        notify(&app, title, body);
                    }
                    crate::tray::update_tray_icon(&app, &state);
                    let _ = app.emit("connection-status-changed", ConnectionStatusPayload::from(&state));
                    apply_state(&app.state::<Mutex<VpnManager>>(), &state);
                    // Depois do sync, para o menu refletir o estado novo.
                    crate::tray::refresh_tray_menu(&app);
                }
                Incoming::Bandwidth(_) => {}
                Incoming::Expiring(expires_at) => {
                    if let Some(title) = expiring_notice(&expires_at) {
                        notify(&app, &title, EXPIRING_HINT);
                    }
                }
                Incoming::Log(message) => {
                    let _ = app.emit(
                        "log-line",
                        // shortcut: o Helper não manda nível, tudo vai como info; evolui se o evento de log ganhar nível
                        LogLinePayload { timestamp: Utc::now().to_rfc3339(), level: "info".into(), message },
                    );
                }
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn error(message: &str) -> ConnectionState {
        ConnectionState::Error { message: message.into() }
    }

    fn connecting(id: &str) -> ConnectionState {
        ConnectionState::Connecting { profile_id: id.into(), resuming: false }
    }

    #[test]
    fn certificate_warning_comes_from_the_cert_digest_field() {
        let digest = "ab".repeat(32);
        let mut pending = None;
        assert!(transition(&mut pending, &connecting("p1"), None).is_none());
        let action = transition(&mut pending, &error("TLS handshake failed"), Some(&digest));
        assert_eq!(action, Some(("cert-warning", json!({"digest": digest, "profile_id": "p1"}))));
    }

    #[test]
    fn digest_text_in_the_reason_does_not_open_the_dialog() {
        let reason = format!("Login failed: sha256 digest {}", "cd".repeat(32));
        let mut pending = None;
        transition(&mut pending, &connecting("p1"), None);
        assert!(transition(&mut pending, &error(&reason), None).is_none());
    }

    #[test]
    fn repeated_old_error_after_a_channel_reconnect_does_not_reopen_the_dialog() {
        let digest = "ab".repeat(32);
        let mut pending = None;
        transition(&mut pending, &connecting("p1"), None);
        assert!(transition(&mut pending, &error("x"), Some(&digest)).is_some());
        // O estado inicial da conexão reaberta repete o erro, sem um connecting antes.
        assert!(transition(&mut pending, &error("x"), Some(&digest)).is_none());
    }

    #[test]
    fn state_event_during_a_running_command_is_not_lost() {
        let manager = Mutex::new(VpnManager::new().unwrap());
        let held = manager.lock().unwrap(); // connect/disconnect em andamento
        std::thread::scope(|s| {
            let event = s.spawn(|| {
                apply_state(&manager, &ConnectionState::Connecting { profile_id: "p1".into(), resuming: false })
            });
            std::thread::sleep(Duration::from_millis(200));
            assert!(!event.is_finished(), "event must wait for the lock, not give up");
            drop(held);
        });
        assert!(matches!(
            manager.lock().unwrap().get_state(),
            ConnectionState::Connecting { profile_id, .. } if profile_id == "p1"
        ));
    }

    #[test]
    fn saml_url_opens_only_on_the_transition_from_connecting() {
        let waiting = ConnectionState::WaitingSaml { profile_id: "p1".into(), url: "https://vpn/x".into() };
        let mut pending = None;
        // Estado inicial de uma reconexão do canal, sem connecting antes: não reabre.
        assert!(transition(&mut pending, &waiting, None).is_none());
        transition(&mut pending, &connecting("p1"), None);
        assert_eq!(transition(&mut pending, &waiting, None), Some(("saml-url", json!({"url": "https://vpn/x"}))));
        let otp = ConnectionState::WaitingOtp { profile_id: "p1".into(), prompt: "Code?".into() };
        assert!(transition(&mut pending, &otp, None).is_none());
        transition(&mut pending, &connecting("p1"), None);
        assert_eq!(transition(&mut pending, &otp, None), Some(("gateway-otp", json!({"profile_id": "p1"}))));
        assert!(transition(&mut pending, &waiting, None).is_none());
    }

    #[test]
    fn expiring_notice_shows_the_local_time() {
        let at = chrono::Local::now() + chrono::Duration::minutes(15);
        let title = expiring_notice(&at.to_rfc3339()).unwrap();
        assert_eq!(title, format!("Session expires at {}", at.format("%H:%M")));
        assert!(expiring_notice("not a time").is_none());
    }
}
