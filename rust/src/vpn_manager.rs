use tauri::{AppHandle, Emitter};

use crate::models::*;
use crate::preconnect::{check_otp_provided, extra_args_notice, fallback_dns_servers, resolve_credentials};
use crate::profile_store::ProfileStore;

pub struct VpnManager {
    state: ConnectionState,
    /// Fica aqui para o Mutex do manager serializar as gravações da GUI: cada uma lê e regrava o arquivo todo.
    pub profile_store: ProfileStore,
    selected_profile_id: Option<String>,
}

impl VpnManager {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            state: ConnectionState::Disconnected,
            profile_store: ProfileStore::new()?,
            selected_profile_id: None,
        })
    }

    pub fn get_state(&self) -> &ConnectionState {
        &self.state
    }

    pub fn selected_profile_id(&self) -> Option<&str> {
        self.selected_profile_id.as_deref()
    }

    pub fn set_selected_profile(&mut self, id: &str) {
        self.selected_profile_id = Some(id.to_string());
    }

    /// Limpa a seleção da tray se o Profile sumiu (por exemplo, removido pela CLI).
    pub fn clear_selection_if_missing(&mut self, profiles: &[VpnProfile]) {
        if let Some(id) = &self.selected_profile_id {
            if !profiles.iter().any(|p| &p.id == id) {
                self.selected_profile_id = None;
            }
        }
    }

    /// Atualiza o estado interno a partir de um payload de estado, vindo dos eventos do Helper.
    pub fn sync_state_from_payload(&mut self, payload: &ConnectionStatusPayload) {
        let new_state = match payload.state.as_str() {
            "Disconnected" => ConnectionState::Disconnected,
            "Connecting" => ConnectionState::Connecting {
                profile_id: payload.profile_id.clone().unwrap_or_default(),
                resuming: payload.resuming,
            },
            "WaitingSaml" => ConnectionState::WaitingSaml {
                profile_id: payload.profile_id.clone().unwrap_or_default(),
                url: payload.message.clone().unwrap_or_default(),
            },
            "WaitingPush" => ConnectionState::WaitingPush {
                profile_id: payload.profile_id.clone().unwrap_or_default(),
            },
            "WaitingOtp" => ConnectionState::WaitingOtp {
                profile_id: payload.profile_id.clone().unwrap_or_default(),
                prompt: payload.message.clone().unwrap_or_default(),
            },
            "Connected" => ConnectionState::Connected {
                profile_id: payload.profile_id.clone().unwrap_or_default(),
                ip: payload.ip.clone().unwrap_or_else(|| "unknown".into()),
                since: payload
                    .since
                    .as_deref()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|d| d.with_timezone(&chrono::Utc))
                    .unwrap_or_else(chrono::Utc::now),
                // A GUI em Tauri não mostra a expiração.
                expires_at: None,
                dns_servers: payload.dns_servers.clone(),
                dns_domains: payload.dns_domains.clone(),
                full_tunnel: payload.full_tunnel,
            },
            "Disconnecting" => ConnectionState::Disconnecting,
            "Error" => ConnectionState::Error {
                message: payload.message.clone().unwrap_or_default(),
            },
            _ => return,
        };
        self.state = new_state;
    }

    fn set_state(&mut self, state: ConnectionState, app_handle: &AppHandle) {
        self.state = state;
        let payload = ConnectionStatusPayload::from(&self.state);
        let _ = app_handle.emit("connection-status-changed", &payload);
        // NOTE: Do NOT call refresh_tray_menu here — we may be inside a Mutex lock.
        // Tray refresh is driven by listening to the "connection-status-changed" event.
        // update_tray_icon is safe here — it doesn't access the Mutex.
        crate::tray::update_tray_icon(app_handle, &self.state);
    }

    /// Conecta pelo Engine do Helper. O progresso e o resultado chegam depois por eventos de estado.
    pub fn connect(
        &mut self,
        profile_id: &str,
        app_handle: &AppHandle,
        dns_fallback: bool,
        auto_reconnect: bool,
        otp: Option<&str>,
    ) -> Result<(), String> {
        match &self.state {
            ConnectionState::Disconnected | ConnectionState::Error { .. } => {}
            _ => return Err("Already connecting or connected".to_string()),
        }
        let profile = self
            .profile_store
            .get_by_id(profile_id)?
            .ok_or_else(|| format!("Profile '{}' not found", profile_id))?;
        check_otp_provided(&profile, otp)?;
        let otp = profile.otp_to_send(otp);
        let fallback_dns = fallback_dns_servers(dns_fallback);
        let result = resolve_credentials(&profile, vpnconnect_core::keychain::get_password).and_then(|creds| {
            self.set_state(
                ConnectionState::Connecting { profile_id: profile_id.to_string(), resuming: false },
                app_handle,
            );
            if let Some(message) = extra_args_notice(&profile) {
                let payload = LogLinePayload { timestamp: chrono::Utc::now().to_rfc3339(), level: "warn".into(), message };
                let _ = app_handle.emit("log-line", &payload);
            }
            crate::helper_client::connect(
                &crate::helper_client::socket_path(),
                &profile,
                &creds,
                otp,
                &fallback_dns,
                auto_reconnect,
            )
            .map_err(String::from)
        });
        if let Err(e) = &result {
            self.set_state(ConnectionState::Error { message: e.clone() }, app_handle);
        }
        result
    }

    /// Começa a desconexão: põe o estado em Disconnecting e volta na hora.
    pub fn begin_disconnect(&mut self, app_handle: &AppHandle) {
        self.set_state(ConnectionState::Disconnecting, app_handle);
    }

    /// Pede o `disconnect` ao Engine, que também encerra um login pendente; o estado final chega por evento.
    pub fn finish_disconnect(&mut self, app_handle: &AppHandle) {
        let path = &crate::helper_client::socket_path();
        if let Err(e) = crate::helper_client::disconnect(path) {
            self.set_state(ConnectionState::Error { message: e.into() }, app_handle);
            return;
        }
        // Sem sessão ativa o Helper não emite estado novo e o Disconnecting ficaria
        // preso; um `status` fecha esse caso. Se ainda não caiu, o evento fecha.
        if let Ok(ConnectionState::Disconnected) = crate::helper_client::status(path) {
            self.set_state(ConnectionState::Disconnected, app_handle);
        }
    }

    /// Desconexão completa e síncrona (usada pelo menu da tray).
    pub fn disconnect(&mut self, app_handle: AppHandle) -> Result<(), String> {
        self.begin_disconnect(&app_handle);
        self.finish_disconnect(&app_handle);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_is_cleared_only_when_its_profile_is_gone() {
        let profile = |id: &str| VpnProfile { id: id.to_string(), ..VpnProfile::default() };
        let mut mgr = VpnManager::new().unwrap();
        mgr.set_selected_profile("p1");
        mgr.clear_selection_if_missing(&[profile("p1"), profile("p2")]);
        assert_eq!(mgr.selected_profile_id(), Some("p1"));
        mgr.clear_selection_if_missing(&[profile("p2")]);
        assert_eq!(mgr.selected_profile_id(), None);
    }
}
