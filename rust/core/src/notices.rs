//! A regra das notificações das janelas sobre a Sessão: quando avisar uma queda, uma expiração, a
//! expiração próxima ou o full tunnel, e com que texto. A casca só entrega.

use chrono::{DateTime, TimeZone};

use crate::helper_client::Cause;
use crate::models::{ConnectionState, FULL_TUNNEL_NOTICE};
use crate::wording::{this_computer, tray};

const RECONNECT_HINT: &str = concat!("Use Connect in the app or ", tray!(), " to reconnect.");

/// Notificação: título e corpo.
pub type Notice = (&'static str, &'static str);

const EXPIRING_HINT: &str = "Reconnect afterwards to keep using the VPN.";

/// O aviso de expiração próxima, com a hora no fuso `zone`; `None` se o horário não se lê.
pub fn expiring_notice<Z: TimeZone>(expires_at: &str, zone: &Z) -> Option<(String, &'static str)>
where
    Z::Offset: std::fmt::Display,
{
    let at = DateTime::parse_from_rfc3339(expires_at).ok()?.with_timezone(zone);
    Some((format!("Session expires at {}", at.format("%H:%M")), EXPIRING_HINT))
}

/// O app saiu sem a confirmação de que a Sessão acabou.
pub const STILL_UP_NOTICE: Notice =
    ("The VPN may still be connected", "VPN Connect quit before the session ended. Open it again to check and disconnect.");

/// O que a regra lembra da Sessão entre um estado e o seguinte.
#[derive(Default)]
pub struct SessionNotices {
    /// A Sessão chegou a `connected` e não terminou. Dura pela reconexão do Helper
    /// (`connecting` com `resuming`), que não é uma queda para o usuário.
    up: bool,
    /// A Sessão já estava em full tunnel antes deste estado.
    full_tunnel: bool,
}

impl SessionNotices {
    /// Os avisos do estado que chegou. A queda só avisa a partir de uma Sessão no ar, e uma só vez:
    /// o `disconnected` repetido ao reabrir o canal de eventos não avisa de novo. Na reconexão
    /// do Helper nada avisa, nem na queda nem na volta; ela só avisa ao desistir, com a causa.
    pub fn on_state(&mut self, state: &ConnectionState, cause: Option<Cause>) -> Vec<Notice> {
        match state {
            ConnectionState::Connected { .. } => {
                let notice = (state.is_full_tunnel() && !self.full_tunnel).then_some((
                    FULL_TUNNEL_NOTICE,
                    concat!("The organization behind the VPN can see all of ", this_computer!(), "'s traffic. To limit it, set the networks in the Profile."),
                ));
                (self.up, self.full_tunnel) = (true, state.is_full_tunnel());
                notice.into_iter().collect()
            }
            ConnectionState::Connecting { resuming: true, .. } => vec![],
            _ => {
                let notice = cause.filter(|_| self.up).and_then(|cause| match cause {
                    Cause::TunnelDropped => Some(("Disconnected: tunnel dropped", RECONNECT_HINT)),
                    Cause::Expired => Some(("Session expired", RECONNECT_HINT)),
                    // A recusa de login não é queda: o erro já aparece no estado, sem aviso nem reconexão.
                    Cause::LoginFailed => None,
                });
                *self = Self::default();
                notice.into_iter().collect()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{FixedOffset, Utc};

    #[test]
    fn expiring_notice_shows_the_time_in_the_given_zone() {
        let zone = FixedOffset::west_opt(3 * 3600).unwrap();
        let (title, body) = expiring_notice("2026-03-04T20:30:00Z", &zone).unwrap();
        assert_eq!((title.as_str(), body), ("Session expires at 17:30", EXPIRING_HINT));
        assert!(expiring_notice("not a time", &zone).is_none());
    }

    fn connected(full_tunnel: bool) -> ConnectionState {
        ConnectionState::Connected { profile_id: "p1".into(), ip: "10.0.0.2".into(), since: Utc::now(), expires_at: None, dns_servers: vec![], dns_domains: vec![], full_tunnel }
    }

    fn connecting(resuming: bool) -> ConnectionState {
        ConnectionState::Connecting { profile_id: "p1".into(), resuming }
    }

    fn ended(cause: Option<Cause>) -> (ConnectionState, Option<Cause>) {
        (ConnectionState::Error { message: "x".into() }, cause)
    }

    /// Os títulos avisados a cada estado que o canal entrega, em ordem.
    fn titles(states: &[(ConnectionState, Option<Cause>)]) -> Vec<Vec<&'static str>> {
        let mut rule = SessionNotices::default();
        states.iter().map(|(s, c)| rule.on_state(s, *c).into_iter().map(|n| n.0).collect()).collect()
    }

    fn plain(state: ConnectionState) -> (ConnectionState, Option<Cause>) {
        (state, None)
    }

    #[test]
    fn dropped_or_expired_session_notifies_only_on_the_transition_from_connected() {
        for (cause, title) in [(Cause::TunnelDropped, "Disconnected: tunnel dropped"), (Cause::Expired, "Session expired")] {
            // O estado inicial de um canal reaberto repete o disconnected com a causa.
            let seen = titles(&[plain(connected(false)), ended(Some(cause)), ended(Some(cause))]);
            assert_eq!(seen, [vec![], vec![title], vec![]]);
        }
    }

    #[test]
    fn login_error_and_normal_disconnect_do_not_notify() {
        let seen = titles(&[
            plain(connected(false)),
            ended(None),
            // Recusa de login nunca é queda, nem a partir de connected.
            plain(connected(false)),
            ended(Some(Cause::LoginFailed)),
            // Causa sem ter passado por connected (canal aberto depois da queda já notificada).
            ended(Some(Cause::Expired)),
        ]);
        assert!(seen.iter().all(Vec::is_empty), "{seen:?}");
    }

    #[test]
    fn full_tunnel_notifies_once_when_the_session_comes_up() {
        // Conectou em full tunnel: avisa; o mesmo estado repetido não avisa de novo.
        let seen = titles(&[plain(connecting(false)), plain(connected(true)), plain(connected(true))]);
        assert_eq!(seen, [vec![], vec![FULL_TUNNEL_NOTICE], vec![]]);
        // Caiu e voltou sem a reconexão do Helper (a Sessão terminou): avisa de novo.
        let seen = titles(&[plain(connected(true)), ended(None), plain(connecting(false)), plain(connected(true))]);
        assert_eq!(seen, [vec![FULL_TUNNEL_NOTICE], vec![], vec![], vec![FULL_TUNNEL_NOTICE]]);
        // Split tunnel não avisa.
        let seen = titles(&[plain(connecting(false)), plain(connected(false))]);
        assert!(seen.iter().all(Vec::is_empty), "{seen:?}");
    }

    #[test]
    fn the_helper_reconnecting_notifies_neither_the_drop_nor_the_return() {
        for full in [false, true] {
            let first = if full { vec![FULL_TUNNEL_NOTICE] } else { vec![] };
            let seen = titles(&[plain(connected(full)), plain(connecting(true)), plain(connecting(true)), plain(connected(full))]);
            assert_eq!(seen, [first, vec![], vec![], vec![]], "full tunnel: {full}");
        }
    }

    #[test]
    fn full_tunnel_notice_on_return_only_if_the_session_was_not_full_tunnel_before() {
        let seen = titles(&[
            plain(connected(false)),
            plain(connecting(true)),
            plain(connected(true)),
            plain(connecting(true)),
            plain(connected(true)),
        ]);
        assert_eq!(seen, [vec![], vec![], vec![FULL_TUNNEL_NOTICE], vec![], vec![]]);
    }

    #[test]
    fn giving_up_the_reconnection_notifies_with_the_cause_coming_from_connecting() {
        for (cause, title) in [(Cause::TunnelDropped, "Disconnected: tunnel dropped"), (Cause::Expired, "Session expired")] {
            let seen = titles(&[plain(connected(false)), plain(connecting(true)), ended(Some(cause)), ended(Some(cause))]);
            assert_eq!(seen, [vec![], vec![], vec![title], vec![]]);
        }
        // `disconnect` ou `cancel` na reconexão termina sem causa: nada a avisar.
        let seen = titles(&[plain(connected(false)), plain(connecting(true)), ended(None)]);
        assert!(seen.iter().all(Vec::is_empty), "{seen:?}");
    }

    #[test]
    fn a_reconnection_seen_only_after_the_channel_opened_does_not_notify_on_giving_up() {
        // O app abriu no meio da reconexão: não viu a Sessão no ar, então não avisa a queda.
        let seen = titles(&[plain(connecting(true)), ended(Some(Cause::TunnelDropped))]);
        assert!(seen.iter().all(Vec::is_empty), "{seen:?}");
    }
}
