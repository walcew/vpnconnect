//! A velocidade da Sessão, a partir dos totais que o Helper manda: serve à GUI em Tauri e à fachada.

use std::time::Instant;

use chrono::Utc;

use crate::helper_client::{Incoming, Totals};
use crate::models::BandwidthPayload;

/// Última amostra de banda: os totais e o instante em que chegaram.
pub struct Sample {
    totals: Totals,
    at: Instant,
}

/// Converte os totais do Helper no payload que o frontend já consome; a velocidade
/// (bytes/s) vem da diferença para a amostra anterior, e a primeira amostra tem velocidade 0.
/// Qualquer estado zera a amostra: os contadores recomeçam a cada sessão, e o Helper manda
/// o estado ao abrir (ou reabrir) o canal, antes de qualquer banda.
pub fn bandwidth_update(prev: &mut Option<Sample>, incoming: &Incoming, now: Instant) -> Option<BandwidthPayload> {
    let totals = match incoming {
        Incoming::State { .. } => {
            *prev = None;
            return None;
        }
        Incoming::Bandwidth(totals) => *totals,
        Incoming::Log(_) | Incoming::Expiring(_) => return None,
    };
    let speed = |total: u64, before: u64, secs: f64| if secs > 0.0 { total.saturating_sub(before) as f64 / secs } else { 0.0 };
    let (rx_speed, tx_speed) = match prev {
        Some(Sample { totals: before, at }) => {
            let secs = now.duration_since(*at).as_secs_f64();
            (speed(totals.rx_bytes, before.rx_bytes, secs), speed(totals.tx_bytes, before.tx_bytes, secs))
        }
        None => (0.0, 0.0),
    };
    *prev = Some(Sample { totals, at: now });
    Some(BandwidthPayload {
        rx_bytes: totals.rx_bytes,
        tx_bytes: totals.tx_bytes,
        rx_speed,
        tx_speed,
        timestamp: Utc::now().to_rfc3339(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper_client::parse_frame;
    use chrono::DateTime;
    use serde_json::{json, Value};
    use std::time::Duration;

    fn event(body: Value) -> Value {
        let mut frame = json!({"v": 2, "type": "event"});
        frame.as_object_mut().unwrap().extend(body.as_object().unwrap().clone());
        frame
    }

    fn bandwidth_frame(rx: u64, tx: u64) -> Incoming {
        let frame = json!({"v": 2, "type": "event", "event": "bandwidth", "rx_bytes": rx, "tx_bytes": tx});
        parse_frame(&frame).expect("not a bandwidth event")
    }

    fn state_frame(state: &str) -> Incoming {
        parse_frame(&event(json!({"event": "state", "state": state}))).unwrap()
    }

    #[test]
    fn bandwidth_event_becomes_a_payload_with_the_speed_from_the_previous_sample() {
        let (mut prev, t0) = (None, Instant::now());

        let first = bandwidth_update(&mut prev, &bandwidth_frame(1000, 500), t0).unwrap();
        assert_eq!((first.rx_bytes, first.tx_bytes, first.rx_speed, first.tx_speed), (1000, 500, 0.0, 0.0));

        let second = bandwidth_update(&mut prev, &bandwidth_frame(3000, 500), t0 + Duration::from_secs(2)).unwrap();
        assert_eq!((second.rx_bytes, second.tx_bytes), (3000, 500));
        assert_eq!((second.rx_speed, second.tx_speed), (1000.0, 0.0));
        assert!(DateTime::parse_from_rfc3339(&second.timestamp).is_ok());
    }

    #[test]
    fn a_state_event_resets_the_speed_baseline() {
        // `connecting` de uma sessão nova e o estado enviado ao reabrir o canal seguem o mesmo caminho.
        for state in ["connecting", "connected", "disconnected"] {
            let (mut prev, t0) = (None, Instant::now());
            bandwidth_update(&mut prev, &bandwidth_frame(9_000_000, 9_000_000), t0);

            assert!(bandwidth_update(&mut prev, &state_frame(state), t0 + Duration::from_secs(1)).is_none());
            let first = bandwidth_update(&mut prev, &bandwidth_frame(100, 100), t0 + Duration::from_secs(2)).unwrap();
            assert_eq!((first.rx_speed, first.tx_speed), (0.0, 0.0), "after {}", state);
        }
    }
}
