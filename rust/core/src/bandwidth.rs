//! A velocidade da Sessão, a partir dos totais que o Helper manda.

use std::time::Instant;

use crate::helper_client::Totals;

/// Última amostra de banda: os totais e o instante em que chegaram.
pub struct Sample {
    totals: Totals,
    at: Instant,
}

/// Os totais de uma amostra e a velocidade até ela, em bytes/s.
pub struct Reading {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_speed: f64,
    pub tx_speed: f64,
}

/// A velocidade vem da diferença para a amostra anterior; a primeira tem velocidade 0.
pub fn bandwidth_update(prev: &mut Option<Sample>, totals: Totals, now: Instant) -> Reading {
    let speed = |total: u64, before: u64, secs: f64| if secs > 0.0 { total.saturating_sub(before) as f64 / secs } else { 0.0 };
    let (rx_speed, tx_speed) = match prev {
        Some(Sample { totals: before, at }) => {
            let secs = now.duration_since(*at).as_secs_f64();
            (speed(totals.rx_bytes, before.rx_bytes, secs), speed(totals.tx_bytes, before.tx_bytes, secs))
        }
        None => (0.0, 0.0),
    };
    *prev = Some(Sample { totals, at: now });
    Reading { rx_bytes: totals.rx_bytes, tx_bytes: totals.tx_bytes, rx_speed, tx_speed }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn the_speed_comes_from_the_previous_sample() {
        let (mut prev, t0) = (None, Instant::now());

        let first = bandwidth_update(&mut prev, Totals { rx_bytes: 1000, tx_bytes: 500 }, t0);
        assert_eq!((first.rx_bytes, first.tx_bytes, first.rx_speed, first.tx_speed), (1000, 500, 0.0, 0.0));

        let second = bandwidth_update(&mut prev, Totals { rx_bytes: 3000, tx_bytes: 500 }, t0 + Duration::from_secs(2));
        assert_eq!((second.rx_bytes, second.tx_bytes), (3000, 500));
        assert_eq!((second.rx_speed, second.tx_speed), (1000.0, 0.0));
    }
}
