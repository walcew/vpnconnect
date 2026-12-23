//! A banda da Sessão no ar: o último minuto das amostras do Helper e o que a janela desenha delas.
//! Vai à casca à parte do snapshot, para uma amostra por segundo não redesenhar a janela.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};

use crate::bandwidth::{bandwidth_update, Sample};
use crate::helper_client::{Incoming, Totals};
use crate::models::BandwidthPayload;

/// O quanto o gráfico mostra.
const WINDOW: Duration = Duration::from_secs(60);
/// A menor escala do gráfico, para o ruído de uma Sessão parada não ocupar a altura toda.
const MIN_SCALE: f64 = 1024.0;
const CHART: &str = "Download and upload speed over the last minute.";

/// A banda como a janela a desenha.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct Throughput {
    pub title: String,
    pub down_label: String,
    /// A velocidade de agora.
    pub down: String,
    pub up_label: String,
    pub up: String,
    /// A velocidade no topo do gráfico; vazio sem amostras.
    pub scale: String,
    pub totals: String,
    /// O gráfico lido pelo leitor de tela.
    pub spoken_label: String,
    /// O último minuto, do mais antigo ao mais novo.
    pub down_line: Vec<ChartPoint>,
    pub up_line: Vec<ChartPoint>,
}

/// Uma amostra no gráfico, de 0 a 1: `x` é o tempo (1 é agora) e `y` a velocidade sobre a escala.
#[derive(Debug, Clone, Copy, PartialEq, uniffi::Record)]
pub struct ChartPoint {
    pub x: f64,
    pub y: f64,
}

#[derive(Default)]
pub(super) struct History {
    /// O `since` da Sessão das amostras: outra Sessão, outra linha de base e outro gráfico.
    since: Option<DateTime<Utc>>,
    last: Option<Sample>,
    readings: VecDeque<(Instant, BandwidthPayload)>,
}

impl History {
    /// Uma amostra da Sessão que começou em `since`.
    pub fn push(&mut self, since: DateTime<Utc>, totals: Totals, at: Instant) {
        if self.since != Some(since) {
            *self = Self { since: Some(since), ..Self::default() };
        }
        let Some(reading) = bandwidth_update(&mut self.last, &Incoming::Bandwidth(totals), at) else { return };
        self.readings.push_back((at, reading));
        while self.readings.front().is_some_and(|(first, _)| at.duration_since(*first) > WINDOW) {
            self.readings.pop_front();
        }
    }

    /// Na Reconexão automática da Sessão que começou em `since`: sem túnel a velocidade é zero, e os
    /// totais são os de antes da queda.
    pub fn stopped(&self, since: DateTime<Utc>) -> Throughput {
        Throughput {
            down: rate(0.0),
            up: rate(0.0),
            totals: self.latest(Some(since)).map_or_else(String::new, |(_, r)| transferred(r)),
            spoken_label: format!("{CHART} No traffic while reconnecting."),
            ..self.view(None)
        }
    }

    /// A última amostra da Sessão que começou em `since`.
    fn latest(&self, since: Option<DateTime<Utc>>) -> Option<&(Instant, BandwidthPayload)> {
        self.readings.back().filter(|_| since.is_some() && since == self.since)
    }

    /// O que mostrar da Sessão que começou em `since`; sem Sessão no ar ou amostra dela, os campos vazios.
    pub fn view(&self, since: Option<DateTime<Utc>>) -> Throughput {
        let now = self.latest(since);
        let Some((now, latest)) = now else {
            return Throughput {
                title: "Throughput".into(),
                down_label: "Down".into(),
                down: "—".into(),
                up_label: "Up".into(),
                up: "—".into(),
                scale: String::new(),
                totals: "Waiting for the first reading…".into(),
                spoken_label: format!("{CHART} No readings yet."),
                down_line: Vec::new(),
                up_line: Vec::new(),
            };
        };
        let scale = self.readings.iter().fold(MIN_SCALE, |max, (_, r)| max.max(r.rx_speed).max(r.tx_speed));
        let line = |speed: fn(&BandwidthPayload) -> f64| {
            let point = |(at, r): &(Instant, BandwidthPayload)| ChartPoint {
                x: 1.0 - now.duration_since(*at).as_secs_f64() / WINDOW.as_secs_f64(),
                y: speed(r) / scale,
            };
            self.readings.iter().map(point).collect()
        };
        let (down, up) = (rate(latest.rx_speed), rate(latest.tx_speed));
        Throughput {
            title: "Throughput".into(),
            down_label: "Down".into(),
            spoken_label: format!("{CHART} Down {down}, up {up}, peak {}.", rate(scale)),
            down,
            up_label: "Up".into(),
            up,
            scale: rate(scale),
            totals: transferred(latest),
            down_line: line(|r| r.rx_speed),
            up_line: line(|r| r.tx_speed),
        }
    }
}

fn transferred(reading: &BandwidthPayload) -> String {
    format!("{} received · {} sent", size(reading.rx_bytes as f64), size(reading.tx_bytes as f64))
}

fn rate(bytes_per_sec: f64) -> String {
    format!("{}/s", size(bytes_per_sec))
}

/// Em múltiplos de 1024, como a GUI em Tauri.
fn size(bytes: f64) -> String {
    if bytes < 1023.5 {
        return format!("{bytes:.0} B");
    }
    let units = ["KB", "MB", "GB", "TB"];
    let (mut value, mut unit) = (bytes / 1024.0, 0);
    // 1023.95 já arredondaria para "1024.0".
    while value >= 1023.95 && unit + 1 < units.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", units[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn totals(rx_bytes: u64, tx_bytes: u64) -> Totals {
        Totals { rx_bytes, tx_bytes }
    }

    #[test]
    fn the_chart_keeps_the_last_minute_scaled_by_its_peak() {
        let (mut history, since, start) = (History::default(), Utc::now(), Instant::now());
        for second in 0..=90 {
            // 4 KB/s de descida e 1 KB/s de subida.
            history.push(since, totals(second * 4096, second * 1024), start + Duration::from_secs(second));
        }
        let view = history.view(Some(since));
        assert_eq!((view.down.as_str(), view.up.as_str(), view.scale.as_str()), ("4.0 KB/s", "1.0 KB/s", "4.0 KB/s"));
        assert_eq!(view.down_line.len(), 61);
        assert_eq!(view.down_line.first(), Some(&ChartPoint { x: 0.0, y: 1.0 }));
        assert_eq!(view.down_line.last(), Some(&ChartPoint { x: 1.0, y: 1.0 }));
        assert_eq!(view.up_line.last(), Some(&ChartPoint { x: 1.0, y: 0.25 }));
        // Outra Sessão, ou nenhuma, não vê nada disto.
        for other in [None, Some(since + chrono::Duration::seconds(1))] {
            assert_eq!(history.view(other).down_line, []);
        }
    }

    #[test]
    fn an_idle_session_keeps_the_minimum_scale() {
        let (mut history, since, start) = (History::default(), Utc::now(), Instant::now());
        history.push(since, totals(10, 10), start);
        history.push(since, totals(20, 10), start + Duration::from_secs(1));
        let view = history.view(Some(since));
        assert_eq!((view.down.as_str(), view.scale.as_str()), ("10 B/s", "1.0 KB/s"));
        assert!(view.down_line[1].y < 0.01);
    }

    #[test]
    fn sizes_move_up_a_unit_before_reading_1024() {
        let kb = 1024.0;
        for (bytes, text) in [
            (0.0, "0 B"),
            (1023.0, "1023 B"),
            (1536.0, "1.5 KB"),
            (kb * kb - 1.0, "1.0 MB"),
            (240.0 * kb * kb, "240.0 MB"),
            (1.8 * kb * kb * kb, "1.8 GB"),
            (5000.0 * kb * kb * kb * kb, "5000.0 TB"),
        ] {
            assert_eq!(size(bytes), text);
        }
    }
}
