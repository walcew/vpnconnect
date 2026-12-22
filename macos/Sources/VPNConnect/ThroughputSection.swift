import SwiftUI
import VPNConnectCore

/// A banda da Sessão: as velocidades, o último minuto e os totais.
struct ThroughputSection: View {
    @ObservedObject var model: ThroughputModel

    var body: some View {
        if let throughput = model.value {
            Section(throughput.title) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 18) {
                        speed(throughput.downLabel, throughput.down, .down)
                        speed(throughput.upLabel, throughput.up, .up)
                        Spacer(minLength: 0)
                        Text(throughput.scale)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .accessibilityHidden(true)
                    }
                    BandwidthChart(down: throughput.downLine, up: throughput.upLine)
                        .frame(height: 90)
                        // O rótulo muda a cada amostra: quem o lê pergunta, sem anúncio a cada segundo.
                        .accessibilityElement()
                        .accessibilityLabel(throughput.spokenLabel)
                        .accessibilityAddTraits([.isImage, .updatesFrequently])
                    Text(throughput.totals)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                .monospacedDigit()
            }
        }
    }

    private func speed(_ label: String, _ value: String, _ series: Series) -> some View {
        HStack(spacing: 5) {
            // A legenda: o traço do gráfico, que se distingue também sem a cor.
            Segment().stroke(series.color, style: series.stroke).frame(width: 16, height: 2)
                .accessibilityHidden(true)
            Text(label).foregroundStyle(.secondary)
            Text(value).fontWeight(.semibold)
        }
        .accessibilityElement(children: .combine)
    }
}

/// Descida cheia e com área, subida tracejada.
private enum Series {
    case down, up

    var color: Color {
        switch self {
        case .down: .accentColor
        case .up: .secondary
        }
    }

    var stroke: StrokeStyle {
        switch self {
        case .down: StrokeStyle(lineWidth: 2, lineJoin: .round)
        case .up: StrokeStyle(lineWidth: 1.5, lineJoin: .round, dash: [4, 3])
        }
    }
}

/// Sem animação: cada amostra troca o desenho de uma vez, o que também atende Reduzir Movimento.
private struct BandwidthChart: View {
    let down: [ChartPoint]
    let up: [ChartPoint]

    var body: some View {
        ZStack {
            VStack(spacing: 0) {
                Divider()
                Spacer()
                Divider()
                Spacer()
                Divider()
            }
            Line(points: down, closed: true).fill(Series.down.color.opacity(0.18))
            Line(points: down).stroke(Series.down.color, style: Series.down.stroke)
            Line(points: up).stroke(Series.up.color, style: Series.up.stroke)
        }
    }
}

/// Os pontos de 0 a 1, ligados; `closed` desce até a base para preencher a área.
private struct Line: Shape {
    let points: [ChartPoint]
    var closed = false

    func path(in rect: CGRect) -> Path {
        let line = points.map { CGPoint(x: rect.minX + $0.x * rect.width, y: rect.maxY - $0.y * rect.height) }
        return Path { p in
            guard let first = line.first, let last = line.last else { return }
            p.addLines(line)
            if closed {
                p.addLine(to: CGPoint(x: last.x, y: rect.maxY))
                p.addLine(to: CGPoint(x: first.x, y: rect.maxY))
                p.closeSubpath()
            }
        }
    }
}

private struct Segment: Shape {
    func path(in rect: CGRect) -> Path {
        Path { $0.addLines([CGPoint(x: rect.minX, y: rect.midY), CGPoint(x: rect.maxX, y: rect.midY)]) }
    }
}
