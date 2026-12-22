import SwiftUI
import VPNConnectCore

/// O glifo do Engine num ladrilho: uma torre no Fortinet, um pino com visto no Check Point.
/// São desenhos do app, e não os logos das marcas.
struct EngineTile: View {
    let engine: Engine
    let connected: Bool

    var body: some View {
        EngineGlyph(engine: engine)
            .fill(connected ? .white : Color.primary.opacity(0.8), style: FillStyle(eoFill: true))
            .frame(width: 18, height: 18)
            .frame(width: 28, height: 28)
            .background(
                connected ? AnyShapeStyle(Tone.connected.color) : AnyShapeStyle(.quaternary),
                in: RoundedRectangle(cornerRadius: 7, style: .continuous)
            )
    }
}

/// Desenhado numa grade de 24 por 24. A porta e o visto são furos, para terem a cor do ladrilho em
/// qualquer fundo.
private struct EngineGlyph: Shape {
    let engine: Engine

    func path(in rect: CGRect) -> Path {
        let glyph = switch engine {
        case .fortinet: Self.tower
        case .checkpoint: Self.pin
        }
        return glyph.applying(CGAffineTransform(scaleX: rect.width / 24, y: rect.height / 24))
    }

    private static let tower = Path { p in
        p.addLines([
            CGPoint(x: 7, y: 21), CGPoint(x: 7, y: 11.5), CGPoint(x: 5, y: 11.5), CGPoint(x: 5, y: 4), CGPoint(x: 8, y: 4),
            CGPoint(x: 8, y: 6.5), CGPoint(x: 10.5, y: 6.5), CGPoint(x: 10.5, y: 4), CGPoint(x: 13.5, y: 4),
            CGPoint(x: 13.5, y: 6.5), CGPoint(x: 16, y: 6.5), CGPoint(x: 16, y: 4), CGPoint(x: 19, y: 4),
            CGPoint(x: 19, y: 11.5), CGPoint(x: 17, y: 11.5), CGPoint(x: 17, y: 21),
        ])
        p.closeSubpath()
        p.move(to: CGPoint(x: 10.6, y: 21))
        p.addArc(center: CGPoint(x: 12, y: 17.4), radius: 1.4, startAngle: .degrees(180), endAngle: .degrees(360), clockwise: false)
        p.addLine(to: CGPoint(x: 13.4, y: 21))
        p.closeSubpath()
    }

    private static let pin = Path { p in
        let tip = CGPoint(x: 12, y: 21.5)
        p.addArc(center: CGPoint(x: 12, y: 10), radius: 7.5, startAngle: .degrees(180), endAngle: .degrees(360), clockwise: false)
        p.addCurve(to: tip, control1: CGPoint(x: 19.5, y: 15.3), control2: tip)
        p.addCurve(to: CGPoint(x: 4.5, y: 10), control1: tip, control2: CGPoint(x: 4.5, y: 15.3))
        p.closeSubpath()
        let check = Path { $0.addLines([CGPoint(x: 8.6, y: 10.2), CGPoint(x: 11, y: 12.6), CGPoint(x: 15.4, y: 7.8)]) }
        p.addPath(check.strokedPath(StrokeStyle(lineWidth: 2.2, lineCap: .round, lineJoin: .round)))
    }
}
