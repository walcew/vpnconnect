import SwiftUI
import VPNConnectCore

/// A marca do fabricante num ladrilho, numa cor só, para dizer com qual firewall o Profile conecta.
struct EngineTile: View {
    let engine: Engine
    let connected: Bool

    var body: some View {
        EngineGlyph(engine: engine)
            .fill(connected ? .white : Color.primary.opacity(0.8))
            .frame(width: 18, height: 18)
            .frame(width: 28, height: 28)
            .background(
                connected ? AnyShapeStyle(Tone.connected.color) : AnyShapeStyle(.quaternary),
                in: RoundedRectangle(cornerRadius: 7, style: .continuous)
            )
    }
}

/// A marca do Engine no quadro cinza dos estados vazios.
struct LargeEngineMark: View {
    let engine: Engine

    var body: some View {
        EngineGlyph(engine: engine)
            .fill(.secondary)
            .frame(width: 28, height: 28)
            .frame(width: 56, height: 56)
            .background(.quaternary, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// As marcas oficiais, convertidas do SVG para uma grade de 24 por 24: a da Fortinet e a do OpenVPN vêm do
/// Simple Icons, e a da Check Point, do logo no site dela.
private struct EngineGlyph: Shape {
    let engine: Engine

    func path(in rect: CGRect) -> Path {
        let glyph = switch engine {
        case .fortinet: Self.fortinetMark
        case .checkpoint: Self.checkPointMark
        case .openvpn: Self.openVPNMark
        }
        return glyph.applying(CGAffineTransform(scaleX: rect.width / 24, y: rect.height / 24))
    }

    private static let fortinetMark = Path { p in
        p.move(to: CGPoint(x: 0, y: 9.79))
        p.addLine(to: CGPoint(x: 6.79, y: 9.79))
        p.addLine(to: CGPoint(x: 6.79, y: 14.24))
        p.addLine(to: CGPoint(x: 0, y: 14.24))
        p.closeSubpath()
        p.move(to: CGPoint(x: 8.67, y: 3.46))
        p.addLine(to: CGPoint(x: 15.33, y: 3.46))
        p.addLine(to: CGPoint(x: 15.33, y: 7.91))
        p.addLine(to: CGPoint(x: 8.67, y: 7.91))
        p.closeSubpath()
        p.move(to: CGPoint(x: 8.67, y: 16.09))
        p.addLine(to: CGPoint(x: 15.33, y: 16.09))
        p.addLine(to: CGPoint(x: 15.33, y: 20.55))
        p.addLine(to: CGPoint(x: 8.67, y: 20.55))
        p.closeSubpath()
        p.move(to: CGPoint(x: 17.19, y: 9.78))
        p.addLine(to: CGPoint(x: 24, y: 9.78))
        p.addLine(to: CGPoint(x: 24, y: 14.24))
        p.addLine(to: CGPoint(x: 17.19, y: 14.24))
        p.closeSubpath()
        p.move(to: CGPoint(x: 2.79, y: 3.46))
        p.addCurve(to: CGPoint(x: 0, y: 7.42), control1: CGPoint(x: 1.37, y: 3.81), control2: CGPoint(x: 0.27, y: 5.4))
        p.addLine(to: CGPoint(x: 0, y: 7.93))
        p.addLine(to: CGPoint(x: 6.79, y: 7.93))
        p.addLine(to: CGPoint(x: 6.79, y: 3.45))
        p.closeSubpath()
        p.move(to: CGPoint(x: 0, y: 16.09))
        p.addLine(to: CGPoint(x: 0, y: 16.64))
        p.addCurve(to: CGPoint(x: 2.62, y: 20.54), control1: CGPoint(x: 0.24, y: 18.57), control2: CGPoint(x: 1.28, y: 20.11))
        p.addLine(to: CGPoint(x: 6.81, y: 20.54))
        p.addLine(to: CGPoint(x: 6.81, y: 16.09))
        p.closeSubpath()
        p.move(to: CGPoint(x: 24, y: 7.91))
        p.addLine(to: CGPoint(x: 24, y: 7.4))
        p.addCurve(to: CGPoint(x: 21.21, y: 3.43), control1: CGPoint(x: 23.73, y: 5.4), control2: CGPoint(x: 22.63, y: 3.81))
        p.addLine(to: CGPoint(x: 17.19, y: 3.43))
        p.addLine(to: CGPoint(x: 17.19, y: 7.88))
        p.addLine(to: CGPoint(x: 24, y: 7.88))
        p.closeSubpath()
        p.move(to: CGPoint(x: 21.38, y: 20.57))
        p.addCurve(to: CGPoint(x: 24, y: 16.67), control1: CGPoint(x: 22.7, y: 20.11), control2: CGPoint(x: 23.74, y: 18.6))
        p.addLine(to: CGPoint(x: 24, y: 16.12))
        p.addLine(to: CGPoint(x: 17.19, y: 16.12))
        p.addLine(to: CGPoint(x: 17.19, y: 20.57))
        p.closeSubpath()
    }

    private static let checkPointMark = Path { p in
        p.move(to: CGPoint(x: 18.23, y: 11.48))
        p.addCurve(to: CGPoint(x: 15.14, y: 11.37), control1: CGPoint(x: 17.3, y: 11.94), control2: CGPoint(x: 16.12, y: 11.89))
        p.addLine(to: CGPoint(x: 12.46, y: 15.03))
        p.addCurve(to: CGPoint(x: 13.03, y: 16.42), control1: CGPoint(x: 12.82, y: 15.44), control2: CGPoint(x: 12.98, y: 15.9))
        p.addCurve(to: CGPoint(x: 12.67, y: 17.76), control1: CGPoint(x: 13.03, y: 16.88), control2: CGPoint(x: 12.92, y: 17.35))
        p.addCurve(to: CGPoint(x: 9.52, y: 18.43), control1: CGPoint(x: 12, y: 18.84), control2: CGPoint(x: 10.61, y: 19.15))
        p.addCurve(to: CGPoint(x: 9.22, y: 18.17), control1: CGPoint(x: 9.42, y: 18.38), control2: CGPoint(x: 9.32, y: 18.27))
        p.addCurve(to: CGPoint(x: 9.11, y: 18.07), control1: CGPoint(x: 9.22, y: 18.17), control2: CGPoint(x: 9.16, y: 18.12))
        p.addCurve(to: CGPoint(x: 8.96, y: 17.86), control1: CGPoint(x: 9.06, y: 18.02), control2: CGPoint(x: 9.01, y: 17.91))
        p.addCurve(to: CGPoint(x: 8.91, y: 17.76), control1: CGPoint(x: 8.96, y: 17.86), control2: CGPoint(x: 8.96, y: 17.81))
        p.addCurve(to: CGPoint(x: 8.75, y: 17.45), control1: CGPoint(x: 8.86, y: 17.66), control2: CGPoint(x: 8.8, y: 17.55))
        p.addCurve(to: CGPoint(x: 8.75, y: 17.35), control1: CGPoint(x: 8.75, y: 17.45), control2: CGPoint(x: 8.75, y: 17.4))
        p.addCurve(to: CGPoint(x: 8.65, y: 17.09), control1: CGPoint(x: 8.75, y: 17.24), control2: CGPoint(x: 8.7, y: 17.19))
        p.addCurve(to: CGPoint(x: 8.65, y: 16.99), control1: CGPoint(x: 8.65, y: 17.09), control2: CGPoint(x: 8.65, y: 17.04))
        p.addCurve(to: CGPoint(x: 8.6, y: 16.63), control1: CGPoint(x: 8.65, y: 16.88), control2: CGPoint(x: 8.65, y: 16.78))
        p.addLine(to: CGPoint(x: 8.6, y: 16.52))
        p.addCurve(to: CGPoint(x: 8.6, y: 16.21), control1: CGPoint(x: 8.6, y: 16.42), control2: CGPoint(x: 8.6, y: 16.32))
        p.addLine(to: CGPoint(x: 8.6, y: 16.21))
        p.addCurve(to: CGPoint(x: 8.65, y: 15.8), control1: CGPoint(x: 8.6, y: 16.01), control2: CGPoint(x: 8.6, y: 15.9))
        p.addCurve(to: CGPoint(x: 8.65, y: 15.7), control1: CGPoint(x: 8.65, y: 15.8), control2: CGPoint(x: 8.65, y: 15.75))
        p.addCurve(to: CGPoint(x: 8.8, y: 15.34), control1: CGPoint(x: 8.65, y: 15.6), control2: CGPoint(x: 8.75, y: 15.44))
        p.addLine(to: CGPoint(x: 6.64, y: 13.69))
        p.addLine(to: CGPoint(x: 5.97, y: 14.62))
        p.addLine(to: CGPoint(x: 3.5, y: 12.71))
        p.addLine(to: CGPoint(x: 5.35, y: 10.19))
        p.addLine(to: CGPoint(x: 7.83, y: 12.09))
        p.addLine(to: CGPoint(x: 7.16, y: 13.02))
        p.addLine(to: CGPoint(x: 9.37, y: 14.72))
        p.addCurve(to: CGPoint(x: 11.84, y: 14.46), control1: CGPoint(x: 10.04, y: 14.15), control2: CGPoint(x: 11.02, y: 14))
        p.addLine(to: CGPoint(x: 14.52, y: 10.86))
        p.addCurve(to: CGPoint(x: 13.95, y: 6.69), control1: CGPoint(x: 13.44, y: 9.78), control2: CGPoint(x: 13.18, y: 8.08))
        p.addCurve(to: CGPoint(x: 14.52, y: 5.96), control1: CGPoint(x: 14.11, y: 6.43), control2: CGPoint(x: 14.31, y: 6.17))
        p.addCurve(to: CGPoint(x: 9.37, y: 4.37), control1: CGPoint(x: 13.08, y: 4.93), control2: CGPoint(x: 11.28, y: 4.37))
        p.addCurve(to: CGPoint(x: 0.1, y: 13.64), control1: CGPoint(x: 4.22, y: 4.32), control2: CGPoint(x: 0.1, y: 8.49))
        p.addCurve(to: CGPoint(x: 9.27, y: 22.96), control1: CGPoint(x: 0.1, y: 18.79), control2: CGPoint(x: 4.17, y: 22.96))
        p.addCurve(to: CGPoint(x: 18.49, y: 13.69), control1: CGPoint(x: 14.31, y: 22.96), control2: CGPoint(x: 18.43, y: 18.84))
        p.addCurve(to: CGPoint(x: 18.23, y: 11.53), control1: CGPoint(x: 18.49, y: 12.92), control2: CGPoint(x: 18.38, y: 12.2))
        p.closeSubpath()
        p.move(to: CGPoint(x: 22.86, y: 6.07))
        p.addCurve(to: CGPoint(x: 18.02, y: 6.58), control1: CGPoint(x: 21.68, y: 7.56), control2: CGPoint(x: 19.52, y: 7.82))
        p.addCurve(to: CGPoint(x: 17.51, y: 1.69), control1: CGPoint(x: 16.53, y: 5.4), control2: CGPoint(x: 16.32, y: 3.18))
        p.addCurve(to: CGPoint(x: 22.35, y: 1.18), control1: CGPoint(x: 18.69, y: 0.2), control2: CGPoint(x: 20.85, y: -0.06))
        p.addCurve(to: CGPoint(x: 22.86, y: 6.07), control1: CGPoint(x: 23.84, y: 2.36), control2: CGPoint(x: 24.05, y: 4.57))
        p.closeSubpath()
    }

    private static let openVPNMark = Path { p in
        p.move(to: CGPoint(x: 12, y: 0.36))
        p.addCurve(to: CGPoint(x: 0, y: 12.25), control1: CGPoint(x: 5.38, y: 0.36), control2: CGPoint(x: 0, y: 5.69))
        p.addCurve(to: CGPoint(x: 5.9, y: 22.46), control1: CGPoint(x: 0, y: 16.61), control2: CGPoint(x: 2.36, y: 20.41))
        p.addLine(to: CGPoint(x: 6.67, y: 17.38))
        p.addCurve(to: CGPoint(x: 4.82, y: 12.66), control1: CGPoint(x: 5.49, y: 16.09), control2: CGPoint(x: 4.83, y: 14.41))
        p.addCurve(to: CGPoint(x: 11.95, y: 5.59), control1: CGPoint(x: 4.82, y: 8.77), control2: CGPoint(x: 8, y: 5.59))
        p.addCurve(to: CGPoint(x: 19.08, y: 12.66), control1: CGPoint(x: 15.9, y: 5.59), control2: CGPoint(x: 19.08, y: 8.77))
        p.addCurve(to: CGPoint(x: 17.23, y: 17.43), control1: CGPoint(x: 19.08, y: 14.51), control2: CGPoint(x: 18.36, y: 16.15))
        p.addLine(to: CGPoint(x: 18, y: 22.51))
        p.addCurve(to: CGPoint(x: 24, y: 12.25), control1: CGPoint(x: 21.59, y: 20.46), control2: CGPoint(x: 24, y: 16.61))
        p.addCurve(to: CGPoint(x: 12, y: 0.36), control1: CGPoint(x: 24, y: 5.69), control2: CGPoint(x: 18.61, y: 0.36))
        p.closeSubpath()
        p.move(to: CGPoint(x: 11.95, y: 8.51))
        p.addCurve(to: CGPoint(x: 9.26, y: 9.62), control1: CGPoint(x: 10.94, y: 8.51), control2: CGPoint(x: 9.98, y: 8.91))
        p.addCurve(to: CGPoint(x: 8.15, y: 12.31), control1: CGPoint(x: 8.55, y: 10.33), control2: CGPoint(x: 8.15, y: 11.3))
        p.addCurve(to: CGPoint(x: 10.62, y: 15.85), control1: CGPoint(x: 8.14, y: 13.89), control2: CGPoint(x: 9.13, y: 15.31))
        p.addLine(to: CGPoint(x: 9.13, y: 23.64))
        p.addLine(to: CGPoint(x: 14.77, y: 23.64))
        p.addLine(to: CGPoint(x: 13.33, y: 15.85))
        p.addCurve(to: CGPoint(x: 15.74, y: 12.31), control1: CGPoint(x: 14.72, y: 15.28), control2: CGPoint(x: 15.74, y: 13.95))
        p.addCurve(to: CGPoint(x: 14.64, y: 9.62), control1: CGPoint(x: 15.75, y: 11.3), control2: CGPoint(x: 15.35, y: 10.33))
        p.addCurve(to: CGPoint(x: 11.95, y: 8.51), control1: CGPoint(x: 13.92, y: 8.91), control2: CGPoint(x: 12.96, y: 8.51))
        p.closeSubpath()
    }
}
