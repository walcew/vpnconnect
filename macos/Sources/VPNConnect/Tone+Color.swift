import SwiftUI
import VPNConnectCore

extension Tone {
    /// Nunca é o único sinal: vai sempre ao lado do texto do estado.
    var color: Color {
        switch self {
        case .off: Color(nsColor: .systemGray)
        case .busy: Color(nsColor: .systemYellow)
        case .connected: Color(nsColor: .systemGreen)
        case .failed: Color(nsColor: .systemRed)
        }
    }

    var symbol: String {
        switch self {
        case .off: "power"
        case .busy: "ellipsis"
        case .connected: "checkmark"
        case .failed: "exclamationmark"
        }
    }
}
