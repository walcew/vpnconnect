import AppKit
import UniformTypeIdentifiers
import VPNConnectCore

/// Os seletores do Arquivo de Profile. Quem o lê e o grava é o Rust: daqui só sai o caminho.
enum ProfileFiles {
    /// Um por vez: com ele aberto, o menu File ainda alcança o comando.
    private static weak var shown: NSSavePanel?

    static func choose(_ chosen: @escaping (String) -> Void) {
        present(NSOpenPanel(), chosen)
    }

    static func save(as name: String, _ chosen: @escaping (String) -> Void) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        present(panel, chosen)
    }

    private static func present(_ panel: NSSavePanel, _ chosen: @escaping (String) -> Void) {
        guard shown == nil else { return }
        shown = panel
        if let type = UTType(filenameExtension: profileFileType().extension) { panel.allowedContentTypes = [type] }
        let answer = { (response: NSApplication.ModalResponse) in
            shown = nil
            if response == .OK, let url = panel.url { chosen(url.path) }
        }
        // Na volta seguinte do run loop: pedido de outra janela, a principal está abrindo agora.
        DispatchQueue.main.async {
            if let window = AppWindows.front {
                panel.beginSheetModal(for: window, completionHandler: answer)
            } else {
                panel.begin(completionHandler: answer)
            }
        }
    }
}
