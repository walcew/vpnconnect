import AppKit
import SwiftUI
import VPNConnectCore

/// O que a janela de Log tem de seu. As linhas ficam no Rust; aqui, só as que estão na tela.
final class LogModel: ObservableObject {
    /// "Scroll to newest": preferência só visual, que não vai ao Rust nem ao disco. Não se desliga com a
    /// rolagem: quem quer parar para ler o desmarca.
    @Published var follow = true
    @Published private(set) var isEmpty = true
    @Published private(set) var count = ""
    var facade: Facade?
    /// Fechar a janela não libera o texto. Fora da tela não se lê, e o Rust não manda outro aviso: quem
    /// volta a ler é a janela, ao reaparecer.
    weak var text: LogText?

    /// Lê o que falta na tela, na thread principal.
    func changed() {
        guard let facade, let text, text.window?.isVisible == true else { return }
        let page = facade.logSince(after: text.next)
        text.show(page)
        if page.empty != isEmpty { isEmpty = page.empty }
        if page.count != count { count = page.count }
    }

    func copy() {
        // O Clear é assíncrono: um Copy logo depois não pode trocar por nada o que a pessoa já tinha.
        guard let text = facade?.logText(), !text.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    func clear() { facade?.clearLog() }
}

struct LogView: View {
    static let id = "log"

    @ObservedObject var model: LogModel
    private let texts = logTexts()

    var body: some View {
        LogTextArea(model: model, follow: model.follow)
            .overlay {
                if model.isEmpty {
                    Text(texts.empty).foregroundStyle(.secondary)
                }
            }
            .navigationSubtitle(model.count)
            .toolbar {
                Toggle(texts.follow, isOn: $model.follow).toggleStyle(.checkbox).padding(.horizontal, 6)
                Button(texts.copy, action: model.copy).disabled(model.isEmpty)
                Button(texts.clear, action: model.clear).disabled(model.isEmpty)
            }
            .onReceive(NotificationCenter.default.publisher(for: NSWindow.didChangeOcclusionStateNotification)) { _ in model.changed() }
    }
}

/// O texto do AppKit: a seleção atravessa as linhas, e só o que chega é desenhado.
private struct LogTextArea: NSViewRepresentable {
    let model: LogModel
    let follow: Bool

    func makeNSView(context: Context) -> NSScrollView {
        let text = LogText(usingTextLayoutManager: false)
        text.setUp()
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.documentView = text
        NotificationCenter.default.addObserver(text, selector: #selector(LogText.resized), name: NSView.frameDidChangeNotification, object: scroll.contentView)
        model.text = text
        // Fora da atualização da view, que não pode publicar: o que já estava no buffer.
        DispatchQueue.main.async { model.changed() }
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        (scroll.documentView as? LogText)?.follow = follow
    }
}

private extension NSColor {
    /// O laranja do sistema não se lê sobre o branco: puxado para a cor do texto, escurece no claro e clareia
    /// no escuro.
    static let warningText = NSColor(name: nil) { appearance in
        var color = NSColor.systemOrange
        appearance.performAsCurrentDrawingAppearance {
            color = NSColor.systemOrange.blended(withFraction: 0.45, of: .labelColor) ?? .systemOrange
        }
        return color
    }
}

final class LogText: NSTextView {
    var follow = true {
        didSet { if follow { scrollToNewest() } }
    }
    /// O número da primeira linha na tela e o da próxima a pedir.
    private var first: UInt64 = 0
    private(set) var next: UInt64 = 0
    /// O tamanho em UTF-16 de cada linha na tela, com a quebra.
    private var lengths: [Int] = []

    func setUp() {
        isEditable = false
        isRichText = false
        // O ⌘F do menu Edit.
        usesFindBar = true
        backgroundColor = .textBackgroundColor
        textContainerInset = NSSize(width: 9, height: 10)
        minSize = .zero
        maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: CGFloat.greatestFiniteMagnitude)
        isVerticallyResizable = true
        autoresizingMask = .width
        textContainer?.widthTracksTextView = true
        textContainer?.size = NSSize(width: 0, height: CGFloat.greatestFiniteMagnitude)
        // Contíguo, cada linha descartada no começo refaria o desenho do log inteiro.
        layoutManager?.allowsNonContiguousLayout = true
        setAccessibilityLabel(logTexts().title)
    }

    /// Apaga as linhas que o Rust já não guarda e acrescenta as novas, sem mexer na seleção nem, com o
    /// "Scroll to newest" desligado, no que está à vista.
    func show(_ page: LogPage) {
        guard let textStorage else { return }
        let gone = min(Int(page.first - first), lengths.count)
        let removed = lengths.prefix(gone).reduce(0, +)
        // Só o que sai do começo desloca o texto.
        let top = follow || removed == 0 ? nil : topLine()

        let font = NSFont.monospacedSystemFont(ofSize: NSFont.smallSystemFontSize, weight: .regular)
        let added = NSMutableAttributedString()
        lengths.removeFirst(gone)
        for line in page.lines {
            let start = added.length
            added.append(NSAttributedString(string: line.stamp, attributes: [.font: font, .foregroundColor: NSColor.secondaryLabelColor]))
            added.append(NSAttributedString(string: line.text + "\n", attributes: [.font: font, .foregroundColor: line.warning ? .warningText : NSColor.labelColor]))
            lengths.append(added.length - start)
        }
        // Duas edições à parte: juntas, o trecho editado seria o texto inteiro e a seleção se perderia.
        if removed > 0 {
            textStorage.deleteCharacters(in: NSRange(location: 0, length: removed))
        }
        if added.length > 0 {
            textStorage.append(added)
        }
        (first, next) = (page.first, page.next)

        if follow {
            scrollToNewest()
        } else if let top {
            scroll(to: top, removed: removed)
        }
    }

    private func scrollToNewest() {
        scrollRangeToVisible(NSRange(location: textStorage?.length ?? 0, length: 0))
    }

    /// O primeiro caractere à vista e a distância do topo da linha dele ao topo da janela.
    private func topLine() -> (character: Int, offset: CGFloat)? {
        guard let layoutManager, let textContainer else { return nil }
        let y = visibleRect.minY - textContainerOrigin.y
        let glyph = layoutManager.glyphIndex(for: NSPoint(x: 0, y: y), in: textContainer)
        let line = layoutManager.lineFragmentRect(forGlyphAt: glyph, effectiveRange: nil)
        return (layoutManager.characterIndexForGlyph(at: glyph), y - line.minY)
    }

    /// Volta à linha que estava no topo; se ela saiu, ao começo.
    private func scroll(to top: (character: Int, offset: CGFloat), removed: Int) {
        guard let layoutManager else { return }
        var y: CGFloat = 0
        if top.character >= removed {
            let character = top.character - removed
            // A altura do que está acima só é estimada até ser desenhada, e a estimativa deslocaria o texto.
            layoutManager.ensureLayout(forCharacterRange: NSRange(location: 0, length: character + 1))
            let glyph = layoutManager.glyphIndexForCharacter(at: character)
            y = layoutManager.lineFragmentRect(forGlyphAt: glyph, effectiveRange: nil).minY + textContainerOrigin.y + top.offset
        }
        scroll(NSPoint(x: 0, y: y))
    }

    /// Outro tamanho refaz as quebras, e a última linha sairia da vista.
    @objc func resized() {
        // Na volta seguinte do run loop, com as quebras já refeitas.
        DispatchQueue.main.async { [weak self] in
            if self?.follow == true { self?.scrollToNewest() }
        }
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        // Nada do log em disco: a janela fica fora da restauração de estado.
        window?.isRestorable = false
        window?.initialFirstResponder = self
    }
}
