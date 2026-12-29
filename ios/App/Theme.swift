import SwiftUI

/// The colours of the dashboard on a computer, so that both look like one product.
struct Palette {
    let bg, panel, raised, line: Color
    let ink, bright, soft, faint: Color
    /// `sel` is what is selected or stands out; `fill` is amber, for the main button only, with `onFill` on it.
    let sel, fill, onFill: Color
    let ok, warn, bad: Color

    static let dark = Palette(
        bg: Color(hex: 0x121315), panel: Color(hex: 0x18191C), raised: Color(hex: 0x212327), line: Color(hex: 0x303339),
        ink: Color(hex: 0xE2E3E6), bright: Color(hex: 0xFFFFFF), soft: Color(hex: 0x9DA1A9), faint: Color(hex: 0x757981),
        sel: Color(hex: 0xD5D7DC), fill: Color(hex: 0xFFB84D), onFill: Color(hex: 0x1A1204),
        ok: Color(hex: 0x6FD3A8), warn: Color(hex: 0xFF9F6B), bad: Color(hex: 0xFF6B6B))

    static let light = Palette(
        bg: Color(hex: 0xF6F6F5), panel: Color(hex: 0xFFFFFF), raised: Color(hex: 0xEEEEEC), line: Color(hex: 0xD0D0CC),
        ink: Color(hex: 0x1C1D1F), bright: Color(hex: 0x0E0F11), soft: Color(hex: 0x565960), faint: Color(hex: 0x74777D),
        sel: Color(hex: 0x35373C), fill: Color(hex: 0xFFB84D), onFill: Color(hex: 0x1A1204),
        ok: Color(hex: 0x0F7A52), warn: Color(hex: 0xA5540A), bad: Color(hex: 0xC62F2F))

    static func of(_ scheme: ColorScheme) -> Palette { scheme == .dark ? dark : light }
}

extension Color {
    init(hex: UInt32) {
        self.init(.sRGB, red: Double((hex >> 16) & 0xff) / 255, green: Double((hex >> 8) & 0xff) / 255, blue: Double(hex & 0xff) / 255, opacity: 1)
    }
}

private struct PaletteKey: EnvironmentKey {
    static let defaultValue = Palette.dark
}

extension EnvironmentValues {
    var palette: Palette {
        get { self[PaletteKey.self] }
        set { self[PaletteKey.self] = newValue }
    }
}

/// An icon from Lucide, drawn in the colour of the text around it.
struct Icon: View {
    let name: String
    var size: CGFloat = 20

    init(_ name: String, size: CGFloat = 20) {
        self.name = name
        self.size = size
    }

    var body: some View {
        Image("icon-" + name).renderingMode(.template).resizable().frame(width: size, height: size).accessibilityHidden(true)
    }
}
