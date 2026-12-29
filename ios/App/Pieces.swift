import SwiftUI

// The small parts the screens are made of.

struct Title: View {
    @Environment(\.palette) private var p
    let text: String

    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text).font(.title.weight(.semibold)).foregroundStyle(p.bright).accessibilityAddTraits(.isHeader)
    }
}

struct Words: View {
    @Environment(\.palette) private var p
    let text: String

    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text).font(.body).foregroundStyle(p.soft).fixedSize(horizontal: false, vertical: true)
    }
}

struct Small: View {
    let text: String
    let color: Color

    init(_ text: String, _ color: Color) {
        self.text = text
        self.color = color
    }

    var body: some View {
        Text(text).font(.footnote).foregroundStyle(color).fixedSize(horizontal: false, vertical: true)
    }
}

struct FieldLabel: View {
    @Environment(\.palette) private var p
    let text: String

    init(_ text: String) { self.text = text }

    var body: some View {
        Text(text).font(.subheadline.weight(.medium)).foregroundStyle(p.ink).padding(.bottom, 8)
    }
}

struct SectionHead: View {
    @Environment(\.palette) private var p
    let title: String
    let aside: String

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title).font(.headline).foregroundStyle(p.bright).accessibilityAddTraits(.isHeader)
            Spacer()
            if !aside.isEmpty {
                Text(aside).font(.footnote).foregroundStyle(p.soft)
            }
        }
        .padding(.bottom, 4)
    }
}

/// A box to type in, in the look of the rest.
struct Boxed: ViewModifier {
    @Environment(\.palette) private var p

    func body(content: Content) -> some View {
        content
            .font(.system(.body, design: .monospaced))
            .foregroundStyle(p.bright)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .background(p.panel, in: RoundedRectangle(cornerRadius: 14))
            .overlay(RoundedRectangle(cornerRadius: 14).stroke(p.line, lineWidth: 1))
    }
}

/// The one thing to do on a screen, or with `main` off the other one.
struct Action: View {
    @Environment(\.palette) private var p
    let text: String
    var main = true
    var enabled = true
    let click: () -> Void

    var body: some View {
        Button(action: click) {
            Text(text).font(.body.weight(.semibold)).frame(maxWidth: .infinity).padding(.vertical, 15)
        }
        .buttonStyle(.plain)
        // Not amber until it can be used: a faded amber is a muddy brown.
        // The system dims the words of a disabled button further by itself.
        .foregroundStyle(main && enabled ? p.onFill : p.ink)
        .background(main && enabled ? p.fill : p.raised, in: RoundedRectangle(cornerRadius: 14))
        .disabled(!enabled)
    }
}

/// Something lesser to do: an icon and a few words.
struct Quiet: View {
    @Environment(\.palette) private var p
    let text: String
    let icon: String
    let click: () -> Void

    var body: some View {
        Button(action: click) {
            HStack(spacing: 8) {
                Icon(icon, size: 18)
                Text(text).font(.subheadline.weight(.medium))
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
        }
        .buttonStyle(.plain)
        .foregroundStyle(p.ink)
        .background(p.raised, in: Capsule())
    }
}

/// A line of news with an icon in front.
struct Note: View {
    @Environment(\.palette) private var p
    let icon: String
    let tone: Color
    let text: String

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Icon(icon, size: 18).foregroundStyle(tone).padding(.top, 1)
            Text(text).font(.footnote).foregroundStyle(p.ink).fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// Something the person should know before they rely on the network.
struct Warning: View {
    @Environment(\.palette) private var p
    let text: String
    let tone: Color

    init(_ text: String, _ tone: Color) {
        self.text = text
        self.tone = tone
    }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Icon("info", size: 18).foregroundStyle(tone).padding(.top, 1)
            Text(text).font(.footnote).foregroundStyle(p.ink).fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(14)
        .background(tone.opacity(0.12), in: RoundedRectangle(cornerRadius: 14))
        .padding(.top, 12)
    }
}

/// The rules write "any" for every service; a person reads "everything".
func words(_ services: String) -> String { services == "any" ? "everything" : services }
