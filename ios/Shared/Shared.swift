import Foundation

/// What the app and its tunnel extension both need to know.
enum Shared {
    /// The app group both belong to, and the extension's name, as each one's
    /// Info.plist has them from the build.
    static let group = Bundle.main.object(forInfoDictionaryKey: "KnockGroup") as? String ?? ""
    static let tunnel = Bundle.main.object(forInfoDictionaryKey: "KnockTunnel") as? String ?? ""

    /// The folder that the app and the extension share. Without one, as in a
    /// build that nobody signed, the app's own folder stands in.
    private static var base: URL {
        let files = FileManager.default
        return files.containerURL(forSecurityApplicationGroupIdentifier: group)
            ?? files.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    }

    /// Where the device's keys and its copy of the signed log are kept.
    static var dir: URL { base.appendingPathComponent("knock", isDirectory: true) }

    /// Where the extension leaves the reason when the connection ended and
    /// nobody asked it to, for the app to show.
    static var ended: URL { base.appendingPathComponent("knock-ended.txt") }

    /// Messages from the Go code start in lower case and have no full stop,
    /// as errors do there.
    static func sentence(_ message: String?) -> String {
        let m = (message ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = m.first else { return "Something went wrong." }
        let s = first.uppercased() + m.dropFirst()
        return s.hasSuffix(".") || s.hasSuffix("?") || s.hasSuffix("!") ? s : s + "."
    }

    static func failure(_ text: String) -> NSError {
        NSError(domain: "knock", code: 1, userInfo: [NSLocalizedDescriptionKey: text])
    }
}
