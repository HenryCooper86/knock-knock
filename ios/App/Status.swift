import Foundation

/// Another device of the network, as this one sees it.
struct Peer: Identifiable, Equatable {
    let name: String
    let ip: String
    let connected: Bool
    /// False when no rule lets either device open anything on the other.
    let linked: Bool
    /// "direct", "through" a device that is a relay, "relay" for a server's, or empty when there is no way to it.
    let path: String
    /// The relay that carries, when the path is through one.
    let through: String
    let rttMillis: Double
    /// What this device may open there, and what that one may open here, in the words of the rules.
    let out: String
    let into: String
    /// What the rules require of that device and it does not say it runs.
    let unmet: [String]
    let ahead: Bool
    let forked: Bool

    var id: String { name }
}

/// A network behind a device.
struct Route: Identifiable, Equatable {
    let name: String
    let prefix: String
    let via: String
    let allow: String
    let problem: String

    var id: String { name + prefix }
}

/// What the running device says about itself: the same as 'knock status' on a computer.
struct Status: Equatable {
    let connected: Bool
    let server: String
    let serverError: String
    /// False until an admin has signed rules; nothing is allowed until then.
    let policy: Bool
    let expires: String
    let unmet: [String]
    let peers: [Peer]
    let routes: [Route]
    let dnsProblem: String
    let blocked: Int

    /// Reads the JSON of the Go code. A status that is only an error gives nil.
    static func parse(_ json: String) -> Status? {
        guard let data = json.data(using: .utf8), let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any], o["error"] == nil else {
            return nil
        }
        func text(_ d: [String: Any], _ key: String) -> String { d[key] as? String ?? "" }
        func flag(_ d: [String: Any], _ key: String) -> Bool { d[key] as? Bool ?? false }
        func list(_ d: [String: Any], _ key: String) -> [String] { d[key] as? [String] ?? [] }
        func records(_ key: String) -> [[String: Any]] { o[key] as? [[String: Any]] ?? [] }
        return Status(
            connected: flag(o, "connected"), server: text(o, "server"), serverError: text(o, "server_error"),
            policy: flag(o, "policy"), expires: text(o, "expires"), unmet: list(o, "unmet"),
            peers: records("peers").map {
                Peer(name: text($0, "name"), ip: text($0, "ip"), connected: flag($0, "connected"), linked: flag($0, "linked"),
                     path: text($0, "path"), through: text($0, "through"), rttMillis: ($0["rtt_ms"] as? NSNumber)?.doubleValue ?? 0,
                     out: text($0, "out"), into: text($0, "in"), unmet: list($0, "unmet"), ahead: flag($0, "ahead"), forked: flag($0, "forked"))
            }.sorted { $0.name < $1.name },
            routes: records("routes").filter { !flag($0, "serve") }.map {
                Route(name: text($0, "name"), prefix: text($0, "prefix"), via: text($0, "via"), allow: text($0, "allow"), problem: text($0, "problem"))
            },
            dnsProblem: text(o, "dns_problem"),
            blocked: (o["blocked"] as? [Any])?.count ?? 0)
    }
}
