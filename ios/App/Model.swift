import Foundation
import Mobile
import NetworkExtension

/// What the screens show, and what they can ask for. The device itself is the
/// Go code, which runs in the tunnel extension while the phone is connected.
@MainActor
final class Model: ObservableObject {
    /// This phone as a device of a network.
    struct Device: Equatable {
        let name: String
        let ip: String
        let network: String
    }

    enum Phase { case off, starting, on, stopping }

    /// Signing in while the phone waits to be let in, at a network that offers it.
    struct SignIn: Equatable {
        /// Where people of this network sign in, as the name of the site.
        var provider: String
        /// The browser is open, or its answer is being checked.
        var busy = false
        var done = false
        /// Who signed in. Empty if that could not be read.
        var email = ""
        var problem: String?
    }

    /// Nil until the phone has joined a network.
    @Published private(set) var device: Device?
    @Published private(set) var joining = false
    /// The code an admin has to enter, while the phone waits to be let in.
    @Published private(set) var code: String?
    /// Nil if nobody can sign in: the network does not offer it, or the phone has not heard yet.
    @Published private(set) var signIn: SignIn?
    @Published private(set) var joinError: String?
    @Published private(set) var phase = Phase.off
    /// Why the connection ended or did not start, if it was not the person's doing.
    @Published private(set) var problem: String?
    @Published private(set) var status: Status?
    /// The person did not let the app add a VPN when the phone asked.
    @Published private(set) var refused = false
    /// A knock:// link that was tapped somewhere on the phone, until a screen has taken it.
    @Published var opened: String?

    private var manager: NETunnelProviderManager?
    private var watching: NSObjectProtocol?
    private var asking: Task<Void, Never>?
    private var visible = true
    /// Joining waits for an admin, so it has a queue of its own.
    private let joiner = DispatchQueue(label: "knock.join")
    private let browser = Browser()
    private var stopped = false
    /// When the try that is running began, and how many before it failed at once.
    private var began = Date()
    private var quick = 0

    init() {
        #if DEBUG
        // For looking at the connected screen where nothing can connect, as
        // in a simulator: the app shows a made-up network and touches nothing.
        if ProcessInfo.processInfo.arguments.contains("-knock-sample") {
            device = Device(name: "phone", ip: "100.80.0.7", network: "home")
            phase = .on
            status = Status.parse(Self.sample)
            return
        }
        #endif
        device = Self.read(MobileEnrolled(Shared.dir.path))
        if device == nil, !MobileEnrolled(Self.joiningDir.path).isEmpty {
            // The phone joined and the app was closed before it had put the
            // result in its place.
            try? Self.keep()
            device = Self.read(MobileEnrolled(Shared.dir.path))
        }
        watching = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] note in
            guard let connection = note.object as? NEVPNConnection else { return }
            let now = connection.status
            Task { @MainActor in self?.took(now) }
        }
        Task { await find() }
    }

    #if DEBUG
    private static let sample = """
        {"connected":true,"server":"vpn.example.com:8443","policy":true,"peers":[
        {"name":"nas","ip":"100.80.0.2","connected":true,"linked":true,"path":"direct","rtt_ms":12.4,"out":"tcp/445, tcp/8096","in":"nothing"},
        {"name":"laptop","ip":"100.80.0.3","connected":true,"linked":true,"path":"relay","out":"any","in":"any"},
        {"name":"old-tablet","ip":"100.80.0.4","connected":false,"linked":true,"out":"nothing","in":"tcp/22"},
        {"name":"guest-pc","ip":"100.80.0.5","connected":true,"linked":true,"path":"direct","out":"tcp/22","unmet":["knock 0.2.0 or newer"],"ahead":true},
        {"name":"printer","ip":"100.80.0.6","connected":false,"linked":false}],
        "routes":[{"name":"office","prefix":"192.168.20.0/24","via":"nas","allow":"any"}],
        "blocked":[{"peer":"guest-pc"}]}
        """
    #endif

    private static func read(_ json: String) -> Device? {
        guard let data = json.data(using: .utf8), let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let name = o["name"] as? String, let ip = o["ip"] as? String, let network = o["network"] as? String else {
            return nil
        }
        return Device(name: name, ip: ip, network: network)
    }

    // MARK: Joining

    /// While the phone waits to be let in, the device's folder is locked.
    /// The system ends an app that goes to sleep with a lock in the folder it
    /// shares with its extension, so the phone joins in a folder of the app's
    /// own, which is moved to the shared place when the phone is in.
    private nonisolated static var joiningDir: URL { apart.appendingPathComponent("joining", isDirectory: true) }

    /// The folder around it. It is kept out of backups, and with it all that
    /// is ever in it: the keys are there from the moment the phone asks to join.
    private nonisolated static var apart: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("knock-private", isDirectory: true)
    }

    private nonisolated static func prepare() throws {
        var around = apart
        try FileManager.default.createDirectory(at: around, withIntermediateDirectories: true)
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try around.setResourceValues(values)
    }

    private nonisolated static func keep() throws {
        let files = FileManager.default
        var to = Shared.dir
        try files.createDirectory(at: to.deletingLastPathComponent(), withIntermediateDirectories: true)
        if files.fileExists(atPath: to.path) {
            try files.removeItem(at: to)
        }
        try files.moveItem(at: joiningDir, to: to)
        // The keys are this phone's. They are not copied to a backup, from
        // which they could come back on another phone.
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? to.setResourceValues(values)
    }

    func join(link: String, name: String) {
        guard !joining else { return }
        joining = true
        stopped = false
        quick = 0
        code = nil
        signIn = nil
        joinError = nil
        attempt(link, name)
    }

    /// The person asked to sign in. The device answers with a page to open.
    func startSignIn() {
        guard signIn != nil else { return }
        signIn?.busy = true
        signIn?.problem = nil
        MobileSignIn()
    }

    /// What the device says while it waits to be let in.
    fileprivate func heard(_ said: Asker.Said) {
        guard joining else { return }
        switch said {
        case .code(let code):
            self.code = code
        case .offer(let provider):
            signIn = SignIn(provider: provider)
        case .open(let url):
            if !browser.open(url) {
                MobileBrowserClosed()
                signIn?.busy = false
                signIn?.problem = "The page for signing in cannot be shown."
            }
        case .close:
            browser.close()
        case .signedIn(let email):
            signIn = SignIn(provider: signIn?.provider ?? "", done: true, email: email)
        case .notSignedIn(let why):
            signIn?.busy = false
            signIn?.problem = why.isEmpty ? nil : Shared.sentence(why)
        }
    }

    private func attempt(_ link: String, _ name: String) {
        let dir = Self.joiningDir.path
        let asker = Asker { [weak self] said in
            Task { @MainActor in self?.heard(said) }
        }
        began = Date()
        joiner.async {
            var why: String?
            do {
                // A try before this one may have joined and got no further.
                if MobileEnrolled(dir).isEmpty {
                    try Self.prepare()
                    var failed: NSError?
                    _ = MobileJoin(dir, link, name, asker, &failed)
                    why = failed?.localizedDescription
                }
                if why == nil {
                    try Self.keep()
                }
            } catch {
                why = error.localizedDescription
            }
            let result = why
            Task { @MainActor in self.joined(result, link, name) }
        }
    }

    private func joined(_ failed: String?, _ link: String, _ name: String) {
        // A sheet for signing in is not left open over a wait that has ended.
        browser.close()
        if signIn?.busy == true {
            signIn?.busy = false
        }
        guard let failed else {
            joining = false
            code = nil
            signIn = nil
            problem = nil
            device = Self.read(MobileEnrolled(Shared.dir.path))
            if device == nil {
                joinError = "This phone joined, but what it saved cannot be read."
            }
            return
        }
        if stopped || failed == "stopped waiting" {
            joining = false
            code = nil
            signIn = nil
            return
        }
        // A phone puts an app to sleep when another is opened, as when the
        // code is sent to the admin, and the wait is cut off. Joining again
        // with the same link carries on where it was. A refusal comes back
        // at once every time, and is shown after a few tries.
        quick = Date().timeIntervalSince(began) < 5 ? quick + 1 : 0
        if code != nil && quick < 3 {
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                guard let self else { return }
                if self.stopped || !self.joining {
                    // Stop waiting was chosen between two tries.
                    self.joining = false
                    self.code = nil
                    self.signIn = nil
                    return
                }
                self.attempt(link, name)
            }
            return
        }
        joining = false
        code = nil
        signIn = nil
        joinError = Shared.sentence(failed)
    }

    func stopWaiting() {
        stopped = true
        MobileCancelJoin()
    }

    // MARK: Connecting

    private func find() async {
        let all = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
        manager = all.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Shared.tunnel }
        if let manager {
            took(manager.connection.status)
        }
    }

    func connect() {
        guard let device, phase == .off else { return }
        refused = false
        problem = nil
        phase = .starting
        try? FileManager.default.removeItem(at: Shared.ended)
        Task {
            do {
                // What the app knew of may have been deleted or changed in
                // Settings since, so the phone is asked again what it has.
                // The phone asks the person once whether this app may add a VPN.
                let all = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
                let m = all.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Shared.tunnel } ?? NETunnelProviderManager()
                let tunnel = NETunnelProviderProtocol()
                tunnel.providerBundleIdentifier = Shared.tunnel
                tunnel.serverAddress = device.network // what Settings shows as the server
                m.protocolConfiguration = tunnel
                m.localizedDescription = "knock-knock"
                m.isEnabled = true
                try await m.saveToPreferences()
                try await m.loadFromPreferences()
                manager = m
                try m.connection.startVPNTunnel()
            } catch {
                phase = .off
                #if targetEnvironment(simulator)
                problem = "A simulator has no VPN, so this cannot connect here. On an iPhone it can."
                #else
                let e = error as NSError
                if e.domain == NEVPNErrorDomain && e.code == NEVPNError.Code.configurationReadWriteFailed.rawValue {
                    refused = true
                } else {
                    problem = Shared.sentence(e.localizedDescription)
                }
                #endif
            }
        }
    }

    func disconnect() {
        guard phase == .on || phase == .starting else { return }
        phase = .stopping
        manager?.connection.stopVPNTunnel()
    }

    private func took(_ now: NEVPNStatus) {
        switch now {
        case .connected:
            phase = .on
            ask()
        case .connecting, .reasserting:
            phase = .starting
        case .disconnecting:
            phase = .stopping
        default:
            phase = .off
            status = nil
            asking?.cancel()
            asking = nil
            // The extension says why, if the connection ended by itself. That
            // may have been while this app was closed.
            if let why = try? String(contentsOf: Shared.ended, encoding: .utf8), !why.isEmpty {
                problem = why
                try? FileManager.default.removeItem(at: Shared.ended)
            }
        }
    }

    /// The app came to the front, or left it.
    func shown(_ now: Bool) {
        visible = now
        if now {
            if let manager {
                took(manager.connection.status)
            }
        } else {
            asking?.cancel()
            asking = nil
        }
    }

    /// While connected and on screen, ask the device how it is doing.
    private func ask() {
        guard asking == nil, visible else { return }
        asking = Task { [weak self] in
            while !Task.isCancelled {
                guard let self, self.phase == .on else { break }
                if let now = await self.question(), self.phase == .on {
                    self.status = now
                }
                try? await Task.sleep(nanoseconds: 1_500_000_000)
            }
        }
    }

    private func question() async -> Status? {
        guard let session = manager?.connection as? NETunnelProviderSession else { return nil }
        return await withCheckedContinuation { done in
            do {
                try session.sendProviderMessage(Data("status".utf8)) { answer in
                    done.resume(returning: answer.flatMap { String(data: $0, encoding: .utf8) }.flatMap(Status.parse))
                }
            } catch {
                done.resume(returning: nil)
            }
        }
    }

    /// Forgets the network. The connection must be off.
    func leave() {
        guard phase == .off else { return }
        let old = manager
        manager = nil
        Task {
            try? await old?.removeFromPreferences()
            var failed: NSError?
            MobileForget(Shared.dir.path, &failed)
            if let failed {
                problem = Shared.sentence(failed.localizedDescription)
                return
            }
            try? FileManager.default.removeItem(at: Shared.ended)
            device = nil
            status = nil
            problem = nil
            refused = false
        }
    }
}

/// Is told what the person can do while an admin has to let this phone in:
/// the code to give them, and signing in. The device speaks from threads of
/// its own.
private final class Asker: NSObject, MobileAskerProtocol, @unchecked Sendable {
    enum Said: Sendable {
        case code(String), offer(String), open(String), close, signedIn(String), notSignedIn(String)
    }

    private let tell: @Sendable (Said) -> Void

    init(_ tell: @escaping @Sendable (Said) -> Void) {
        self.tell = tell
    }

    func code(_ code: String?) {
        if let code { tell(.code(code)) }
    }

    func offer(_ provider: String?) {
        tell(.offer(provider ?? ""))
    }

    func open(_ url: String?) {
        tell(.open(url ?? ""))
    }

    func close() {
        tell(.close)
    }

    func signed(in email: String?) {
        tell(.signedIn(email ?? ""))
    }

    func notSigned(in why: String?) {
        tell(.notSignedIn(why ?? ""))
    }
}
