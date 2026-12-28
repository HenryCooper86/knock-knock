import Foundation
import Mobile
import Network
import NetworkExtension

/// Runs the device while the phone is connected. The device itself is the Go
/// code: it verifies the signed log and enforces the rules. This extension
/// gives it the one thing only the system can make, the tunnel, and tells it
/// when the phone changes network.
final class PacketTunnelProvider: NEPacketTunnelProvider, MobileHostProtocol {
    /// Starting and stopping take time and must not overlap.
    private let work = DispatchQueue(label: "knock.tunnel")
    private let watcher = NWPathMonitor()
    /// Read by the app's questions while it is set and cleared elsewhere.
    private let lock = NSLock()
    private var running: MobileSession?
    private var session: MobileSession? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return running
        }
        set {
            lock.lock()
            running = newValue
            lock.unlock()
        }
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        try? FileManager.default.removeItem(at: Shared.ended)
        work.async {
            let v = ProcessInfo.processInfo.operatingSystemVersion
            var failed: NSError?
            // Start builds the tunnel before it returns: see establish.
            let s = MobileStart(Shared.dir.path, self, "ios", "\(v.majorVersion).\(v.minorVersion)", MobileLocalAddresses(), "", &failed)
            guard let s else {
                let why = Shared.sentence(failed?.localizedDescription)
                self.leave(why)
                completionHandler(Shared.failure(why))
                return
            }
            self.session = s
            self.watcher.pathUpdateHandler = { _ in
                // The phone asks its own DNS servers for every name that is
                // not the network's, so the device is told none.
                self.work.async { self.session?.setNetwork(MobileLocalAddresses(), resolvers: "") }
            }
            self.watcher.start(queue: DispatchQueue(label: "knock.network"))
            completionHandler(nil)
            Thread.detachNewThread {
                // The device was removed from the network, or the tunnel was taken away.
                let why = s.ended()
                self.work.async {
                    guard self.session === s else { return }
                    self.session = nil
                    self.watcher.cancel()
                    s.stop()
                    self.leave(why.isEmpty ? nil : Shared.sentence(why))
                    self.cancelTunnelWithError(why.isEmpty ? nil : Shared.failure(Shared.sentence(why)))
                }
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        work.async {
            let s = self.session
            self.session = nil
            self.watcher.cancel()
            s?.stop()
            completionHandler()
        }
    }

    /// The app asks how the device is doing. The answer is what 'knock
    /// status --json' prints on a computer.
    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        guard String(data: messageData, encoding: .utf8) == "status" else {
            completionHandler?(nil)
            return
        }
        // Not on the queue that starts and stops: that one may be waiting.
        let s = session
        DispatchQueue.global(qos: .userInitiated).async {
            completionHandler?(s?.status().data(using: .utf8))
        }
    }

    private func leave(_ why: String?) {
        if let why {
            try? why.write(to: Shared.ended, atomically: true, encoding: .utf8)
        }
    }

    // MARK: The tunnel

    private struct Config: Decodable {
        let address: String
        let routes: [String]
        let dns: String
        let search: String
        let mtu: Int
        let domains: [String]?
    }

    /// Builds the tunnel the device asks for, and again when what leads into
    /// it changes. The system keeps the tunnel's file, so the Go code is told
    /// to look for it itself: that is what the negative number says.
    func establish(_ config: String?, ret0_: UnsafeMutablePointer<Int>?) throws {
        guard let data = config?.data(using: .utf8), let c = try? JSONDecoder().decode(Config.self, from: data) else {
            throw Shared.failure("the tunnel was described in a way this app cannot read")
        }
        // A tunnel has to name another end. This one has many, so it names none.
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let v4 = NEIPv4Settings(addresses: [c.address], subnetMasks: ["255.255.255.255"])
        // Only the network's own addresses lead into the tunnel. Everything
        // else on the phone goes where it went before.
        v4.includedRoutes = c.routes.compactMap { route in
            let parts = route.split(separator: "/")
            guard parts.count == 2, let bits = Int(parts[1]), (0...32).contains(bits), !parts[0].contains(":") else { return nil }
            let mask = bits == 0 ? UInt32(0) : ~UInt32(0) << UInt32(32 - bits)
            let text = [24, 16, 8, 0].map { String((mask >> UInt32($0)) & 0xff) }.joined(separator: ".")
            return NEIPv4Route(destinationAddress: String(parts[0]), subnetMask: text)
        }
        settings.ipv4Settings = v4
        // Only questions about the network's own names, and about domains an
        // admin signed servers for, are sent into the tunnel.
        let dns = NEDNSSettings(servers: [c.dns])
        dns.searchDomains = [c.search]
        dns.matchDomains = (c.domains ?? [c.search]).map { $0 == "." ? "" : $0 }
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: c.mtu)

        let done = DispatchSemaphore(value: 0)
        var failed: Error?
        setTunnelNetworkSettings(settings) { error in
            failed = error
            done.signal()
        }
        if done.wait(timeout: .now() + 20) == .timedOut {
            throw Shared.failure("the system did not build the tunnel in time")
        }
        if let failed { throw failed }
        ret0_?.pointee = -1
    }
}
