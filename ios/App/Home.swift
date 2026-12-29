import SwiftUI
import UIKit

struct Home: View {
    @EnvironmentObject private var model: Model
    @Environment(\.palette) private var p
    let device: Model.Device
    @State private var leaving = false
    @State private var already = false
    @State private var copied: String?

    var body: some View {
        let status = model.status
        let on = model.phase == .on || model.phase == .starting
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 14) {
                    Image("Mark").resizable().frame(width: 44, height: 44).clipShape(RoundedRectangle(cornerRadius: 11)).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(device.network).font(.title2.weight(.semibold)).foregroundStyle(p.bright).lineLimit(1).accessibilityAddTraits(.isHeader)
                        Text("\(device.name)  \(device.ip)").font(.system(.footnote, design: .monospaced)).foregroundStyle(p.soft).lineLimit(1)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                Spacer().frame(height: 22)

                let (headline, detail, tone) = summary(status)
                HStack(spacing: 14) {
                    Circle().fill(tone).frame(width: 10, height: 10)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(headline).font(.headline).foregroundStyle(p.bright)
                        if !detail.isEmpty {
                            Text(detail).font(.footnote).foregroundStyle(p.soft).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    Toggle("Connection", isOn: Binding(get: { on }, set: { $0 ? model.connect() : model.disconnect() }))
                        .labelsHidden()
                        .tint(p.fill)
                        .disabled(model.phase == .stopping)
                        .accessibilityIdentifier("connection")
                }
                .padding(.leading, 20)
                .padding(.trailing, 16)
                .padding(.vertical, 18)
                .background(p.panel, in: RoundedRectangle(cornerRadius: 18))
                .overlay(RoundedRectangle(cornerRadius: 18).stroke(p.line, lineWidth: 1))

                if model.refused {
                    Warning("The phone did not let this app add a VPN, so it cannot connect. Turn it on again and choose Allow when the phone asks.", p.warn)
                }
                if let problem = model.problem {
                    Warning(problem, p.warn)
                }
                if already {
                    Warning("This phone is already in \(device.network). To use the link you opened, leave this network first.", p.warn)
                }
                if let status, model.phase == .on {
                    connected(status)
                }

                Spacer().frame(height: 36)
                Quiet(text: "Leave this network", icon: "trash") { leaving = true }
                    .disabled(model.phase != .off)
                    .opacity(model.phase == .off ? 1 : 0.45)
                if model.phase != .off {
                    Small("Disconnect first to leave.", p.faint).padding(.top, 8)
                }
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 24)
        }
        .overlay(alignment: .bottom) {
            if let copied {
                Text("Copied \(copied)").font(.footnote.weight(.medium)).foregroundStyle(p.ink)
                    .padding(.horizontal, 16).padding(.vertical, 10)
                    .background(p.raised, in: Capsule())
                    .padding(.bottom, 18)
                    .transition(.opacity)
            }
        }
        .onAppear(perform: take)
        .onChange(of: model.opened) { _ in take() }
        .alert("Leave \(device.network)?", isPresented: $leaving) {
            Button("Leave", role: .destructive) { model.leave() }
            Button("Stay", role: .cancel) {}
        } message: {
            Text("This phone forgets its keys and cannot come back without a new link. The network still lists \(device.name) until an admin removes it there.")
        }
    }

    private func take() {
        if model.opened != nil {
            already = true
            model.opened = nil
        }
    }

    private func summary(_ status: Status?) -> (String, String, Color) {
        switch model.phase {
        case .starting: return ("Connecting…", "Building the tunnel.", p.soft)
        case .stopping: return ("Disconnecting…", "", p.soft)
        case .off: return ("Not connected", "Turn it on to reach the other devices.", p.faint)
        case .on:
            guard let status else { return ("Connected", "Asking the server what is new.", p.ok) }
            if status.connected { return ("Connected", "The server at \(status.server) is reachable.", p.ok) }
            let why = status.serverError.isEmpty ? "The server is not reachable." : Shared.sentence(status.serverError)
            return ("Connected", why + " Devices that are connected stay connected.", p.warn)
        }
    }

    @ViewBuilder
    private func connected(_ status: Status) -> some View {
        if !status.policy {
            Warning("No rules have been signed yet, so nothing is open. An admin opens doors in the dashboard.", p.warn)
        }
        if !status.unmet.isEmpty {
            Warning("This phone does not meet what the rules require, so the others let it open nothing. It must run: " + status.unmet.joined(separator: "; ") + ".", p.warn)
        }
        if status.peers.contains(where: \.forked) {
            Warning("Another device has a different history of this network. The server may be hiding a change. Tell your admin before you rely on this network.", p.bad)
        } else if status.peers.contains(where: \.ahead) {
            Warning("Another device knows changes this phone was not given. If this stays, the server may be holding them back.", p.warn)
        }
        if !status.dnsProblem.isEmpty {
            Warning(Shared.sentence(status.dnsProblem), p.warn)
        }

        let linked = status.peers.filter(\.linked)
        let shut = status.peers.count - linked.count
        Spacer().frame(height: 26)
        SectionHead(title: "Devices", aside: linked.isEmpty ? "" : "\(linked.filter(\.connected).count) of \(linked.count) reachable")
        if linked.isEmpty {
            Words(status.policy ? "No rule lets this phone open anything, or anything open this phone." : "Nothing to show yet.")
        }
        ForEach(linked) { peer in
            PeerRow(peer: peer) { copy("\(peer.name).\(device.network).internal") }
        }
        if !status.routes.isEmpty {
            Spacer().frame(height: 22)
            SectionHead(title: "Networks behind devices", aside: "")
            ForEach(status.routes) { RouteRow(route: $0) }
        }
        if shut > 0 {
            Small("\(shut) more \(shut == 1 ? "device is" : "devices are") on the network with no door between \(shut == 1 ? "it" : "them") and this phone.", p.faint)
                .padding(.top, 18)
        }
        if status.blocked > 0 {
            Small("This phone refused some traffic lately because no rule allows it.", p.faint).padding(.top, 8)
        }
    }

    private func copy(_ name: String) {
        UIPasteboard.general.string = name
        withAnimation { copied = name }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) {
            if copied == name { withAnimation { copied = nil } }
        }
    }
}

private struct PeerRow: View {
    @Environment(\.palette) private var p
    let peer: Peer
    let copy: () -> Void

    var body: some View {
        let (text, tone): (String, Color) = {
            if !peer.connected { return ("not reachable", p.faint) }
            if peer.path == "direct" { return (peer.rttMillis > 0 ? String(format: "direct, %.0f ms", peer.rttMillis) : "direct", p.ok) }
            if peer.path == "through", !peer.through.isEmpty { return ("through \(peer.through)", p.accent) }
            if peer.path == "relay" { return ("through a server", p.accent) }
            return ("connected", p.ok)
        }()
        let opens = !peer.unmet.isEmpty ? "must first run: " + peer.unmet.joined(separator: "; ")
            : peer.out.isEmpty || peer.out == "nothing" ? "opens things here; you open nothing there"
            : "you can open \(words(peer.out))"
        Button(action: copy) {
            HStack(spacing: 14) {
                Icon("laptop").foregroundStyle(peer.connected ? p.ink : p.faint)
                    .frame(width: 40, height: 40).background(p.raised, in: RoundedRectangle(cornerRadius: 11))
                VStack(alignment: .leading, spacing: 2) {
                    Text(peer.name).font(.body.weight(.medium)).foregroundStyle(peer.connected ? p.bright : p.soft).lineLimit(1)
                    Text(opens).font(.footnote).foregroundStyle(p.soft).lineLimit(2).multilineTextAlignment(.leading)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                VStack(alignment: .trailing, spacing: 2) {
                    Text(text).font(.footnote.weight(.medium)).foregroundStyle(tone)
                    Text(peer.ip).font(.system(.caption, design: .monospaced)).foregroundStyle(p.faint)
                }
            }
            .padding(.vertical, 12)
            .padding(.horizontal, 4)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityHint("Copies the name")
    }
}

private struct RouteRow: View {
    @Environment(\.palette) private var p
    let route: Route

    var body: some View {
        HStack(spacing: 14) {
            Icon("router").foregroundStyle(route.problem.isEmpty ? p.ink : p.faint)
                .frame(width: 40, height: 40).background(p.raised, in: RoundedRectangle(cornerRadius: 11))
            VStack(alignment: .leading, spacing: 2) {
                Text(route.name).font(.body.weight(.medium)).foregroundStyle(p.bright).lineLimit(1)
                Text(route.problem.isEmpty ? "through \(route.via); you can open \(words(route.allow))" : Shared.sentence(route.problem))
                    .font(.footnote).foregroundStyle(route.problem.isEmpty ? p.soft : p.warn).fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Text(route.prefix).font(.system(.caption, design: .monospaced)).foregroundStyle(p.faint)
        }
        .padding(.vertical, 12)
        .padding(.horizontal, 4)
    }
}
