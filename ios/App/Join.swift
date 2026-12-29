import Mobile
import SwiftUI
import UIKit

/// What a link is, read before it is used.
private struct LinkInfo {
    let approval: Bool
    /// The person can sign in while they wait for that approval.
    let signIn: Bool
    let servers: [String]
}

private func inspect(_ text: String) -> Result<LinkInfo, NSError>? {
    if text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return nil }
    var failed: NSError?
    let out = MobileLinkInfo(text, &failed)
    if let failed { return .failure(failed) }
    guard let data = out.data(using: .utf8), let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
        return .failure(Shared.failure("this link cannot be read"))
    }
    return .success(LinkInfo(approval: o["kind"] as? String != "invite", signIn: o["sign_in"] as? Bool ?? false, servers: o["servers"] as? [String] ?? []))
}

struct Join: View {
    @EnvironmentObject private var model: Model
    @Environment(\.palette) private var p
    @State private var link = ""
    @State private var name = MobileDeviceName(UIDevice.current.name)
    @State private var scanning = false

    var body: some View {
        let info = inspect(link)
        let nameOk = !name.isEmpty && MobileDeviceName(name) == name
        var ready = false
        if case .success = info { ready = true }
        return ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                Image("Mark").resizable().frame(width: 56, height: 56).clipShape(RoundedRectangle(cornerRadius: 14)).accessibilityHidden(true)
                Spacer().frame(height: 22)
                Title("Join a network")
                Spacer().frame(height: 8)
                Words("Scan the code on your admin's screen, or paste the link they gave you. A knock:// link that you tap on this phone also opens here.")
                Spacer().frame(height: 28)

                FieldLabel("Link")
                TextField("knock://…", text: $link, axis: .vertical)
                    .lineLimit(3...6)
                    .keyboardType(.URL)
                    .modifier(Boxed())
                    .accessibilityIdentifier("link")
                    .onChange(of: link) { now in
                        let trimmed = now.trimmingCharacters(in: .whitespacesAndNewlines)
                        if trimmed != now { link = trimmed }
                    }
                Spacer().frame(height: 10)
                HStack(spacing: 10) {
                    Quiet(text: "Scan a code", icon: "scan") { scanning = true }
                    Quiet(text: "Paste", icon: "copy") {
                        // The phone asks the person whether this app may read what was copied.
                        if let copied = UIPasteboard.general.string {
                            link = copied.trimmingCharacters(in: .whitespacesAndNewlines)
                        }
                    }
                }
                switch info {
                case .success(let it):
                    Note(icon: "server", tone: p.soft,
                         text: "Leads to " + it.servers.joined(separator: " or ") + ". "
                            + (!it.approval ? "It lets this phone in at once."
                                : it.signIn ? "An admin has to let this phone in: you can sign in to show them who you are, or give them a code."
                                : "An admin has to let this phone in: you will get a code to give them."))
                        .padding(.top, 14)
                case .failure(let error):
                    Note(icon: "bad", tone: p.bad, text: Shared.sentence(error.localizedDescription)).padding(.top, 14)
                case nil:
                    EmptyView()
                }
                Spacer().frame(height: 24)

                FieldLabel("Name of this phone")
                TextField("phone", text: $name)
                    .modifier(Boxed())
                    .accessibilityIdentifier("name")
                    .onChange(of: name) { now in
                        if now.lowercased() != now { name = now.lowercased() }
                    }
                Spacer().frame(height: 8)
                Small(nameOk ? "The others reach this phone by this name." : "Use a-z, 0-9 and hyphens, up to 63 characters.", nameOk ? p.faint : p.bad)
                Spacer().frame(height: 28)

                Action(text: model.joining ? "Joining…" : "Join", enabled: ready && nameOk && !model.joining) {
                    model.join(link: link, name: name)
                }
                if let error = model.joinError {
                    Note(icon: "bad", tone: p.bad, text: error).padding(.top, 16)
                }
                Spacer().frame(height: 32)
                Small("This phone checks every change to the network itself. The server cannot let anyone in, and neither can this app.", p.faint)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 24)
        }
        .scrollDismissesKeyboard(.interactively)
        .onAppear(perform: take)
        .onChange(of: model.opened) { _ in take() }
        .fullScreenCover(isPresented: $scanning) {
            Scan(found: { link = $0; scanning = false }, close: { scanning = false })
        }
    }

    /// A link that was tapped elsewhere is put in the box, for the person to look at.
    private func take() {
        if let opened = model.opened {
            link = opened.trimmingCharacters(in: .whitespacesAndNewlines)
            model.opened = nil
        }
    }
}

struct Waiting: View {
    @EnvironmentObject private var model: Model
    @Environment(\.palette) private var p
    let code: String
    let signIn: Model.SignIn?
    @State private var copied = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                Image("Mark").resizable().frame(width: 56, height: 56).clipShape(RoundedRectangle(cornerRadius: 14)).accessibilityHidden(true)
                Spacer().frame(height: 22)
                Title("Waiting for approval")
                Spacer().frame(height: 8)
                if let signIn, signIn.done {
                    Words("Your admin now sees who is asking, and decides. This phone joins by itself when they let it in.")
                    Note(icon: "ok", tone: p.ok, text: signIn.email.isEmpty ? "You are signed in." : "Signed in as \(signIn.email).")
                        .padding(.top, 16)
                        .accessibilityIdentifier("signed-in")
                    Spacer().frame(height: 22)
                    FieldLabel("They can also use this code")
                } else if let signIn {
                    Words("Sign in, and your admin sees who is asking. Or give them the code below. Either way they decide, and this phone joins by itself.")
                    Spacer().frame(height: 20)
                    Action(text: signIn.busy ? "Signing in…" : "Sign in at \(signIn.provider)", enabled: !signIn.busy) { model.startSignIn() }
                        .accessibilityIdentifier("sign-in")
                    Spacer().frame(height: 10)
                    Small("It opens this phone's browser. This app sees nothing of what you type there.", p.faint)
                    if let problem = signIn.problem {
                        Note(icon: "bad", tone: p.bad, text: problem + " The code below still works.").padding(.top, 14)
                    }
                    Spacer().frame(height: 22)
                    FieldLabel("Or the code")
                } else {
                    Words("Give this code to your admin. They type it into their dashboard and this phone joins by itself.")
                    Spacer().frame(height: 26)
                }
                Button {
                    UIPasteboard.general.string = code
                    copied = true
                } label: {
                    VStack(spacing: 8) {
                        Text(code).font(.system(.largeTitle, design: .monospaced).weight(.semibold)).foregroundStyle(p.bright)
                            .minimumScaleFactor(0.5).lineLimit(1).accessibilityIdentifier("code")
                        Text(copied ? "Copied" : "Tap to copy").font(.footnote).foregroundStyle(p.soft)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 26)
                    .padding(.horizontal, 16)
                    .background(p.panel, in: RoundedRectangle(cornerRadius: 18))
                    .overlay(RoundedRectangle(cornerRadius: 18).stroke(p.line, lineWidth: 1))
                }
                .buttonStyle(.plain)
                .accessibilityHint("Copies the code")
                Spacer().frame(height: 14)
                Small("Read it to them or send it. The code is how they know it is this phone: a name proves nothing.", p.faint)
                Spacer().frame(height: 28)
                Action(text: "Stop waiting", main: false) { model.stopWaiting() }
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 24)
        }
    }
}
