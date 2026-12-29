import SwiftUI

@main
struct KnockApp: App {
    @StateObject private var model = Model()
    @Environment(\.scenePhase) private var scene

    var body: some Scene {
        WindowGroup {
            Root()
                .environmentObject(model)
                // A knock:// link that was tapped somewhere on the phone. It is
                // shown first and used only when the person says so.
                .onOpenURL { model.opened = $0.absoluteString }
                .onChange(of: scene) { model.shown($0 == .active) }
        }
    }
}

struct Root: View {
    @EnvironmentObject private var model: Model
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let p = Palette.of(scheme)
        ZStack {
            p.bg.ignoresSafeArea()
            if let device = model.device {
                Home(device: device)
            } else if let code = model.code {
                Waiting(code: code, signIn: model.signIn)
            } else {
                Join()
            }
        }
        // What is scrolled up ends below the clock and does not run under it.
        .safeAreaInset(edge: .top, spacing: 0) { p.bg.frame(height: 0).background(p.bg, ignoresSafeAreaEdges: .top) }
        .environment(\.palette, p)
        .tint(p.sel)
    }
}
