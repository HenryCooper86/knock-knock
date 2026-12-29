import AuthenticationServices
import Mobile
import UIKit

/// Shows the page where a person signs in, in the sheet the phone has for
/// that: it is the phone's own browser, with the person's passkeys, and this
/// app sees nothing of what is typed there. The answer does not come back
/// through the sheet. It goes to the device, which listens on this phone only
/// and then says that the sheet can close.
@MainActor
final class Browser: NSObject, ASWebAuthenticationPresentationContextProviding {
    private var session: ASWebAuthenticationSession?

    /// False if the page cannot be shown.
    func open(_ address: String) -> Bool {
        close()
        guard let url = URL(string: address), url.scheme == "https" || url.scheme == "http" else { return false }
        var mine: ASWebAuthenticationSession?
        let session = ASWebAuthenticationSession(url: url, callbackURLScheme: nil) { [weak self] _, _ in
            // The person closed the sheet. If the answer has arrived by now,
            // the device takes no notice.
            Task { @MainActor in
                guard let self, let mine, self.session === mine else { return }
                self.session = nil
                MobileBrowserClosed()
            }
        }
        mine = session
        session.presentationContextProvider = self
        // The person is signed in to their provider in the phone's browser, if anywhere.
        session.prefersEphemeralWebBrowserSession = false
        self.session = session
        if !session.start() {
            self.session = nil
            return false
        }
        return true
    }

    func close() {
        let open = session
        session = nil
        open?.cancel()
    }

    nonisolated func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        MainActor.assumeIsolated {
            let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            return scenes.flatMap(\.windows).first(where: \.isKeyWindow) ?? scenes.first.map(ASPresentationAnchor.init(windowScene:)) ?? ASPresentationAnchor()
        }
    }
}
