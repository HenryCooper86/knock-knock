import XCTest

/// Walks through the app as a person would. Joining needs a network to join:
/// a test that does is skipped unless it is given a link, as in
///
///     TEST_RUNNER_KNOCK_TEST_INVITE='knock://…' xcodebuild test …
///
/// A simulator has no VPN, so nothing here connects.
final class KnockUITests: XCTestCase {
    private let app = XCUIApplication()

    override func setUp() {
        continueAfterFailure = false
        app.launch()
        leave()
    }

    /// Back to the first screen, whatever an earlier run left behind.
    private func leave() {
        let stop = app.buttons["Stop waiting"]
        if stop.waitForExistence(timeout: 1) {
            stop.tap()
        }
        let leave = app.buttons["Leave this network"]
        if leave.waitForExistence(timeout: 1) {
            leave.tap()
            app.alerts.buttons["Leave"].tap()
        }
        XCTAssertTrue(app.staticTexts["Join a network"].waitForExistence(timeout: 10))
    }

    /// Keeps a picture of the screen with the test's results.
    private func picture(_ name: String) {
        let shot = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        shot.name = name
        shot.lifetime = .keepAlways
        add(shot)
    }

    private func link(_ name: String) throws -> String {
        guard let link = ProcessInfo.processInfo.environment[name], link.hasPrefix("knock://") else {
            throw XCTSkip("no link in \(name)")
        }
        return link
    }

    /// Gives the phone a name no earlier run has used: a network keeps the
    /// name of a device that left until an admin removes it.
    private func rename() {
        let name = app.textFields["name"]
        name.tap()
        name.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: 64) + "ios-test-\(Int.random(in: 100000...999999))")
    }

    /// Puts a link in the box the way a tap on one elsewhere on the phone does.
    private func open(_ link: String) {
        XCUIDevice.shared.system.open(URL(string: link)!)
        let allow = XCUIApplication(bundleIdentifier: "com.apple.springboard").buttons["Open"]
        if allow.waitForExistence(timeout: 3) {
            allow.tap()
        }
        XCTAssertTrue(app.wait(for: .runningForeground, timeout: 10))
    }

    /// A simulator cannot connect, so the app is asked to show a made-up
    /// network: this checks that what a device says is laid out and worded.
    func testTheConnectedScreen() {
        app.terminate()
        app.launchArguments = ["-knock-sample"]
        app.launch()
        XCTAssertTrue(app.staticTexts["The server at vpn.example.com:8443 is reachable."].waitForExistence(timeout: 10))
        XCTAssertTrue(app.staticTexts["3 of 4 reachable"].exists)
        XCTAssertTrue(app.staticTexts["direct, 12 ms"].exists)
        XCTAssertTrue(app.staticTexts["through the relay"].exists)
        XCTAssertTrue(app.staticTexts["you can open everything"].exists)
        XCTAssertTrue(app.staticTexts["must first run: knock 0.2.0 or newer"].exists)
        XCTAssertTrue(app.staticTexts["through nas; you can open everything"].exists)
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format: "label CONTAINS '1 more device is on the network'")).firstMatch.exists)
        picture("connected")
        XCUIDevice.shared.appearance = .dark
        Thread.sleep(forTimeInterval: 1.5) // the colours change a moment later
        picture("connected-dark")
        XCUIDevice.shared.appearance = .light
        app.terminate()
        app.launchArguments = []
    }

    func testALinkIsReadBeforeItIsUsed() {
        let join = app.buttons["Join"]
        XCTAssertFalse(join.isEnabled)
        picture("join")
        let box = app.textFields["link"].exists ? app.textFields["link"] : app.textViews["link"]
        box.tap()
        box.typeText("knock://nothing")
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format: "label CONTAINS 'Not a valid knock:// link'")).firstMatch.waitForExistence(timeout: 5))
        XCTAssertFalse(join.isEnabled)
        picture("join-bad-link")
    }

    func testANameMustBeOneADeviceCanHave() {
        let name = app.textFields["name"]
        name.tap()
        name.typeText(" Phone")
        XCTAssertTrue(app.staticTexts["Use a-z, 0-9 and hyphens, up to 63 characters."].waitForExistence(timeout: 5))
    }

    func testJoiningWithAnInviteAndLeaving() throws {
        open(try link("KNOCK_TEST_INVITE"))
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format: "label CONTAINS 'It lets this phone in at once.'")).firstMatch.waitForExistence(timeout: 10))
        rename()
        picture("join-invite")
        app.buttons["Join"].tap()
        XCTAssertTrue(app.staticTexts["Not connected"].waitForExistence(timeout: 30))
        picture("home")

        // A link that is opened now is not used: the phone is in a network.
        open(try link("KNOCK_TEST_INVITE"))
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format: "label CONTAINS 'is already in'")).firstMatch.waitForExistence(timeout: 10))

        #if targetEnvironment(simulator)
        app.switches["connection"].tap()
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format: "label CONTAINS 'A simulator has no VPN'")).firstMatch.waitForExistence(timeout: 20))
        #endif
        picture("home-notes")

        app.buttons["Leave this network"].tap()
        picture("leave")
        app.alerts.buttons["Leave"].tap()
        XCTAssertTrue(app.staticTexts["Join a network"].waitForExistence(timeout: 10))
    }

    /// With a link that needs an admin: the phone shows a code and waits. The
    /// one who runs the test approves the code meanwhile, or the wait is stopped.
    func testWaitingToBeLetIn() throws {
        open(try link("KNOCK_TEST_LINK"))
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format: "label CONTAINS 'An admin has to let this phone in'")).firstMatch.waitForExistence(timeout: 10))
        rename()
        app.buttons["Join"].tap()
        XCTAssertTrue(app.staticTexts["Waiting to be let in"].waitForExistence(timeout: 30))
        XCTAssertTrue(app.staticTexts["code"].waitForExistence(timeout: 5))
        picture("waiting")
        if ProcessInfo.processInfo.environment["KNOCK_TEST_APPROVED"] != nil {
            XCTAssertTrue(app.staticTexts["Not connected"].waitForExistence(timeout: 120))
        } else {
            app.buttons["Stop waiting"].tap()
            XCTAssertTrue(app.staticTexts["Join a network"].waitForExistence(timeout: 10))
        }
    }
}
