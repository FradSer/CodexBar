import AppKit
import CodexBarCore
import LocalAuthentication
import SweetCookieKit

enum KeychainPromptCoordinator {
    private static let promptLock = NSLock()
    private static let log = CodexBarLog.logger(LogCategories.keychainPrompt)

    private static var isTouchIDEnabled: Bool {
        UserDefaults.standard.object(forKey: "touchIDEnabled") as? Bool ?? true
    }

    private static func authenticateWithBiometrics(reason: String) async -> Bool {
        let context = LAContext()
        var error: NSError?

        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            self.log.info("Authentication not available, falling back to alert", metadata: ["error": "\(error?.localizedDescription ?? "unknown")"])
            return false
        }

        do {
            let success = try await context.evaluatePolicy(
                .deviceOwnerAuthentication,
                localizedReason: reason)
            self.log.info("Authentication result", metadata: ["success": "\(success)"])
            return success
        } catch {
            self.log.info("Authentication failed", metadata: ["error": "\(error.localizedDescription)"])
            return false
        }
    }

    private static func tryBiometricAuth(reason: String, service: String? = nil) -> Bool {
        guard self.isTouchIDEnabled else { return false }

        class ResultHolder: @unchecked Sendable {
            var value: Bool = false
        }
        let holder = ResultHolder()

        let semaphore = DispatchSemaphore(value: 0)

        let task = Task { [holder, service] in
            let result = await self.authenticateWithBiometrics(reason: reason)
            holder.value = result
            if result, let service = service {
                BiometricAuthState.shared.recordAuth(service: service)
            }
            semaphore.signal()
        }

        _ = task
        semaphore.wait()
        return holder.value
    }

    static func install() {
        KeychainPromptHandler.handler = { context in
            self.presentKeychainPrompt(context)
        }
        BrowserCookieKeychainPromptHandler.handler = { context in
            self.presentBrowserCookiePrompt(context)
        }
    }

    private static func presentKeychainPrompt(_ context: KeychainPromptContext) {
        let (title, message) = self.keychainCopy(for: context)
        self.log.info("Keychain prompt requested", metadata: ["kind": "\(context.kind)"])

        let reason = "Authenticate to access \(context.service) in Keychain"
        if self.tryBiometricAuth(reason: reason, service: context.service) {
            self.log.info("Touch ID authentication succeeded, skipping alert")
            return
        }

        self.presentAlert(title: title, message: message)
    }

    private static func presentBrowserCookiePrompt(_ context: BrowserCookieKeychainPromptContext) {
        let title = "Keychain Access Required"
        let message = [
            "CodexBar will ask macOS Keychain for \"\(context.label)\" so it can decrypt browser cookies",
            "and authenticate your account. Click OK to continue.",
        ].joined(separator: " ")
        self.log.info("Browser cookie keychain prompt requested", metadata: ["label": context.label])

        let reason = "Authenticate to access \(context.label) in Keychain"
        if self.tryBiometricAuth(reason: reason, service: context.label) {
            self.log.info("Touch ID authentication succeeded, skipping alert")
            return
        }

        self.presentAlert(title: title, message: message)
    }

    private static func keychainCopy(for context: KeychainPromptContext) -> (title: String, message: String) {
        let title = "Keychain Access Required"
        switch context.kind {
        case .claudeOAuth:
            return (title, [
                "CodexBar will ask macOS Keychain for the Claude Code OAuth token",
                "so it can fetch your Claude usage. Click OK to continue.",
            ].joined(separator: " "))
        case .codexCookie:
            return (title, [
                "CodexBar will ask macOS Keychain for your OpenAI cookie header",
                "so it can fetch Codex dashboard extras. Click OK to continue.",
            ].joined(separator: " "))
        case .claudeCookie:
            return (title, [
                "CodexBar will ask macOS Keychain for your Claude cookie header",
                "so it can fetch Claude web usage. Click OK to continue.",
            ].joined(separator: " "))
        case .cursorCookie:
            return (title, [
                "CodexBar will ask macOS Keychain for your Cursor cookie header",
                "so it can fetch usage. Click OK to continue.",
            ].joined(separator: " "))
        case .opencodeCookie:
            return (title, [
                "CodexBar will ask macOS Keychain for your OpenCode cookie header",
                "so it can fetch usage. Click OK to continue.",
            ].joined(separator: " "))
        case .factoryCookie:
            return (title, [
                "CodexBar will ask macOS Keychain for your Factory cookie header",
                "so it can fetch usage. Click OK to continue.",
            ].joined(separator: " "))
        case .zaiToken:
            return (title, [
                "CodexBar will ask macOS Keychain for your z.ai API token",
                "so it can fetch usage. Click OK to continue.",
            ].joined(separator: " "))
        case .syntheticToken:
            return (title, [
                "CodexBar will ask macOS Keychain for your Synthetic API key",
                "so it can fetch usage. Click OK to continue.",
            ].joined(separator: " "))
        case .copilotToken:
            return (title, [
                "CodexBar will ask macOS Keychain for your GitHub Copilot token",
                "so it can fetch usage. Click OK to continue.",
            ].joined(separator: " "))
        case .kimiToken:
            return (title, [
                "CodexBar will ask macOS Keychain for your Kimi auth token",
                "so it can fetch usage. Click OK to continue.",
            ].joined(separator: " "))
        case .kimiK2Token:
            return (title, [
                "CodexBar will ask macOS Keychain for your Kimi K2 API key",
                "so it can fetch usage. Click OK to continue.",
            ].joined(separator: " "))
        case .minimaxCookie:
            return (title, [
                "CodexBar will ask macOS Keychain for your MiniMax cookie header",
                "so it can fetch usage. Click OK to continue.",
            ].joined(separator: " "))
        case .minimaxToken:
            return (title, [
                "CodexBar will ask macOS Keychain for your MiniMax API token",
                "so it can fetch usage. Click OK to continue.",
            ].joined(separator: " "))
        case .augmentCookie:
            return (title, [
                "CodexBar will ask macOS Keychain for your Augment cookie header",
                "so it can fetch usage. Click OK to continue.",
            ].joined(separator: " "))
        case .ampCookie:
            return (title, [
                "CodexBar will ask macOS Keychain for your Amp cookie header",
                "so it can fetch usage. Click OK to continue.",
            ].joined(separator: " "))
        }
    }

    private static func presentAlert(title: String, message: String) {
        self.promptLock.lock()
        defer { self.promptLock.unlock() }

        if Thread.isMainThread {
            MainActor.assumeIsolated {
                self.showAlert(title: title, message: message)
            }
            return
        }
        DispatchQueue.main.sync {
            MainActor.assumeIsolated {
                self.showAlert(title: title, message: message)
            }
        }
    }

    @MainActor
    private static func showAlert(title: String, message: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        _ = alert.runModal()
    }
}
