import Foundation

#if os(macOS)
import LocalAuthentication
import Security

enum KeychainNoUIQuery {
    static func apply(to query: inout [String: Any]) {
        let context = LAContext()
        context.interactionNotAllowed = true
        query[kSecUseAuthenticationContext as String] = context

        // NOTE: While Apple recommends using LAContext.interactionNotAllowed, that alone is not sufficient to
        // prevent the legacy keychain "Allow/Deny" prompt on some configurations. We also set the UI policy to fail
        // so SecItemCopyMatching returns errSecInteractionNotAllowed instead of showing UI.
        query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUIFail
    }

    /// Applies the appropriate query based on biometric authentication state
    /// If biometric auth was recently done for this service, uses Touch ID
    /// Otherwise falls back to no-UI query
    static func applyToKeychainQuery(service: String, query: inout [String: Any]) {
        // Extract service from query or use provided service
        let keychainService = query[kSecAttrService as String] as? String ?? service

        // Check if biometric auth is valid for this service
        if BiometricAuthState.shared.isValid(for: keychainService) {
            let reason = "Authenticate to access \(keychainService) in Keychain"
            applyBiometric(to: &query, reason: reason)
        } else {
            apply(to: &query)
        }
    }

    private static func applyBiometric(to query: inout [String: Any], reason: String) {
        // Use LAContext with localizedReason to trigger Touch ID/Apple Watch authentication
        // This is the modern approach (macOS 10.15+) that shows the system biometric dialog
        let context = LAContext()
        context.localizedReason = reason
        query[kSecUseAuthenticationContext as String] = context
    }
}

enum KeychainBiometricQuery {
    static func apply(to query: inout [String: Any], reason: String) {
        // Use LAContext with localizedReason to trigger Touch ID/Apple Watch authentication
        // This is the modern approach (macOS 10.15+) that shows the system biometric dialog
        let context = LAContext()
        context.localizedReason = reason
        query[kSecUseAuthenticationContext as String] = context
    }
}

// MARK: - Biometric Authentication State

public final class BiometricAuthState: @unchecked Sendable {
    public static let shared = BiometricAuthState()

    private let lock = NSLock()
    private var _lastAuthTime: Date?
    private var _lastService: String?

    public var lastAuthTime: Date? {
        lock.lock()
        defer { lock.unlock() }
        return _lastAuthTime
    }

    public var lastService: String? {
        lock.lock()
        defer { lock.unlock() }
        return _lastService
    }

    public func recordAuth(service: String) {
        lock.lock()
        _lastAuthTime = Date()
        _lastService = service
        lock.unlock()
    }

    public func clearAuth() {
        lock.lock()
        _lastAuthTime = nil
        _lastService = nil
        lock.unlock()
    }

    public func isValid(for service: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let authTime = _lastAuthTime,
              let authService = _lastService,
              authService == service else {
            return false
        }
        // Auth is valid for 30 seconds
        return Date().timeIntervalSince(authTime) < 30
    }
}
#endif
