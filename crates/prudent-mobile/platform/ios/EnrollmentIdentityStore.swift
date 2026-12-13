import Foundation
import Security

/// Device-local Prudent enrollment seed for the app's private Keychain.
struct EnrollmentIdentityStore {
    enum Failure: Error {
        case identityExists
        case identityMissing
        case malformedIdentity
        case random(OSStatus)
        case keychain(OSStatus)
    }

    private static let creationLock = NSLock()
    private let seedLength = 32

    /// Create a fresh identity as an explicit enrollment operation.
    func create(prepareEnrollment: () throws -> Void = {}) throws -> EnrollmentSigner {
        Self.creationLock.lock()
        defer { Self.creationLock.unlock() }
        var lookup = itemQuery()
        lookup[kSecMatchLimit as String] = kSecMatchLimitOne
        let existing = SecItemCopyMatching(lookup as CFDictionary, nil)
        if existing == errSecSuccess { throw Failure.identityExists }
        guard existing == errSecItemNotFound else { throw Failure.keychain(existing) }
        try prepareEnrollment()
        var seed = Data(count: seedLength)
        defer { seed.resetBytes(in: seed.startIndex..<seed.endIndex) }

        let randomStatus = seed.withUnsafeMutableBytes { buffer -> OSStatus in
            guard let address = buffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, buffer.count, address)
        }
        guard randomStatus == errSecSuccess else { throw Failure.random(randomStatus) }
        try store(seed)
        return try EnrollmentSigner(seed: seed)
    }

    /// Open the saved identity. Missing or unreadable state requires recovery.
    func open() throws -> EnrollmentSigner {
        var query = itemQuery()
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { throw Failure.identityMissing }
        guard status == errSecSuccess else { throw Failure.keychain(status) }
        guard var seed = result as? Data else { throw Failure.malformedIdentity }
        defer { seed.resetBytes(in: seed.startIndex..<seed.endIndex) }
        guard seed.count == seedLength else { throw Failure.malformedIdentity }
        result = nil
        return try EnrollmentSigner(seed: seed)
    }

    private func store(_ seed: Data) throws {
        var item = itemQuery()
        item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        item[kSecValueData as String] = seed
        let status = SecItemAdd(item as CFDictionary, nil)
        if status == errSecDuplicateItem { throw Failure.identityExists }
        guard status == errSecSuccess else { throw Failure.keychain(status) }
    }

    private func itemQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "org.prudent.mobile.enrollment",
            kSecAttrAccount as String: "member-seed-v1",
            kSecAttrSynchronizable as String: false,
        ]
    }
}
