import Foundation

/// Public Site pins and initial histories included in the signed application.
struct WalletProfile: Sendable {
    enum Failure: Error {
        case fileSize
        case history
        case invalidIdentifier
    }

    private struct Metadata: Decodable {
        let issuerDid: String
        let issuerUrl: String
        let requiredCapability: String
        let statusHistoryId: String
        let logOrigin: String
        let logVerifierKey: String
        let logTilesUrl: String
    }

    private let resources: URL
    private let container: URL
    private var state: URL { container.appendingPathComponent("wallet", isDirectory: true) }
    private var credential: URL { state.appendingPathComponent("member-credential.cbor") }
    private var pending: URL { state.appendingPathComponent("pending-enrollment.cbor") }
    private static let enrollmentLock = NSLock()
    private static let credentialLimit = 16 * 1024
    private static let historyLimit = 64 * 1024 * 1024

    init() throws {
        resources = Bundle.main.bundleURL
        let support = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        container = support.appendingPathComponent("PrudentEnrollment", isDirectory: true)
    }

    func approvedDeployment() throws -> Data {
        try Self.read(resources.appendingPathComponent("deployment-id"), limit: 32, exact: true)
    }

    func initializeHistories() throws {
        let fileManager = FileManager.default
        if fileManager.fileExists(atPath: state.path) {
            _ = try open()
            return
        }
        let attributes: [FileAttributeKey: Any] = [.posixPermissions: 0o700, .protectionKey: FileProtectionType.complete]
        try fileManager.createDirectory(at: container, withIntermediateDirectories: true, attributes: attributes)
        var protectedContainer = container
        var metadata = URLResourceValues()
        metadata.isExcludedFromBackup = true
        try protectedContainer.setResourceValues(metadata)
        let staged = container.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fileManager.createDirectory(at: staged, withIntermediateDirectories: false, attributes: attributes)
        defer { try? fileManager.removeItem(at: staged) }
        for name in ["status-history.sqlite", "checkpoint.sqlite"] {
            let data = try asset(name, limit: Self.historyLimit)
            let path = staged.appendingPathComponent(name)
            try data.write(to: path, options: [.atomic, .completeFileProtection])
            try fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path.path)
            let file = try FileHandle(forWritingTo: path)
            defer { try? file.close() }
            try file.synchronize()
        }
        try validateStagedHistories(at: staged)
        try fileManager.moveItem(at: staged, to: state)
    }

    private func validateStagedHistories(at directory: URL) throws {
        // Drop the native wallet and its database handles before moving the directory.
        _ = try EnrollmentWallet.open(site: site(), stateDirectory: directory.path)
    }

    func open() throws -> EnrollmentWallet {
        guard FileManager.default.fileExists(atPath: state.path) else { throw Failure.history }
        return try EnrollmentWallet.open(site: site(), stateDirectory: state.path)
    }

    var hasCredential: Bool { FileManager.default.fileExists(atPath: credential.path) }

    var hasPending: Bool { FileManager.default.fileExists(atPath: pending.path) }

    func redeem(signer: EnrollmentSigner, offer: Data, pin: String?) throws {
        try Self.enrollmentLock.withLock {
            guard !hasPending else { throw Failure.history }
            let response = try open().redeemOffer(signer: signer, offerJson: offer, pin: pin)
            try writeCredential(response.retryBytes(), to: pending)
        }
    }

    func verifyPending(signer: EnrollmentSigner) throws {
        try Self.enrollmentLock.withLock {
            let wallet = try open()
            let bytes = try Self.read(pending, limit: Self.credentialLimit)
            let response = try wallet.restorePending(signer: signer, bytes: bytes)
            let verified = try wallet.verifyPending(pending: response)
            try writeCredential(verified, to: credential)
            try FileManager.default.removeItem(at: pending)
        }
    }

    func discardPending() throws {
        try Self.enrollmentLock.withLock {
            if hasPending { try FileManager.default.removeItem(at: pending) }
        }
    }

    private func writeCredential(_ data: Data, to destination: URL) throws {
        guard !data.isEmpty, data.count <= Self.credentialLimit else { throw Failure.fileSize }
        try data.write(to: destination, options: [.atomic, .completeFileProtection])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
    }

    func readVerified() throws -> Data { try Self.read(credential, limit: Self.credentialLimit) }

    private func site() throws -> EnrollmentSite {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let metadata = try decoder.decode(Metadata.self, from: asset("site.json", limit: 8192))
        let hex = Array(metadata.statusHistoryId.utf8)
        guard hex.count == 64 else { throw Failure.invalidIdentifier }
        let historyId = try Data(stride(from: 0, to: hex.count, by: 2).map { index in
            let pair = hex[index...index + 1]
            guard pair.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
                  let byte = UInt8(String(decoding: pair, as: UTF8.self), radix: 16) else {
                throw Failure.invalidIdentifier
            }
            return byte
        })
        let root = try EnrollmentPublicKeys(
            ed25519: asset("site-ed25519.pub", limit: 32, exact: true),
            mldsa: asset("site-mldsa.pub", limit: 1312, exact: true),
            x25519: asset("site-x25519.pub", limit: 32, exact: true),
            mlkem: asset("site-mlkem.pub", limit: 1184, exact: true)
        )
        return try EnrollmentSite(
            issuerDid: metadata.issuerDid, issuerUrl: metadata.issuerUrl,
            issuerTlsRootDer: asset("issuer-tls-root.der", limit: Self.credentialLimit),
            rootKeys: root, requiredCapability: metadata.requiredCapability,
            statusCatalogue: asset("status-catalogue.cbor", limit: 8 * 1024 * 1024),
            statusTlsRootDer: asset("status-tls-root.der", limit: Self.credentialLimit),
            statusHistoryId: historyId, logOrigin: metadata.logOrigin, logVerifierKey: metadata.logVerifierKey,
            logTilesUrl: metadata.logTilesUrl, logTlsRootDer: asset("log-tls-root.der", limit: Self.credentialLimit)
        )
    }

    private func asset(_ name: String, limit: Int, exact: Bool = false) throws -> Data {
        let path = resources.appendingPathComponent("wallet", isDirectory: true).appendingPathComponent(name)
        return try Self.read(path, limit: limit, exact: exact)
    }

    static func read(_ path: URL, limit: Int, exact: Bool = false) throws -> Data {
        let file = try FileHandle(forReadingFrom: path)
        defer { try? file.close() }
        var data = Data()
        while data.count <= limit {
            guard let segment = try file.read(upToCount: min(8192, limit + 1 - data.count)), !segment.isEmpty else {
                guard !data.isEmpty, !exact || data.count == limit else { throw Failure.fileSize }
                return data
            }
            data.append(segment)
        }
        throw Failure.fileSize
    }
}

extension Data {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }
}
