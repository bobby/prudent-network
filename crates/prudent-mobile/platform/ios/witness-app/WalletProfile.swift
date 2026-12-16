import Foundation

/// Public Site pins and initial histories included in the signed application.
struct WalletProfile: Sendable {
    enum Failure: Error {
        case history
        case invalidIdentifier
    }

    private struct Metadata: Decodable, Sendable {
        let issuerDid: String
        let issuerUrl: String
        let requiredCapability: String
        let statusHistoryId: String
        let statusMaxAgeMs: UInt64
        let logOrigin: String
        let logVerifierKey: String
        let logTilesUrl: String
    }

    private let resources: URL
    private let container: URL
    private let metadata: Metadata
    var statusMaxAgeMs: UInt64 { metadata.statusMaxAgeMs }
    let deployment: EnrollmentDeployment
    private var state: URL { container.appendingPathComponent(deployment.walletDirectoryName, isDirectory: true) }
    private var files: WalletCredentialFiles { WalletCredentialFiles(directory: state) }
    private static let enrollmentLock = NSLock()
    private static let historyLimit = 64 * 1024 * 1024

    init() throws {
        let bundle = Bundle.main.bundleURL
        resources = bundle
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        let profile = try WalletCredentialFiles.read(
            bundle.appendingPathComponent("wallet/site.json"), limit: 8192
        )
        let settings = try decoder.decode(Metadata.self, from: profile)
        guard (1...86_400_000).contains(settings.statusMaxAgeMs) else { throw Failure.invalidIdentifier }
        metadata = settings
        deployment = try EnrollmentDeployment(
            WalletCredentialFiles.read(bundle.appendingPathComponent("deployment-id"), limit: 32, exact: true)
        )
        let support = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        container = support.appendingPathComponent("PrudentEnrollment", isDirectory: true)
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

    var hasPending: Bool { files.hasPending }

    func redeem(signer: EnrollmentSigner, offer: Data, pin: String?) throws {
        try Self.enrollmentLock.withLock {
            guard !hasPending else { throw Failure.history }
            let response = try open().redeemOffer(signer: signer, offerJson: offer, pin: pin)
            try files.savePending(response.retryBytes())
        }
    }

    func verifyPending(signer: EnrollmentSigner) throws {
        try Self.enrollmentLock.withLock {
            let wallet = try open()
            let bytes = try files.readPending()
            let response = try wallet.restorePending(signer: signer, bytes: bytes)
            let verified = try wallet.verifyPending(pending: response)
            try files.publishVerified(verified)
        }
    }

    func discardPending() throws {
        try Self.enrollmentLock.withLock { try files.discardPending() }
    }

    func recheckMembership(signer: EnrollmentSigner) throws {
        try Self.enrollmentLock.withLock {
            guard !files.hasPending else { throw Failure.history }
            try open().recheckMembership(signer: signer, credential: files.readVerified())
        }
    }

    func readVerified(signer: EnrollmentSigner) throws -> Data {
        try checkedCredential(wallet: open(), signer: signer)
    }

    func approveDevice(action: EnrollmentDeviceApproval, signer: EnrollmentSigner, device: Data, slot: UInt32) throws -> Data {
        try open().approveDevice(
            action: action, signer: signer, credential: files.readVerified(), newDevice: device, statusIndex: slot
        )
    }

    func credentialMatches(wallet: EnrollmentWallet, signer: EnrollmentSigner) -> Bool? {
        guard files.hasVerified else { return nil }
        return (try? checkedCredential(wallet: wallet, signer: signer)) != nil
    }

    private func checkedCredential(wallet: EnrollmentWallet, signer: EnrollmentSigner) throws -> Data {
        let bytes = try files.readVerified()
        try wallet.checkSavedCredential(signer: signer, credential: bytes)
        return bytes
    }

    private func site() throws -> EnrollmentSite {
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
            deploymentId: deployment.bytes,
            issuerTlsRootDer: asset("issuer-tls-root.der", limit: WalletCredentialFiles.limit),
            rootKeys: root, requiredCapability: metadata.requiredCapability,
            statusCatalogue: asset("status-catalogue.cbor", limit: 8 * 1024 * 1024),
            statusTlsRootDer: asset("status-tls-root.der", limit: WalletCredentialFiles.limit),
            statusHistoryId: historyId, statusMaxAgeMs: metadata.statusMaxAgeMs,
            logOrigin: metadata.logOrigin, logVerifierKey: metadata.logVerifierKey,
            logTilesUrl: metadata.logTilesUrl, logTlsRootDer: asset("log-tls-root.der", limit: WalletCredentialFiles.limit)
        )
    }

    private func asset(_ name: String, limit: Int, exact: Bool = false) throws -> Data {
        let path = resources.appendingPathComponent("wallet", isDirectory: true).appendingPathComponent(name)
        return try WalletCredentialFiles.read(path, limit: limit, exact: exact)
    }
}

extension Data {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }
}
