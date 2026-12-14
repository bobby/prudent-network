import Foundation

/// Store wallet responses privately. The caller serializes enrollment operations.
struct WalletCredentialFiles {
    enum Failure: Error { case fileSize, pendingExists }

    static let limit = 16 * 1024
    let directory: URL
    private var verified: URL { directory.appendingPathComponent("member-credential.cbor") }
    private var pending: URL { directory.appendingPathComponent("pending-enrollment.cbor") }

    var hasVerified: Bool { FileManager.default.fileExists(atPath: verified.path) }
    var hasPending: Bool { FileManager.default.fileExists(atPath: pending.path) }

    func savePending(_ data: Data) throws {
        guard !hasPending else { throw Failure.pendingExists }
        try write(data, to: pending)
    }

    func readPending() throws -> Data { try Self.read(pending, limit: Self.limit) }

    func readVerified() throws -> Data { try Self.read(verified, limit: Self.limit) }

    func publishVerified(_ data: Data) throws {
        try write(data, to: verified)
        try discardPending()
    }

    func discardPending() throws {
        if hasPending { try FileManager.default.removeItem(at: pending) }
    }

    private func write(_ data: Data, to destination: URL) throws {
        guard !data.isEmpty, data.count <= Self.limit else { throw Failure.fileSize }
        try data.write(to: destination, options: [.atomic, .completeFileProtection])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
        let file = try FileHandle(forWritingTo: destination)
        defer { try? file.close() }
        try file.synchronize()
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
