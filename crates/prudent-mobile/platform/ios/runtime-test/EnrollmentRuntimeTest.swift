import CryptoKit
import Foundation
import Security
import SwiftUI

@main
struct EnrollmentRuntimeApp: App {
    @State private var started = false

    var body: some Scene {
        WindowGroup {
            Text("Prudent enrollment runtime test")
                .task {
                    guard !started else { return }
                    started = true
                    runTest()
                }
        }
    }

    private func runTest() {
        let environment = ProcessInfo.processInfo.environment
        let phase = environment["PRUDENT_RUNTIME_PHASE"] ?? "missing"
        var report = ["phase": phase]
        do {
            let identities = try runPhase(
                phase, expected: environment["PRUDENT_RUNTIME_THUMBPRINT"],
                otherExpected: environment["PRUDENT_RUNTIME_OTHER_THUMBPRINT"]
            )
            report["result"] = "pass"
            report["thumbprint"] = identities.first
            report["otherThumbprint"] = identities.second
        } catch {
            report["result"] = "fail"
            report["reason"] = String(describing: error)
        }
        do {
            let url = try FileManager.default.url(
                for: .documentDirectory, in: .userDomainMask, appropriateFor: nil, create: true
            ).appendingPathComponent("runtime-report.json")
            try JSONEncoder().encode(report).write(to: url, options: .atomic)
        } catch {
            print("Could not write the simulator test result")
        }
    }

    private func runPhase(
        _ phase: String, expected: String?, otherExpected: String?
    ) throws -> (first: String, second: String) {
        let profile = try WalletProfile()
        let deployment = profile.deployment
        guard deployment.bytes == Data(repeating: 0x31, count: 32),
              profile.statusMaxAgeMs == 30_000 else { throw Failure.invalidWalletProfile }
        var otherBytes = deployment.bytes
        otherBytes[31] = 0x32
        let otherDeployment = try EnrollmentDeployment(otherBytes)
        let store = EnrollmentIdentityStore(deployment: deployment)
        let otherStore = EnrollmentIdentityStore(deployment: otherDeployment)
        let support = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        let directory = support.appendingPathComponent(deployment.walletDirectoryName, isDirectory: true)
        let otherDirectory = support.appendingPathComponent(otherDeployment.walletDirectoryName, isDirectory: true)
        let credentials = WalletCredentialFiles(directory: directory)
        let otherCredentials = WalletCredentialFiles(directory: otherDirectory)
        let pending = Data([0x21, 0x31])
        let verified = Data([0x41, 0x51])
        let otherVerified = Data([0x61, 0x71])
        switch phase {
        case "create":
            do {
                _ = try store.open()
                throw Failure.expectedMissing
            } catch EnrollmentIdentityStore.Failure.identityMissing {}
            let thumbprint = try exercise(store.create(), deployment)
            try expectDuplicate(store)
            guard try exercise(store.open(), deployment) == thumbprint else { throw Failure.changedIdentity }
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            try credentials.savePending(pending)
            do {
                try credentials.savePending(verified)
                throw Failure.invalidWalletState
            } catch WalletCredentialFiles.Failure.pendingExists {}
            guard !credentials.hasVerified else { throw Failure.invalidWalletState }
            do {
                _ = try otherStore.open()
                throw Failure.expectedMissing
            } catch EnrollmentIdentityStore.Failure.identityMissing {}
            let otherThumbprint = try exercise(otherStore.create(), otherDeployment)
            guard otherThumbprint != thumbprint else { throw Failure.changedIdentity }
            guard !FileManager.default.fileExists(atPath: otherDirectory.path) else {
                throw Failure.invalidWalletState
            }
            try FileManager.default.createDirectory(at: otherDirectory, withIntermediateDirectories: false)
            try otherCredentials.savePending(otherVerified)
            try otherCredentials.publishVerified(otherVerified)
            guard try credentials.readPending() == pending, !credentials.hasVerified else {
                throw Failure.invalidWalletState
            }
            return (thumbprint, otherThumbprint)
        case "reopen":
            let thumbprint = try exercise(store.open(), deployment)
            let otherThumbprint = try exercise(otherStore.open(), otherDeployment)
            guard thumbprint == expected, otherThumbprint == otherExpected else { throw Failure.changedIdentity }
            guard try otherCredentials.readVerified() == otherVerified, !otherCredentials.hasPending else {
                throw Failure.invalidWalletState
            }
            let pendingPath = directory.appendingPathComponent("pending-enrollment.cbor")
            let mode = try FileManager.default.attributesOfItem(atPath: pendingPath.path)[.posixPermissions] as? NSNumber
            guard try credentials.readPending() == pending, mode?.intValue == 0o600 else {
                throw Failure.invalidWalletState
            }
            do {
                try credentials.publishVerified(Data(count: WalletCredentialFiles.limit + 1))
                throw Failure.invalidWalletState
            } catch WalletCredentialFiles.Failure.fileSize {}
            guard try credentials.readPending() == pending, !credentials.hasVerified else { throw Failure.invalidWalletState }
            try credentials.publishVerified(verified)
            guard !credentials.hasPending else { throw Failure.invalidWalletState }
            return (thumbprint, otherThumbprint)
        case "corrupt":
            let thumbprint = try exercise(store.open(), deployment)
            guard thumbprint == expected else { throw Failure.changedIdentity }
            guard try credentials.readVerified() == verified, !credentials.hasPending else { throw Failure.invalidWalletState }
            try credentials.savePending(pending)
            try credentials.discardPending()
            guard try credentials.readVerified() == verified, !credentials.hasPending else { throw Failure.invalidWalletState }
            let query = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "org.prudent.mobile.enrollment",
                kSecAttrAccount as String: "member-seed-v2-\(deployment.hex)",
                kSecAttrSynchronizable as String: false,
            ] as CFDictionary
            let update = [kSecValueData as String: Data([0x51])] as CFDictionary
            let status = SecItemUpdate(query, update)
            guard status == errSecSuccess else { throw Failure.couldNotDamageFixture(status) }
            try expectDuplicate(store)
            do {
                _ = try store.open()
                throw Failure.expectedDamaged
            } catch EnrollmentIdentityStore.Failure.malformedIdentity {}
            let otherThumbprint = try exercise(otherStore.open(), otherDeployment)
            guard otherThumbprint == otherExpected else { throw Failure.changedIdentity }
            guard try otherCredentials.readVerified() == otherVerified else { throw Failure.invalidWalletState }
            return (thumbprint, otherThumbprint)
        default:
            throw Failure.unknownPhase
        }
    }

    private func expectDuplicate(_ store: EnrollmentIdentityStore) throws {
        do {
            _ = try store.create { throw Failure.preparedDuplicate }
            throw Failure.expectedDuplicate
        } catch EnrollmentIdentityStore.Failure.identityExists {}
    }

    private func exercise(_ signer: EnrollmentSigner, _ deployment: EnrollmentDeployment) throws -> String {
        let keys = signer.publicKeys()
        let thumbprint = signer.thumbprint()
        guard keys.ed25519.count == 32, keys.mldsa.count == 1312,
              keys.x25519.count == 32, keys.mlkem.count == 1184, thumbprint.count == 32 else {
            throw Failure.invalidPublicMaterial
        }
        let issuer = "did:web:issuer.example"
        let issuerBase = Data(SHA256.hash(data: Data("https://issuer.example/enroll/".utf8)))
        let audience = deployment.bytes
        let proof = try signer.credentialProof(
            issuerDid: issuer, nonce: "synthetic-challenge", deployment: audience, issuerBaseSha256: issuerBase
        )
        let otherProof = try signer.credentialProof(
            issuerDid: issuer, nonce: "other-challenge", deployment: audience, issuerBaseSha256: issuerBase
        )
        let foreignProof = try signer.credentialProof(
            issuerDid: issuer, nonce: "synthetic-challenge", deployment: Data(repeating: 0x33, count: 32),
            issuerBaseSha256: issuerBase
        )
        guard !proof.isEmpty, proof != otherProof, proof != foreignProof else { throw Failure.invalidProof }
        let pem = Data((
            "-----BEGIN NEBULA X25519 PUBLIC KEY-----\n" +
            "MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjI=\n" +
            "-----END NEBULA X25519 PUBLIC KEY-----\n"
        ).utf8)
        let signed = try signer.authorizeNebulaHost(deployment: audience, publicPem: pem)
        let other = try signer.authorizeNebulaHost(deployment: Data(repeating: 0x33, count: 32), publicPem: pem)
        guard !signed.isEmpty, signed != other else { throw Failure.invalidProof }
        return thumbprint.map { String(format: "%02x", $0) }.joined()
    }

    private enum Failure: Error {
        case expectedMissing, expectedDuplicate, preparedDuplicate, expectedDamaged
        case changedIdentity, invalidPublicMaterial, invalidProof, unknownPhase
        case invalidWalletState, invalidWalletProfile
        case couldNotDamageFixture(OSStatus)
    }
}
