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
            let thumbprint = try runPhase(phase, expected: environment["PRUDENT_RUNTIME_THUMBPRINT"])
            report["result"] = "pass"
            report["thumbprint"] = thumbprint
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

    private func runPhase(_ phase: String, expected: String?) throws -> String? {
        let store = EnrollmentIdentityStore()
        switch phase {
        case "create":
            do {
                _ = try store.open()
                throw Failure.expectedMissing
            } catch EnrollmentIdentityStore.Failure.identityMissing {}
            let thumbprint = try exercise(store.create())
            try expectDuplicate(store)
            guard try exercise(store.open()) == thumbprint else { throw Failure.changedIdentity }
            return thumbprint
        case "reopen":
            let thumbprint = try exercise(store.open())
            guard let expected, thumbprint == expected else { throw Failure.changedIdentity }
            return thumbprint
        case "corrupt":
            _ = try exercise(store.open())
            let query = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: "org.prudent.mobile.enrollment",
                kSecAttrAccount as String: "member-seed-v1",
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
            return nil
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

    private func exercise(_ signer: EnrollmentSigner) throws -> String {
        let keys = signer.publicKeys()
        let thumbprint = signer.thumbprint()
        guard keys.ed25519.count == 32, keys.mldsa.count == 1312,
              keys.x25519.count == 32, keys.mlkem.count == 1184, thumbprint.count == 32 else {
            throw Failure.invalidPublicMaterial
        }
        let issuer = "did:web:issuer.example"
        let proof = try signer.credentialProof(issuerDid: issuer, nonce: "synthetic-challenge")
        let otherProof = try signer.credentialProof(issuerDid: issuer, nonce: "other-challenge")
        guard !proof.isEmpty, proof != otherProof else { throw Failure.invalidProof }
        let pem = Data((
            "-----BEGIN NEBULA X25519 PUBLIC KEY-----\n" +
            "MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjI=\n" +
            "-----END NEBULA X25519 PUBLIC KEY-----\n"
        ).utf8)
        let signed = try signer.authorizeNebulaHost(deployment: Data(repeating: 0x31, count: 32), publicPem: pem)
        let other = try signer.authorizeNebulaHost(deployment: Data(repeating: 0x33, count: 32), publicPem: pem)
        guard !signed.isEmpty, signed != other else { throw Failure.invalidProof }
        return thumbprint.map { String(format: "%02x", $0) }.joined()
    }

    private enum Failure: Error {
        case expectedMissing, expectedDuplicate, preparedDuplicate, expectedDamaged
        case changedIdentity, invalidPublicMaterial, invalidProof, unknownPhase
        case couldNotDamageFixture(OSStatus)
    }
}
