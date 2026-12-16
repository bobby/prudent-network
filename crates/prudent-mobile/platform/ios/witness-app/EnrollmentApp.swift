import Foundation
import SwiftUI
import UniformTypeIdentifiers

@main
@MainActor
struct EnrollmentApp: App {
    @StateObject private var enrollment = EnrollmentModel()

    var body: some Scene {
        WindowGroup { EnrollmentView(model: enrollment) }
    }
}

@MainActor
private struct EnrollmentView: View {
    @ObservedObject var model: EnrollmentModel
    @State private var confirmCreation = false
    @State private var confirmRecheck = false
    @State private var confirmDiscard = false
    @State private var enteringApproval = false
    @State private var approvalAction: EnrollmentDeviceApproval = .add
    @State private var newDevice = ""
    @State private var newSlot = ""

    var body: some View {
        NavigationStack {
            Form {
                if !model.deployment.isEmpty {
                    Section("Approved deployment") {
                        Text(model.deployment.hexString).monospaced().textSelection(.enabled)
                        Text("Maximum status age: \(String(model.statusMaxAgeMs)) ms")
                    }
                }
                Section("Device identity") {
                    if let identity = model.identity {
                        Text(identity).monospaced().textSelection(.enabled)
                            .accessibilityLabel("Full device thumbprint \(identity)")
                    }
                    Button("Open existing identity") { model.loadIdentity(create: false) }
                        .disabled(!model.canOpen)
                    Button("Create identity with witness") { confirmCreation = true }
                        .disabled(!model.canOpen)
                }
                Section("Site enrollment") {
                    Button("Redeem witnessed offer") { model.select(.offer) }.disabled(!model.canRedeem)
                    if model.hasPending {
                        Button("Verify credential") { model.verify() }.disabled(model.busy)
                        Button("Discard pending credential", role: .destructive) { confirmDiscard = true }
                            .disabled(model.busy)
                    }
                    Button("Recheck membership") { confirmRecheck = true }
                        .disabled(!model.ready || !model.hasCredential || model.hasPending)
                    Button("Approve another device") { startApproval(.add) }
                        .disabled(!model.ready || !model.hasCredential)
                    Button("Approve device rotation") { startApproval(.rotate) }
                        .disabled(!model.ready || !model.hasCredential)
                    Button("Save verified member credential") { model.exportCredential() }
                        .disabled(!model.ready || !model.hasCredential)
                }
                Section("Mobile Nebula") {
                    Button("Authorize Mobile Nebula public key") { model.select(.nebula) }
                        .disabled(!model.ready || !model.hasCredential)
                }
                Section {
                    if model.busy { ProgressView() }
                    Text(model.status)
                }
            }
            .navigationTitle("Prudent Enrollment")
        }
        .fileImporter(isPresented: $model.importing, allowedContentTypes: [.data]) { model.receive($0) }
        .fileExporter(
            isPresented: $model.exporting, document: model.document,
            contentType: .data, defaultFilename: model.exportName
        ) { model.finishExport($0) }
        .alert("Create a device identity?", isPresented: $confirmCreation) {
            Button("Cancel", role: .cancel) {}
            Button("Create identity") { model.loadIdentity(create: true) }
        } message: {
            Text("Compare the full device thumbprint with your witness in person.")
        }
        .alert("Redeem the approved Site offer", isPresented: $model.enteringPin) {
            SecureField("Offer PIN, if supplied", text: $model.pin)
                .keyboardType(.numberPad)
            Button("Cancel", role: .cancel) { model.cancelOffer() }
            Button("Redeem") { model.redeem() }
        }
        .alert(approvalAction == .rotate ? "Approve device rotation" : "Approve another device", isPresented: $enteringApproval) {
            TextField("Full new device thumbprint", text: $newDevice)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
            TextField("New status slot", text: $newSlot).keyboardType(.numberPad)
            Button("Cancel", role: .cancel) {}
            Button("Sign approval") { model.approveDevice(approvalAction, thumbprint: newDevice, slot: newSlot) }
        } message: {
            let instructions = "Compare the full thumbprint on the new device in person. Ask your witness for the unused status slot."
            Text(approvalAction == .rotate
                 ? instructions + " The Site will withdraw this device before enrolling its successor."
                 : instructions)
        }
        .alert("Check this device with the Site?", isPresented: $confirmRecheck) {
            Button("Cancel", role: .cancel) {}
            Button("Check now") { model.recheckMembership() }
        } message: {
            Text("Status and log services can see the request time and network address. No contact or SimpleX code is sent.")
        }
        .alert("Discard pending credential?", isPresented: $confirmDiscard) {
            Button("Cancel", role: .cancel) {}
            Button("Discard", role: .destructive) { model.discard() }
        } message: {
            Text("Ask your witness for a fresh offer before trying again.")
        }
    }

    private func startApproval(_ action: EnrollmentDeviceApproval) {
        approvalAction = action
        newDevice = ""
        newSlot = ""
        enteringApproval = true
    }
}

@MainActor
private final class EnrollmentModel: ObservableObject {
    enum Input { case offer, nebula }

    @Published private(set) var deployment = Data()
    @Published private(set) var statusMaxAgeMs: UInt64 = 0
    @Published private(set) var identity: String?
    @Published private(set) var status = "Open your existing identity or create one with your witness present."
    @Published private(set) var busy = false
    @Published private(set) var hasCredential = false
    @Published private(set) var hasPending = false
    @Published var importing = false
    @Published var enteringPin = false
    @Published var pin = ""
    @Published var exporting = false
    @Published private(set) var document: EnrollmentDocument?
    @Published private(set) var exportName = ""

    private let profile: WalletProfile?
    private var selected: Input?
    private var offerURL: URL?
    var ready: Bool { !busy && identity != nil }
    var canOpen: Bool { !busy && profile != nil }
    var canRedeem: Bool { ready && !hasPending }

    init() {
        do {
            let profile = try WalletProfile()
            self.profile = profile
            self.deployment = profile.deployment.bytes
            self.statusMaxAgeMs = profile.statusMaxAgeMs
        } catch {
            profile = nil
            status = "The approved Site profile could not be loaded. Contact your Site operator."
        }
    }

    func loadIdentity(create: Bool) {
        guard let profile, canOpen else { return }
        identity = nil
        hasCredential = false
        run(failure: "The identity or its history could not be opened. Ask your Site operator about recovery.", work: {
            let store = EnrollmentIdentityStore(deployment: profile.deployment)
            let signer = try create ? store.create(prepareEnrollment: profile.initializeHistories) : store.open()
            let wallet = try profile.open()
            let savedCredentialMatches = profile.credentialMatches(wallet: wallet, signer: signer)
            return (signer.thumbprint().hexString, savedCredentialMatches, profile.hasPending)
        }) { value in
            self.identity = value.0
            self.hasCredential = value.1 == true
            self.hasPending = value.2
            if self.hasPending {
                self.status = "A credential is ready for verification against the current Site status and log."
            } else if self.hasCredential {
                self.status = "Saved credential opened offline. Recheck membership before verifying a new or changed contact."
            } else if value.1 == false {
                self.status = "The saved credential could not be verified for this device. Ask your witness for a fresh offer."
            } else {
                self.status = "Compare the full identity with your witness before redeeming an offer."
            }
        }
    }

    func select(_ input: Input) {
        guard ready else { return }
        selected = input
        importing = true
    }

    func receive(_ result: Result<URL, Error>) {
        defer { selected = nil }
        guard let selected, case let .success(url) = result else { return }
        switch selected {
        case .offer:
            offerURL = url
            enteringPin = true
        case .nebula:
            authorizeNebula(url)
        }
    }

    func cancelOffer() {
        pin = ""
        offerURL = nil
    }

    func redeem() {
        guard let profile, let identity, let url = offerURL, canRedeem else { return }
        let suppliedPin = pin.isEmpty ? nil : pin
        cancelOffer()
        guard (suppliedPin?.utf8.count ?? 0) <= 64 else {
            status = "The offer PIN exceeds the permitted length."
            return
        }
        run(failure: "The offer could not be redeemed. Check with your witness before using a new offer.", work: {
            var offer = try Self.readSelected(url, limit: 8192)
            defer { offer.resetBytes(in: offer.startIndex..<offer.endIndex) }
            let signer = try EnrollmentIdentityStore(deployment: profile.deployment).open()
            guard signer.thumbprint().hexString == identity else { throw WalletProfile.Failure.invalidIdentifier }
            try profile.redeem(signer: signer, offer: offer, pin: suppliedPin)
        }) { _ in
            self.hasPending = true
            self.status = "The offer was redeemed. Verify the credential against current Site status and log."
        }
    }

    func verify() {
        guard let profile, let identity, ready, hasPending else { return }
        run(failure: "Verification did not finish. Check your Site connection and retry or ask your witness for help.", work: {
            let signer = try EnrollmentIdentityStore(deployment: profile.deployment).open()
            guard signer.thumbprint().hexString == identity else { throw WalletProfile.Failure.invalidIdentifier }
            try profile.verifyPending(signer: signer)
        }) { _ in
            self.hasPending = false
            self.hasCredential = true
            self.status = "Credential verified. Save it and authorize the original Mobile Nebula public key."
        }
    }

    func discard() {
        guard let profile, ready else { return }
        run(failure: "The pending credential could not be discarded.", work: {
            try profile.discardPending()
        }) { _ in
            self.hasPending = false
            self.status = "Pending credential discarded."
        }
    }

    func recheckMembership() {
        guard let profile, let identity, ready, hasCredential, !hasPending else { return }
        run(failure: "Membership could not be confirmed. Stop the comparison and check with your witness.", work: {
            let signer = try EnrollmentIdentityStore(deployment: profile.deployment).open()
            guard signer.thumbprint().hexString == identity else { throw WalletProfile.Failure.invalidIdentifier }
            try profile.recheckMembership(signer: signer)
        }) { _ in
            self.status = "This device passed the membership check. Compare the current SimpleX security codes on both witnessed devices. " +
                "Both people must confirm in SimpleX. Repeat after a key or device change."
        }
    }

    func exportCredential() {
        guard let profile, let identity, ready, hasCredential else { return }
        run(failure: "The saved credential could not be verified or exported. Ask your witness for help.", work: {
            let signer = try EnrollmentIdentityStore(deployment: profile.deployment).open()
            guard signer.thumbprint().hexString == identity else { throw WalletProfile.Failure.invalidIdentifier }
            return try profile.readVerified(signer: signer)
        }) { data in
            self.export(data, name: "member-credential.cbor")
        }
    }

    func approveDevice(_ action: EnrollmentDeviceApproval, thumbprint: String, slot: String) {
        guard let profile, let identity, ready, hasCredential else { return }
        guard thumbprint.utf8.count == 64,
              thumbprint.utf8.allSatisfy({ (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }),
              slot.utf8.count <= 10, slot.utf8.allSatisfy({ (48...57).contains($0) }),
              let index = UInt32(slot) else {
            status = "Enter the full 64-character thumbprint and the unused status slot."
            return
        }
        let hex = Array(thumbprint.utf8)
        let device = Data(stride(from: 0, to: hex.count, by: 2).compactMap {
            UInt8(String(decoding: hex[$0...($0 + 1)], as: UTF8.self), radix: 16)
        })
        run(failure: "Could not sign the approval. Check the device and status slot with your witness.", work: {
            let signer = try EnrollmentIdentityStore(deployment: profile.deployment).open()
            guard signer.thumbprint().hexString == identity else { throw WalletProfile.Failure.invalidIdentifier }
            return try profile.approveDevice(action: action, signer: signer, device: device, slot: index)
        }) { data in
            self.export(data, name: action == .rotate ? "device-rotation-approval.cbor" : "device-addition-approval.cbor")
        }
    }

    private func authorizeNebula(_ url: URL) {
        guard let profile, let identity, ready, hasCredential else { return }
        let deployment = self.deployment
        run(failure: "Could not authorize the selected file. Export the original Mobile Nebula public key.", work: {
            let signer = try EnrollmentIdentityStore(deployment: profile.deployment).open()
            guard signer.thumbprint().hexString == identity else { throw WalletProfile.Failure.invalidIdentifier }
            _ = try profile.readVerified(signer: signer)
            return try signer.authorizeNebulaHost(deployment: deployment, publicPem: Self.readSelected(url, limit: 512))
        }) { data in
            self.export(data, name: "nebula-host-authorization.cbor")
        }
    }

    private func export(_ data: Data, name: String) {
        document = EnrollmentDocument(data: data)
        exportName = name
        exporting = true
    }

    func finishExport(_ result: Result<URL, Error>) {
        document = nil
        switch result {
        case .success:
            status = "File saved. Give it to your witness through the approved private channel."
        case .failure:
            status = "The file was not saved. Try the export again."
        }
    }

    private func run<Value: Sendable>(
        failure: String,
        work: @escaping @Sendable () throws -> Value,
        apply: @escaping (Value) -> Void
    ) {
        busy = true
        status = "Working…"
        Task {
            let outcome = await Task.detached(priority: .userInitiated) { Result(catching: work) }.value
            busy = false
            switch outcome {
            case .success(let value): apply(value)
            case .failure(let error as EnrollmentWalletError) where error == .Revoked:
                status = "The Site revoked this device credential. Stop and contact your witness."
            case .failure: status = failure
            }
        }
    }

    nonisolated private static func readSelected(_ url: URL, limit: Int) throws -> Data {
        let access = url.startAccessingSecurityScopedResource()
        defer { if access { url.stopAccessingSecurityScopedResource() } }
        return try WalletCredentialFiles.read(url, limit: limit)
    }


}

private struct EnrollmentDocument: FileDocument {
    let data: Data
    static var readableContentTypes: [UTType] { [.data] }

    init(data: Data) { self.data = data }
    init(configuration: ReadConfiguration) throws {
        guard let data = configuration.file.regularFileContents else { throw CocoaError(.fileReadCorruptFile) }
        self.data = data
    }
    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper { FileWrapper(regularFileWithContents: data) }
}
