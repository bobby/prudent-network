package org.prudent.mobile.runtimetest

import android.app.Activity
import android.app.Instrumentation
import android.os.Bundle
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import org.prudent.mobile.EnrollmentIdentityStore
import org.prudent.mobile.witness.WalletCredentialFiles
import uniffi.prudent_mobile.EnrollmentSigner

/** Local synthetic checks in a dedicated app package with no network permission. */
class EnrollmentRuntimeTest : Instrumentation() {
    private var arguments = Bundle()

    override fun onCreate(arguments: Bundle?) {
        arguments?.let { this.arguments = it }
        start()
    }

    override fun onStart() {
        val report = Bundle()
        try {
            val store = EnrollmentIdentityStore(targetContext)
            val walletDirectory = File(targetContext.noBackupFilesDir, "synthetic-wallet").toPath()
            val credentials = WalletCredentialFiles(walletDirectory)
            val pending = byteArrayOf(0x21, 0x31)
            val verified = byteArrayOf(0x41, 0x51)
            when (arguments.getString("phase")) {
                "create" -> {
                    expectFailure<IOException> { store.open().close() }
                    val identifier = store.create().use(::exerciseSigner)
                    expectFailure<IllegalStateException> { store.create().close() }
                    check(store.open().use(::exerciseSigner) == identifier) {
                        "Duplicate creation changed the device identity"
                    }
                    Files.createDirectory(walletDirectory)
                    credentials.savePending(pending)
                    expectFailure<IllegalStateException> { credentials.savePending(verified) }
                    check(!credentials.hasVerified())
                    report.putString("thumbprint", identifier)
                }
                "reopen" -> {
                    val expected = arguments.getString("thumbprint").orEmpty()
                    check(expected.matches(Regex("[0-9a-f]{64}"))) { "Invalid expected test identifier" }
                    check(store.open().use(::exerciseSigner) == expected) {
                        "Restart changed the device identity"
                    }
                    check(credentials.readPending().contentEquals(pending))
                    check(Files.getPosixFilePermissions(walletDirectory.resolve("pending-enrollment.cbor")) ==
                        PosixFilePermissions.fromString("rw-------"))
                    expectFailure<IllegalArgumentException> { credentials.publishVerified(ByteArray(16 * 1024 + 1)) }
                    check(credentials.readPending().contentEquals(pending) && !credentials.hasVerified())
                    credentials.publishVerified(verified)
                    check(!credentials.hasPending())
                }
                "corrupt" -> {
                    check(credentials.readVerified().contentEquals(verified) && !credentials.hasPending())
                    credentials.savePending(pending)
                    credentials.discardPending()
                    check(!credentials.hasPending() && credentials.readVerified().contentEquals(verified))
                    store.open().close()
                    val state = File(targetContext.noBackupFilesDir, "prudent-member-v1")
                    state.appendBytes(byteArrayOf(0))
                    val damaged = state.readBytes()
                    expectFailure<IOException> { store.open().close() }
                    expectFailure<IllegalStateException> { store.create().close() }
                    check(state.readBytes().contentEquals(damaged)) {
                        "Damaged state was overwritten"
                    }
                }
                else -> error("Expected create, reopen, or corrupt phase")
            }
            report.putString("result", "pass")
            finish(Activity.RESULT_OK, report)
        } catch (failure: Exception) {
            report.putString("failure", failure.javaClass.simpleName)
            report.putString("result", "fail")
            finish(Activity.RESULT_CANCELED, report)
        }
    }

    private fun exerciseSigner(signer: EnrollmentSigner): String {
        val public = signer.publicKeys()
        check(public.ed25519.size == 32 && public.mldsa.size == 1312)
        check(public.x25519.size == 32 && public.mlkem.size == 1184)
        val thumbprint = signer.thumbprint()
        check(thumbprint.size == 32)

        val proof = signer.credentialProof("did:web:test-issuer.example", "synthetic-challenge")
        check(proof.isNotEmpty())
        check(!proof.contentEquals(signer.credentialProof("did:web:test-issuer.example", "other-challenge")))
        val pem = (
            "-----BEGIN NEBULA X25519 PUBLIC KEY-----\n" +
                "MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjI=\n" +
                "-----END NEBULA X25519 PUBLIC KEY-----\n"
            ).encodeToByteArray()
        val authorization = signer.authorizeNebulaHost(ByteArray(32) { 0x31 }, pem)
        check(authorization.isNotEmpty())
        check(!authorization.contentEquals(signer.authorizeNebulaHost(ByteArray(32) { 0x33 }, pem)))
        return thumbprint.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    }

    private inline fun <reified T : Exception> expectFailure(block: () -> Unit) {
        try {
            block()
        } catch (failure: Exception) {
            if (failure is T) return
            throw failure
        }
        error("Expected failure did not occur")
    }
}
