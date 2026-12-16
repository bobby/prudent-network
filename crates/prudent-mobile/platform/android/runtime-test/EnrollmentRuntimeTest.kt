package org.prudent.mobile.runtimetest

import android.app.Activity
import android.app.Instrumentation
import android.os.Bundle
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest
import org.prudent.mobile.EnrollmentDeployment
import org.prudent.mobile.EnrollmentIdentityStore
import org.prudent.mobile.witness.DeviceApprovalFields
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
            val deployment = EnrollmentDeployment(ByteArray(32) { 0x31 })
            val otherDeployment = EnrollmentDeployment(deployment.bytes().also { it[31] = 0x32 })
            val store = EnrollmentIdentityStore(targetContext, deployment)
            val otherStore = EnrollmentIdentityStore(targetContext, otherDeployment)
            val walletDirectory = File(targetContext.noBackupFilesDir, deployment.walletDirectoryName).toPath()
            val otherDirectory = File(targetContext.noBackupFilesDir, otherDeployment.walletDirectoryName).toPath()
            val credentials = WalletCredentialFiles(walletDirectory)
            val otherCredentials = WalletCredentialFiles(otherDirectory)
            val pending = byteArrayOf(0x21, 0x31)
            val verified = byteArrayOf(0x41, 0x51)
            val otherVerified = byteArrayOf(0x61, 0x71)
            fun checkIdentity(identity: EnrollmentIdentityStore, argument: String) {
                val expected = arguments.getString(argument).orEmpty()
                check(expected.matches(Regex("[0-9a-f]{64}"))) { "Invalid expected test identifier" }
                check(identity.open().use(::exerciseSigner) == expected) { "Restart changed the device identity" }
            }
            when (arguments.getString("phase")) {
                "create" -> {
                    checkApprovalFields()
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
                    expectFailure<IOException> { otherStore.open().close() }
                    check(!Files.exists(otherDirectory))
                    val otherIdentifier = otherStore.create().use(::exerciseSigner)
                    check(otherIdentifier != identifier)
                    Files.createDirectory(otherDirectory)
                    otherCredentials.savePending(otherVerified)
                    otherCredentials.publishVerified(otherVerified)
                    check(credentials.readPending().contentEquals(pending) && !credentials.hasVerified())
                    report.putString("thumbprint", identifier)
                    report.putString("otherThumbprint", otherIdentifier)
                }
                "reopen" -> {
                    checkIdentity(store, "thumbprint")
                    checkIdentity(otherStore, "otherThumbprint")
                    check(otherCredentials.readVerified().contentEquals(otherVerified) && !otherCredentials.hasPending())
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
                    checkIdentity(store, "thumbprint")
                    val state = File(targetContext.noBackupFilesDir, "prudent-member-v2-${deployment.hex}")
                    state.appendBytes(byteArrayOf(0))
                    val damaged = state.readBytes()
                    expectFailure<IOException> { store.open().close() }
                    expectFailure<IllegalStateException> { store.create().close() }
                    check(state.readBytes().contentEquals(damaged)) {
                        "Damaged state was overwritten"
                    }
                    checkIdentity(otherStore, "otherThumbprint")
                    check(otherCredentials.readVerified().contentEquals(otherVerified))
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

    private fun checkApprovalFields() {
        // Exercise EditText filters as well as the parser. Propagate failures
        // to the instrumentation report instead of crashing the main looper.
        var result: Result<Unit>? = null
        runOnMainSync {
            result = runCatching {
                val fields = DeviceApprovalFields(targetContext)
                val hex = "aB".repeat(31) + "01"
                fields.device.setText(hex)
                fields.slot.setText("42")
                val (key, index) = checkNotNull(fields.read())
                check(key.contentEquals(ByteArray(32) { if (it == 31) 1 else 0xab.toByte() }) && index == 42u)
                fields.device.text.append("0".repeat(64))
                check(fields.read() == null)
                fields.device.setText(hex + "0😀")
                check(fields.read() == null)
                fields.device.setText(hex)
                for (badSlot in listOf("00000000421", "4x2", "4294967296", "+42", "")) {
                    fields.slot.setText(badSlot)
                    check(fields.read() == null)
                }
                fields.slot.setText("4294967295")
                check(fields.read()?.second == UInt.MAX_VALUE)
            }
        }
        checkNotNull(result).getOrThrow()
    }

    private fun exerciseSigner(signer: EnrollmentSigner): String {
        val public = signer.publicKeys()
        check(public.ed25519.size == 32 && public.mldsa.size == 1312)
        check(public.x25519.size == 32 && public.mlkem.size == 1184)
        val thumbprint = signer.thumbprint()
        check(thumbprint.size == 32)

        val issuer = "did:web:test-issuer.example"
        val audience = ByteArray(32) { 0x31 }
        val issuerBase = MessageDigest.getInstance("SHA-256").digest("https://test-issuer.example/enroll/".encodeToByteArray())
        val proof = signer.credentialProof(issuer, "synthetic-challenge", audience, issuerBase)
        check(proof.isNotEmpty())
        check(!proof.contentEquals(signer.credentialProof(issuer, "other-challenge", audience, issuerBase)))
        check(!proof.contentEquals(signer.credentialProof(issuer, "synthetic-challenge", ByteArray(32) { 0x33 }, issuerBase)))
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
