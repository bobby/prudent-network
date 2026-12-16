package org.prudent.mobile.witness

import android.content.Context
import java.io.FileOutputStream
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import org.json.JSONObject
import org.prudent.mobile.EnrollmentDeployment
import uniffi.prudent_mobile.EnrollmentDeviceApproval
import uniffi.prudent_mobile.EnrollmentPublicKeys
import uniffi.prudent_mobile.EnrollmentSigner
import uniffi.prudent_mobile.EnrollmentSite
import uniffi.prudent_mobile.EnrollmentWallet

/** Site pins and initial histories included in the operator-signed APK. */
internal class WalletProfile(context: Context) {
    private val assets = context.applicationContext.assets
    private val directory = context.noBackupFilesDir.toPath()
    val deployment = assets.open("deployment-id").use { EnrollmentDeployment(it.readBounded(32)) }
    private val metadata = JSONObject(asset("site.json", 8192).decodeToString(throwOnInvalidSequence = true))
    val statusMaxAgeMs = (metadata.get("status_max_age_ms") as Int).also { require(it in 1..86_400_000) }
    private val state = directory.resolve(deployment.walletDirectoryName)
    private val credentials = WalletCredentialFiles(state)

    fun prepareFirstEnrollment() {
        if (Files.exists(state)) {
            open().close()
            return
        }
        val staged = Files.createTempDirectory(directory, "prudent-wallet-")
        try {
            for (name in listOf("status-history.sqlite", "checkpoint.sqlite")) {
                val output = Files.createFile(
                    staged.resolve(name),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")),
                ).toFile()
                assets.open("wallet/$name").use { input ->
                    FileOutputStream(output).use { stream ->
                        var remaining = MAX_HISTORY_BYTES
                        val buffer = ByteArray(8192)
                        while (true) {
                            val read = input.read(buffer)
                            if (read == -1) break
                            if (read <= 0 || read > remaining) throw IOException("Invalid history size")
                            stream.write(buffer, 0, read)
                            remaining -= read
                        }
                        stream.fd.sync()
                    }
                }
            }
            EnrollmentWallet.open(site(), staged.toString()).close()
            syncDirectory(staged.toFile())
            Files.move(staged, state, StandardCopyOption.ATOMIC_MOVE)
            syncDirectory(directory.toFile())
        } finally {
            staged.toFile().deleteRecursively()
        }
    }

    fun open(): EnrollmentWallet = EnrollmentWallet.open(site(), state.toString())

    fun hasPending(): Boolean = credentials.hasPending()

    fun redeem(signer: EnrollmentSigner, offer: ByteArray, pin: String?) = synchronized(enrollmentLock) {
        check(!hasPending())
        open().use { wallet ->
            wallet.redeemOffer(signer, offer, pin).use { response ->
                credentials.savePending(response.retryBytes())
            }
        }
    }

    fun verifyPending(signer: EnrollmentSigner) = synchronized(enrollmentLock) {
        open().use { wallet ->
            val bytes = credentials.readPending()
            wallet.restorePending(signer, bytes).use { response ->
                credentials.publishVerified(wallet.verifyPending(response))
            }
        }
    }

    fun discardPending() = synchronized(enrollmentLock) { credentials.discardPending() }

    fun recheckMembership(signer: EnrollmentSigner) = synchronized(enrollmentLock) {
        check(!credentials.hasPending())
        open().use { wallet -> wallet.recheckMembership(signer, credentials.readVerified()) }
    }

    fun readCredential(signer: EnrollmentSigner): ByteArray = open().use { wallet ->
        checkedCredential(wallet, signer)
    }

    fun approveDevice(action: EnrollmentDeviceApproval, signer: EnrollmentSigner, device: ByteArray, slot: UInt): ByteArray =
        open().use { wallet -> wallet.approveDevice(action, signer, credentials.readVerified(), device, slot) }

    fun credentialMatches(wallet: EnrollmentWallet, signer: EnrollmentSigner): Boolean? {
        if (!credentials.hasVerified()) return null
        return runCatching { checkedCredential(wallet, signer) }.isSuccess
    }

    private fun checkedCredential(wallet: EnrollmentWallet, signer: EnrollmentSigner): ByteArray {
        val bytes = credentials.readVerified()
        wallet.checkSavedCredential(signer, bytes)
        return bytes
    }

    private fun site(): EnrollmentSite {
        val historyId = metadata.getString("status_history_id")
        require(historyId.matches(Regex("[0-9a-f]{64}")))
        return EnrollmentSite(
            issuerDid = metadata.getString("issuer_did"),
            issuerUrl = metadata.getString("issuer_url"),
            deploymentId = deployment.bytes(),
            issuerTlsRootDer = asset("issuer-tls-root.der", MAX_ROOT_BYTES),
            rootKeys = EnrollmentPublicKeys(
                ed25519 = exactAsset("site-ed25519.pub", 32),
                mldsa = exactAsset("site-mldsa.pub", 1312),
                x25519 = exactAsset("site-x25519.pub", 32),
                mlkem = exactAsset("site-mlkem.pub", 1184),
            ),
            requiredCapability = metadata.getString("required_capability"),
            statusCatalogue = asset("status-catalogue.cbor", 8 * 1024 * 1024),
            statusTlsRootDer = asset("status-tls-root.der", MAX_ROOT_BYTES),
            statusHistoryId = ByteArray(32) { index -> historyId.substring(index * 2, index * 2 + 2).toInt(16).toByte() },
            statusMaxAgeMs = statusMaxAgeMs.toULong(),
            logOrigin = metadata.getString("log_origin"),
            logVerifierKey = metadata.getString("log_verifier_key"),
            logTilesUrl = metadata.getString("log_tiles_url"),
            logTlsRootDer = asset("log-tls-root.der", MAX_ROOT_BYTES),
        )
    }

    private fun asset(name: String, cap: Int): ByteArray = assets.open("wallet/$name").use { it.readBounded(cap) }

    private fun exactAsset(name: String, size: Int): ByteArray = asset(name, size).also { check(it.size == size) }

    private companion object {
        val enrollmentLock = Any()
        const val MAX_ROOT_BYTES = 16 * 1024
        const val MAX_HISTORY_BYTES = 64 * 1024 * 1024
    }
}
