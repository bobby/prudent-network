package org.prudent.mobile.witness

import android.content.Context
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import org.json.JSONObject
import uniffi.prudent_mobile.EnrollmentPublicKeys
import uniffi.prudent_mobile.EnrollmentSigner
import uniffi.prudent_mobile.EnrollmentSite
import uniffi.prudent_mobile.EnrollmentWallet

/** Site pins and initial histories included in the operator-signed APK. */
internal class WalletProfile(context: Context) {
    private val assets = context.applicationContext.assets
    private val directory = context.noBackupFilesDir.toPath()
    private val state = directory.resolve("wallet")
    private val credential = state.resolve("member-credential.cbor")
    private val pending = state.resolve("pending-enrollment.cbor")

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

    fun hasPending(): Boolean = !Files.notExists(pending, LinkOption.NOFOLLOW_LINKS)

    fun redeem(signer: EnrollmentSigner, offer: ByteArray, pin: String?) = synchronized(enrollmentLock) {
        check(!hasPending())
        open().use { wallet ->
            wallet.redeemOffer(signer, offer, pin).use { response ->
                writeCredential(pending, response.retryBytes())
            }
        }
    }

    fun verifyPending(signer: EnrollmentSigner) = synchronized(enrollmentLock) {
        open().use { wallet ->
            val bytes = Files.newInputStream(pending).use { it.readBounded(MAX_CREDENTIAL_BYTES) }
            wallet.restorePending(signer, bytes).use { response ->
                writeCredential(credential, wallet.verifyPending(response))
            }
        }
        removePending()
    }

    fun discardPending() = synchronized(enrollmentLock) { removePending() }

    private fun removePending() {
        if (Files.deleteIfExists(pending)) syncDirectory(state.toFile())
    }

    private fun writeCredential(destination: Path, bytes: ByteArray) {
        require(bytes.size in 1..MAX_CREDENTIAL_BYTES)
        val staged = Files.createTempFile(
            state, "enrollment-", ".tmp",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")),
        )
        try {
            FileOutputStream(staged.toFile()).use { output ->
                output.write(bytes)
                output.fd.sync()
            }
            Files.move(staged, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            syncDirectory(state.toFile())
        } finally {
            Files.deleteIfExists(staged)
        }
    }

    fun readCredential(): ByteArray = Files.newInputStream(credential).use { it.readBounded(MAX_CREDENTIAL_BYTES) }

    fun hasCredential(): Boolean = Files.isRegularFile(credential)

    private fun site(): EnrollmentSite {
        val metadata = JSONObject(asset("site.json", 8192).decodeToString(throwOnInvalidSequence = true))
        val historyId = metadata.getString("status_history_id")
        require(historyId.matches(Regex("[0-9a-f]{64}")))
        return EnrollmentSite(
            issuerDid = metadata.getString("issuer_did"),
            issuerUrl = metadata.getString("issuer_url"),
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
            logOrigin = metadata.getString("log_origin"),
            logVerifierKey = metadata.getString("log_verifier_key"),
            logTilesUrl = metadata.getString("log_tiles_url"),
            logTlsRootDer = asset("log-tls-root.der", MAX_ROOT_BYTES),
        )
    }

    private fun asset(name: String, cap: Int): ByteArray = assets.open("wallet/$name").use { it.readBounded(cap) }

    private fun exactAsset(name: String, size: Int): ByteArray = asset(name, size).also { check(it.size == size) }

    private fun syncDirectory(path: File) {
        val descriptor = Os.open(path.absolutePath, OsConstants.O_RDONLY, 0)
        try {
            Os.fsync(descriptor)
        } finally {
            Os.close(descriptor)
        }
    }

    private companion object {
        val enrollmentLock = Any()
        const val MAX_ROOT_BYTES = 16 * 1024
        const val MAX_HISTORY_BYTES = 64 * 1024 * 1024
        const val MAX_CREDENTIAL_BYTES = 16 * 1024
    }
}

internal fun InputStream.readBounded(limit: Int): ByteArray {
    val bytes = ByteArray(limit + 1)
    var count = 0
    while (count < bytes.size) {
        val read = read(bytes, count, bytes.size - count)
        if (read == -1) return bytes.copyOf(count)
        if (read == 0) throw IOException("Could not read selected file")
        count += read
    }
    throw IOException("Selected file is too large")
}
