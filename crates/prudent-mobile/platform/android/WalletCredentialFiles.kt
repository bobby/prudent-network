package org.prudent.mobile.witness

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

/** Store wallet responses privately. The caller serializes enrollment operations. */
internal class WalletCredentialFiles(private val directory: Path) {
    private val verified = directory.resolve("member-credential.cbor")
    private val pending = directory.resolve("pending-enrollment.cbor")

    fun hasPending(): Boolean = !Files.notExists(pending, LinkOption.NOFOLLOW_LINKS)

    fun savePending(bytes: ByteArray) {
        check(!hasPending())
        write(pending, bytes)
    }

    fun readPending(): ByteArray = read(pending)

    fun readVerified(): ByteArray = read(verified)

    fun hasVerified(): Boolean = Files.isRegularFile(verified)

    fun publishVerified(bytes: ByteArray) {
        write(verified, bytes)
        discardPending()
    }

    fun discardPending() {
        if (Files.deleteIfExists(pending)) syncDirectory(directory.toFile())
    }

    private fun read(path: Path): ByteArray = Files.newInputStream(path).use {
        it.readBounded(MAX_CREDENTIAL_BYTES).also { bytes -> require(bytes.isNotEmpty()) }
    }

    private fun write(destination: Path, bytes: ByteArray) {
        require(bytes.size in 1..MAX_CREDENTIAL_BYTES)
        val staged = Files.createTempFile(
            directory, "enrollment-", ".tmp",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")),
        )
        try {
            FileOutputStream(staged.toFile()).use { output ->
                output.write(bytes)
                output.fd.sync()
            }
            Files.move(staged, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            syncDirectory(directory.toFile())
        } finally {
            Files.deleteIfExists(staged)
        }
    }

    private companion object {
        const val MAX_CREDENTIAL_BYTES = 16 * 1024
    }
}

internal fun syncDirectory(path: File) {
    val descriptor = Os.open(path.absolutePath, OsConstants.O_RDONLY, 0)
    try {
        Os.fsync(descriptor)
    } finally {
        Os.close(descriptor)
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
