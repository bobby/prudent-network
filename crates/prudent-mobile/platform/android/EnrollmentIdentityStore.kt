package org.prudent.mobile

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.DataInputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import uniffi.prudent_mobile.EnrollmentSigner

/** Deployment from the signed app bundle. Storage names use its complete identifier. */
internal class EnrollmentDeployment(bytes: ByteArray) {
    private val identifier = bytes.copyOf().also {
        require(it.size == 32 && it.any { byte -> byte != 0.toByte() })
    }
    val hex: String = identifier.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    val walletDirectoryName: String = "wallet-$hex"

    fun bytes(): ByteArray = identifier.copyOf()
}

/** Device-local Prudent enrollment seed for Android API 26 and later. */
internal class EnrollmentIdentityStore(context: Context, deployment: EnrollmentDeployment) {
    private val app = context.applicationContext
    private val directory = app.noBackupFilesDir
    private val enrollment = File(directory, "prudent-member-v2-${deployment.hex}")
    private val lockFile = File(directory, "prudent-member-lock-${deployment.hex}")
    private val keyAlias = "org.prudent.mobile.enrollment.v2.${deployment.hex}"
    private val aad = "prudent-android-member-seed-v2\u0000".encodeToByteArray() + deployment.bytes()

    init {
        require(!app.isDeviceProtectedStorage) { "Use credential-protected application storage" }
    }

    /** Create a fresh identity as an explicit enrollment operation. */
    fun create(prepareEnrollment: () -> Unit = {}): EnrollmentSigner = withIdentityLock {
        val keystore = openKeystore()
        check(!enrollment.exists() && !keystore.containsAlias(keyAlias)) {
            "Prudent identity already exists or needs recovery"
        }
        prepareEnrollment()
        val seed = ByteArray(SEED_SIZE)
        try {
            SecureRandom().nextBytes(seed)
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            generator.init(
                KeyGenParameterSpec.Builder(
                    keyAlias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build(),
            )
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, generator.generateKey())
            cipher.updateAAD(aad)
            val ciphertext = cipher.doFinal(seed)
            val iv = cipher.iv
            check(iv.size == IV_SIZE && ciphertext.size == CIPHERTEXT_SIZE) {
                "Unexpected enrollment encryption format"
            }
            val staged = Files.createTempFile(directory.toPath(), "prudent-member-", ".tmp")
            try {
                FileOutputStream(staged.toFile()).use { output ->
                    output.write(VERSION)
                    output.write(iv)
                    output.write(ciphertext)
                    output.fd.sync()
                }
                Files.move(staged, enrollment.toPath(), StandardCopyOption.ATOMIC_MOVE)
            } finally {
                Files.deleteIfExists(staged)
            }
            EnrollmentSigner(seed)
        } finally {
            seed.fill(0)
        }
    }

    /** Open an existing identity. Missing or damaged state requires recovery. */
    fun open(): EnrollmentSigner = withIdentityLock {
        val key = openKeystore().getKey(keyAlias, null) as? SecretKey
            ?: throw IOException("Prudent identity key is unavailable")
        val iv = ByteArray(IV_SIZE)
        val ciphertext = ByteArray(CIPHERTEXT_SIZE)
        DataInputStream(enrollment.inputStream()).use { input ->
            if (input.readUnsignedByte() != VERSION) {
                throw IOException("Unsupported Prudent identity record")
            }
            input.readFully(iv)
            input.readFully(ciphertext)
            if (input.read() != -1) {
                throw IOException("Unexpected trailing Prudent identity data")
            }
        }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(aad)
        val seed = cipher.doFinal(ciphertext)
        try {
            EnrollmentSigner(seed)
        } finally {
            seed.fill(0)
        }
    }

    private fun openKeystore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun <T> withIdentityLock(operation: () -> T): T = synchronized(processLock) {
        RandomAccessFile(lockFile, "rw").use { file ->
            file.channel.lock().use { operation() }
        }
    }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val VERSION = 2
        const val SEED_SIZE = 32
        const val IV_SIZE = 12
        const val TAG_BITS = 128
        const val CIPHERTEXT_SIZE = SEED_SIZE + TAG_BITS / 8
        val processLock = Any()
    }
}
