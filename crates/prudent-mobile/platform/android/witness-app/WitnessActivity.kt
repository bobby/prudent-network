package org.prudent.mobile.witness

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.IOException
import java.io.InputStream
import org.prudent.mobile.EnrollmentIdentityStore

/** An in-person identity witness and Nebula public-key authorization. */
class WitnessActivity : Activity() {
    private lateinit var deployment: ByteArray
    private lateinit var store: EnrollmentIdentityStore
    private lateinit var status: TextView
    private lateinit var identity: TextView
    private lateinit var openIdentity: Button
    private lateinit var createIdentity: Button
    private lateinit var importKey: Button
    private var thumbprint: String? = null
    private var pendingAuthorization: ByteArray? = null

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        val content = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val padding = (20 * resources.displayMetrics.density).toInt()
            setPadding(padding, padding, padding, padding)
        }
        setContentView(ScrollView(this).apply { addView(content) })
        content.addView(TextView(this).apply {
            text = "Prudent Enrollment"
            textSize = 24f
        })
        status = TextView(this).apply { accessibilityLiveRegion = android.view.View.ACCESSIBILITY_LIVE_REGION_POLITE }
        try {
            deployment = assets.open("deployment-id").use { it.readBounded(DEPLOYMENT_BYTES) }
            check(deployment.size == DEPLOYMENT_BYTES)
            store = EnrollmentIdentityStore(this)
        } catch (_: Exception) {
            status.text = "The approved deployment configuration could not be loaded. Contact your Site operator."
            content.addView(status)
            return
        }
        content.addView(TextView(this).apply {
            text = "Approved deployment\n${deployment.hex()}"
            setTextIsSelectable(true)
        })
        identity = TextView(this).apply { setTextIsSelectable(true) }
        content.addView(identity)
        openIdentity = content.button("Open existing identity") { loadIdentity(create = false) }
        createIdentity = content.button("Create identity with witness") {
            AlertDialog.Builder(this)
                .setTitle("Create a device identity?")
                .setMessage("Ask your witness to verify this device and compare the full identity displayed after creation.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Create identity") { _, _ -> loadIdentity(create = true) }
                .show()
        }
        importKey = content.button("Authorize Mobile Nebula public key") {
            launchPicker(Intent.ACTION_OPEN_DOCUMENT, PICK_KEY)
        }
        importKey.isEnabled = false
        status.text = "Open your existing identity or create one with your witness present."
        content.addView(status)
    }

    private fun loadIdentity(create: Boolean) {
        thumbprint = null
        identity.text = ""
        runOperation("The identity could not be opened or created. Ask the Site operator about recovery.", {
            val signer = if (create) store.create() else store.open()
            signer.use { it.thumbprint().hex() }
        }) { value ->
            thumbprint = value
            identity.text = "Device identity to compare in person\n$value"
            status.text = "Save the public key from Mobile Nebula, then select that file to authorize it for this deployment."
        }
    }

    @Suppress("DEPRECATION")
    private fun launchPicker(action: String, request: Int) {
        val picker = Intent(action).addCategory(Intent.CATEGORY_OPENABLE)
            .setType(if (request == PICK_KEY) "*/*" else "application/octet-stream")
        if (request == SAVE_AUTHORIZATION) picker.putExtra(Intent.EXTRA_TITLE, "nebula-host-authorization.cbor")
        try {
            startActivityForResult(picker, request)
        } catch (_: android.content.ActivityNotFoundException) {
            pendingAuthorization = null
            status.text = "The system file picker is unavailable."
        }
    }

    @Suppress("OVERRIDE_DEPRECATION")
    override fun onActivityResult(request: Int, result: Int, data: Intent?) {
        super.onActivityResult(request, result, data)
        val uri = data?.data
        when (request) {
            PICK_KEY -> if (result == RESULT_OK && uri != null) authorize(uri)
            SAVE_AUTHORIZATION -> {
                val authorization = pendingAuthorization
                pendingAuthorization = null
                if (result == RESULT_OK && uri != null && authorization != null) {
                    runOperation("Could not save the authorization. Select the public key to try again.", {
                        val output = contentResolver.openOutputStream(uri, "wt")
                            ?: throw IOException("Could not open selected output")
                        output.use { it.write(authorization) }
                    }) {
                        status.text = "Authorization saved. Give this file to your witness through the approved private channel."
                    }
                } else {
                    status.text = "The authorization was not saved. Select the public key to try again."
                }
            }
        }
    }

    private fun authorize(uri: Uri) {
        val expected = thumbprint ?: return
        runOperation("Could not authorize the selected file. Export the original Mobile Nebula public key or ask your Site operator for help.", {
            val pem = contentResolver.openInputStream(uri)?.use { it.readBounded(MAX_IMPORT_BYTES) }
                ?: throw IOException("Could not open selected file")
            store.open().use { signer ->
                check(signer.thumbprint().hex() == expected)
                signer.authorizeNebulaHost(deployment, pem)
            }
        }) { authorization ->
            pendingAuthorization = authorization
            launchPicker(Intent.ACTION_CREATE_DOCUMENT, SAVE_AUTHORIZATION)
        }
    }

    private fun <T> runOperation(failure: String, operation: () -> T, success: (T) -> Unit) {
        openIdentity.isEnabled = false
        createIdentity.isEnabled = false
        importKey.isEnabled = false
        Thread {
            val outcome = runCatching(operation)
            runOnUiThread {
                if (isDestroyed || isFinishing) return@runOnUiThread
                openIdentity.isEnabled = true
                createIdentity.isEnabled = true
                outcome.fold(success) { status.text = failure }
                importKey.isEnabled = thumbprint != null
            }
        }.start()
    }

    private fun LinearLayout.button(label: String, action: () -> Unit): Button =
        Button(this@WitnessActivity).also { button ->
            button.text = label
            button.setOnClickListener { action() }
            addView(button)
        }

    private fun InputStream.readBounded(limit: Int): ByteArray {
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

    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private companion object {
        const val PICK_KEY = 1
        const val SAVE_AUTHORIZATION = 2
        const val DEPLOYMENT_BYTES = 32
        const val MAX_IMPORT_BYTES = 512
    }
}
