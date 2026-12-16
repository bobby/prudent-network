package org.prudent.mobile.witness

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.text.InputFilter
import android.text.InputType
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.IOException
import org.prudent.mobile.EnrollmentIdentityStore
import uniffi.prudent_mobile.EnrollmentDeviceApproval
import uniffi.prudent_mobile.EnrollmentWalletException

/** An in-person identity witness and Nebula public-key authorization. */
class WitnessActivity : Activity() {
    private lateinit var store: EnrollmentIdentityStore
    private lateinit var profile: WalletProfile
    private lateinit var status: TextView
    private lateinit var identity: TextView
    private lateinit var openIdentity: Button
    private lateinit var createIdentity: Button
    private lateinit var importKey: Button
    private lateinit var importOffer: Button
    private lateinit var verifyOffer: Button
    private lateinit var discardOffer: Button
    private lateinit var recheck: Button
    private lateinit var exportCredential: Button
    private lateinit var approveDevice: Button
    private lateinit var rotateDevice: Button
    private var thumbprint: String? = null
    private var hasCredential = false
    private var pendingAuthorization: ByteArray? = null

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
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
            profile = WalletProfile(this)
            store = EnrollmentIdentityStore(this, profile.deployment)
        } catch (_: Exception) {
            status.text = "The approved deployment configuration could not be loaded. Contact your Site operator."
            content.addView(status)
            return
        }
        content.addView(TextView(this).apply {
            text = "Approved deployment\n${profile.deployment.hex}\nMaximum status age: ${profile.statusMaxAgeMs} ms"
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
        importOffer = content.button("Redeem witnessed offer") {
            launchPicker(Intent.ACTION_OPEN_DOCUMENT, PICK_OFFER)
        }
        verifyOffer = content.button("Verify credential") { verifyPending() }
        discardOffer = content.button("Discard pending credential") {
            AlertDialog.Builder(this)
                .setTitle("Discard this pending credential?")
                .setMessage("Ask the witness for a new offer before trying again.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Discard") { _, _ ->
                    runOperation("The pending credential could not be discarded.", profile::discardPending) {
                        status.text = "Pending credential discarded."
                    }
                }
                .show()
        }
        recheck = content.button("Recheck membership") {
            AlertDialog.Builder(this)
                .setTitle("Check this device with the Site?")
                .setMessage("Status and log services can see the request time and network address. No contact or SimpleX code is sent.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Check now") { _, _ -> recheckMembership() }
                .show()
        }
        exportCredential = content.button("Save verified member credential") {
            launchPicker(Intent.ACTION_CREATE_DOCUMENT, SAVE_CREDENTIAL)
        }
        approveDevice = content.button("Approve another device") { enterApproval(EnrollmentDeviceApproval.ADD) }
        rotateDevice = content.button("Approve device rotation") { enterApproval(EnrollmentDeviceApproval.ROTATE) }
        val sharing = intent.action == Intent.ACTION_SEND
        importKey = content.button(if (sharing) "Review shared Mobile Nebula key" else "Authorize Mobile Nebula public key") {
            if (sharing) {
                val uri = sharedPublicKey()
                if (uri == null) {
                    status.text = "Use Share Public Key from the original Mobile Nebula setup."
                } else {
                    reviewKey(uri)
                }
            } else {
                launchPicker(Intent.ACTION_OPEN_DOCUMENT, PICK_KEY)
            }
        }
        updateButtons()
        status.text = "Open your existing identity or create one with your witness present."
        content.addView(status)
    }

    private fun loadIdentity(create: Boolean) {
        thumbprint = null
        hasCredential = false
        identity.text = ""
        runOperation("The identity could not be opened or created. Ask the Site operator about recovery.", {
            val signer = if (create) store.create(profile::prepareFirstEnrollment) else store.open()
            signer.use { signer ->
                profile.open().use { wallet ->
                    Pair(signer.thumbprint().hex(), profile.credentialMatches(wallet, signer))
                }
            }
        }) { (device, savedCredentialMatches) ->
            thumbprint = device
            hasCredential = savedCredentialMatches == true
            identity.text = "Device identity to compare in person\n$device"
            status.text = if (profile.hasPending()) {
                "A credential is ready for verification against the current Site status and log."
            } else if (hasCredential) {
                "Saved credential opened offline. Recheck membership before verifying a new or changed contact."
            } else if (savedCredentialMatches == false) {
                "The saved credential could not be verified for this device. Ask your witness for a fresh offer."
            } else {
                "Compare the full identity with your witness before redeeming an offer."
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun launchPicker(action: String, request: Int) {
        val picker = Intent(action).addCategory(Intent.CATEGORY_OPENABLE)
            .setType(if (action == Intent.ACTION_OPEN_DOCUMENT) "*/*" else "application/octet-stream")
        when (request) {
            SAVE_AUTHORIZATION -> picker.putExtra(Intent.EXTRA_TITLE, "nebula-host-authorization.cbor")
            SAVE_ADDITION -> picker.putExtra(Intent.EXTRA_TITLE, "device-addition-approval.cbor")
            SAVE_ROTATION -> picker.putExtra(Intent.EXTRA_TITLE, "device-rotation-approval.cbor")
            SAVE_CREDENTIAL -> picker.putExtra(Intent.EXTRA_TITLE, "member-credential.cbor")
        }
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
            PICK_KEY -> if (result == RESULT_OK && uri != null) reviewKey(uri)
            PICK_OFFER -> if (result == RESULT_OK && uri != null) enterPin(uri)
            SAVE_CREDENTIAL -> if (result == RESULT_OK && uri != null && thumbprint != null) {
                val expected = thumbprint ?: return
                runOperation("The saved credential could not be verified or exported. Ask your witness for help.", {
                    store.open().use { signer ->
                        check(signer.thumbprint().hex() == expected)
                        saveOutput(uri, profile.readCredential(signer))
                    }
                }) {
                    status.text = "Verified credential saved. Give it to your witness through the approved private channel."
                }
            }
            SAVE_AUTHORIZATION, SAVE_ADDITION, SAVE_ROTATION -> {
                val authorization = pendingAuthorization
                pendingAuthorization = null
                if (result == RESULT_OK && uri != null && authorization != null) {
                    runOperation("Could not save the authorization. Create a new one to try again.", {
                        saveOutput(uri, authorization)
                    }) {
                        status.text = "Authorization saved. Give this file to your witness through the approved private channel."
                    }
                } else {
                    status.text = "The authorization was not saved. Create a new one to try again."
                }
            }
        }
    }

    private fun enterPin(uri: Uri) {
        val input = EditText(this).apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
            imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            filters = arrayOf(InputFilter.LengthFilter(MAX_PIN_CHARACTERS))
            hint = "Offer PIN, if supplied"
        }
        AlertDialog.Builder(this)
            .setTitle("Redeem the approved Site offer")
            .setView(input)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Redeem") { _, _ ->
                val pin = input.text.toString().takeIf { it.isNotEmpty() }
                input.text.clear()
                redeem(uri, pin)
            }
            .setOnDismissListener { input.text.clear() }
            .show()
    }

    private fun redeem(uri: Uri, pin: String?) {
        val expected = thumbprint ?: return
        if (profile.hasPending()) return
        runOperation("The offer could not be redeemed. Check with your witness before using a new offer.", {
            val offer = contentResolver.openInputStream(uri)?.use { it.readBounded(MAX_OFFER_BYTES) }
                ?: throw IOException("Could not open the selected offer")
            try {
                store.open().use { signer ->
                    check(signer.thumbprint().hex() == expected)
                    profile.redeem(signer, offer, pin)
                }
            } finally {
                offer.fill(0)
            }
        }) {
            status.text = "The offer was redeemed. Verify the credential against the current Site status and log."
        }
    }

    private fun verifyPending() {
        val expected = thumbprint ?: return
        if (!profile.hasPending()) return
        runOperation("Verification did not finish. Check your approved Site connection, then retry verification or ask your witness for help.", {
            store.open().use { signer ->
                check(signer.thumbprint().hex() == expected)
                profile.verifyPending(signer)
            }
        }) {
            hasCredential = true
            status.text = "Credential verified. Save it and authorize the public key from the original Mobile Nebula setup."
        }
    }

    private fun recheckMembership() {
        val expected = thumbprint ?: return
        if (!hasCredential || profile.hasPending()) return
        runOperation("Membership could not be confirmed. Stop the comparison and check with your witness.", {
            store.open().use { signer ->
                check(signer.thumbprint().hex() == expected)
                profile.recheckMembership(signer)
            }
        }) {
            status.text = "This device passed the membership check. Compare the current SimpleX security codes on both witnessed devices. " +
                "Both people must confirm in SimpleX. Repeat after a key or device change."
        }
    }

    private fun enterApproval(action: EnrollmentDeviceApproval) {
        val expected = thumbprint ?: return
        if (!hasCredential) return
        val device = EditText(this).apply {
            hint = "Full new device thumbprint"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            filters = arrayOf(InputFilter.LengthFilter(64))
        }
        val slot = EditText(this).apply {
            hint = "New status slot"
            inputType = InputType.TYPE_CLASS_NUMBER
            filters = arrayOf(InputFilter.LengthFilter(10))
        }
        val fields = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(device)
            addView(slot)
        }
        val rotation = action == EnrollmentDeviceApproval.ROTATE
        val instructions = "Compare the full thumbprint on the new device in person. Ask your witness for the unused status slot."
        AlertDialog.Builder(this)
            .setTitle(if (rotation) "Approve device rotation" else "Approve another device")
            .setMessage(if (rotation) "$instructions The Site will withdraw this device before enrolling its successor." else instructions)
            .setView(fields)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Sign approval") { _, _ ->
                val hex = device.text.toString()
                val index = slot.text.toString().toUIntOrNull()
                if (hex.length != 64 || hex.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' } || index == null) {
                    status.text = "Enter the full 64-character thumbprint and the unused status slot."
                    return@setPositiveButton
                }
                val key = ByteArray(32) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
                runOperation("Could not sign the approval. Check the device and status slot with your witness.", {
                    store.open().use { signer ->
                        check(signer.thumbprint().hex() == expected)
                        profile.approveDevice(action, signer, key, index)
                    }
                }) { authorization ->
                    pendingAuthorization = authorization
                    launchPicker(Intent.ACTION_CREATE_DOCUMENT, if (rotation) SAVE_ROTATION else SAVE_ADDITION)
                }
            }
            .show()
    }

    private fun saveOutput(uri: Uri, bytes: ByteArray) {
        val output = contentResolver.openOutputStream(uri, "wt")
            ?: throw IOException("Could not open selected output")
        output.use { it.write(bytes) }
    }

    // Restrict reads to the stock Android share provider. The URI and the
    // chooser do not attest to the key. Compare the actual bytes before signing.
    @Suppress("DEPRECATION")
    private fun sharedPublicKey(): Uri? = runCatching {
        intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM)?.takeIf {
            it.scheme == "content" && it.authority == "net.defined.mobile_nebula.flutter.share_provider" &&
                it.lastPathSegment == "device.pub"
        }
    }.getOrNull()

    private fun reviewKey(uri: Uri) {
        val expected = thumbprint ?: return
        if (!hasCredential) return
        runOperation("Could not read the public key. Share the original Mobile Nebula public key again.", {
            val pem = contentResolver.openInputStream(uri)?.use { it.readBounded(MAX_IMPORT_BYTES) }
                ?: throw IOException("Could not open selected file")
            // Display only an unambiguous public PEM. Rust verifies the same
            // bytes, including the decoded key, at the signing boundary.
            val lines = pem.toString(Charsets.US_ASCII).removeSuffix("\n").removeSuffix("\r").lines()
            require(lines.size == 3 && lines[0] == "-----BEGIN NEBULA X25519 PUBLIC KEY-----" &&
                lines[1].matches(Regex("[A-Za-z0-9+/]{43}=")) &&
                lines[2] == "-----END NEBULA X25519 PUBLIC KEY-----")
            Pair(pem, lines[1])
        }) { (pem, key) ->
            AlertDialog.Builder(this)
                .setTitle("Authorize this VPN key?")
                .setMessage("Compare the entire public key with the original Mobile Nebula setup. Cancel if any character differs.\n\n$key\n\nDeployment\n${profile.deployment.hex}")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Authorize") { _, _ -> authorize(expected, pem) }
                .show()
        }
    }

    private fun authorize(expected: String, pem: ByteArray) {
        if (!hasCredential || expected != thumbprint) return
        runOperation("Could not authorize the key. Ask your Site operator for help.", {
            store.open().use { signer ->
                check(signer.thumbprint().hex() == expected)
                profile.readCredential(signer)
                signer.authorizeNebulaHost(profile.deployment.bytes(), pem)
            }
        }) { authorization ->
            pendingAuthorization = authorization
            launchPicker(Intent.ACTION_CREATE_DOCUMENT, SAVE_AUTHORIZATION)
        }
    }

    private fun <T> runOperation(failure: String, operation: () -> T, success: (T) -> Unit) {
        updateButtons(busy = true)
        status.text = "Working…"
        Thread {
            val outcome = runCatching(operation)
            runOnUiThread {
                if (isDestroyed || isFinishing) {
                    return@runOnUiThread
                }
                outcome.fold(success) { error ->
                    status.text = if (error is EnrollmentWalletException.Revoked) {
                        "The Site revoked this device credential. Stop and contact your witness."
                    } else {
                        failure
                    }
                }
                updateButtons()
            }
        }.start()
    }

    private fun updateButtons(busy: Boolean = false) {
        val ready = !busy && thumbprint != null
        val pending = profile.hasPending()
        openIdentity.isEnabled = !busy
        createIdentity.isEnabled = !busy && !pending
        importOffer.isEnabled = ready && !pending
        verifyOffer.isEnabled = ready && pending
        discardOffer.isEnabled = ready && pending
        recheck.isEnabled = ready && hasCredential && !pending
        exportCredential.isEnabled = ready && hasCredential
        importKey.isEnabled = ready && hasCredential
        approveDevice.isEnabled = ready && hasCredential
        rotateDevice.isEnabled = ready && hasCredential
    }

    private fun LinearLayout.button(label: String, action: () -> Unit): Button =
        Button(this@WitnessActivity).also { button ->
            button.text = label
            button.setOnClickListener { action() }
            addView(button)
        }

    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private companion object {
        const val PICK_KEY = 1
        const val SAVE_AUTHORIZATION = 2
        const val PICK_OFFER = 3
        const val SAVE_CREDENTIAL = 4
        const val SAVE_ADDITION = 5
        const val SAVE_ROTATION = 6
        const val MAX_OFFER_BYTES = 8192
        const val MAX_PIN_CHARACTERS = 1024
        const val MAX_IMPORT_BYTES = 512
    }
}
