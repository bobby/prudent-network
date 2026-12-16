package org.prudent.mobile.witness

import android.content.Context
import android.text.InputFilter
import android.text.InputType
import android.view.inputmethod.EditorInfo
import android.widget.EditText

/** Witnessed destination for a device addition or rotation. */
internal class DeviceApprovalFields(context: Context) {
    private fun field(context: Context, label: String, limit: Int) = EditText(context).apply {
        hint = label
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        // Leave overflow detectable, even if LengthFilter backs up one UTF-16
        // unit to avoid splitting a surrogate pair at the buffer boundary.
        filters = arrayOf(InputFilter.LengthFilter(limit + 2))
    }

    val device = field(context, "Full new device thumbprint", 64)
    val slot = field(context, "New status slot", 10).apply {
        // Request a number pad without silently stripping non-digits on paste.
        setRawInputType(InputType.TYPE_CLASS_NUMBER)
    }

    fun read(): Pair<ByteArray, UInt>? {
        val hex = device.text.toString()
        val digits = slot.text.toString()
        if (hex.length != 64 || hex.any { it !in '0'..'9' && it !in 'a'..'f' && it !in 'A'..'F' }) return null
        if (digits.length !in 1..10 || digits.any { it !in '0'..'9' }) return null
        val index = digits.toUIntOrNull() ?: return null
        return ByteArray(32) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() } to index
    }
}
