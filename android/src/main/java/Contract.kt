package com.shbmx.appintegrity

import java.security.MessageDigest
import java.util.Base64

/** Most bytes of client data a call accepts (before base64); matches the Rust and Swift sides. */
const val MAX_CLIENT_DATA_BYTES = 64 * 1024

/** A rejection: the plugin code, a message, and the raw Play Integrity code when there is one. */
class PluginFailure(
    val code: String,
    override val message: String,
    val platformCode: Int? = null,
    /** Set for remediable Standard errors: pass it to showRemediationDialog. */
    val errorId: String? = null,
) : Exception(message)

fun invalidInput(message: String) = PluginFailure("INVALID_INPUT", message)

/** Base64 (standard alphabet) client data, 1 to [MAX_CLIENT_DATA_BYTES] bytes. */
fun decodeClientData(base64: String): ByteArray {
    val bytes = try {
        Base64.getDecoder().decode(base64)
    } catch (e: IllegalArgumentException) {
        throw invalidInput("client data must be standard base64")
    }
    if (bytes.isEmpty() || bytes.size > MAX_CLIENT_DATA_BYTES) {
        throw invalidInput("client data must be 1 to $MAX_CLIENT_DATA_BYTES bytes")
    }
    return bytes
}

/** The Play Integrity request hash: base64url without padding of SHA-256(client data). 43 chars. */
fun requestHash(clientData: ByteArray): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(clientData)
    return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
}

/** A Classic nonce must be base64url (no wrap) and 16 to 499 bytes once decoded. */
fun checkClassicNonce(nonce: String) {
    if (nonce.contains('\n') || nonce.contains('+') || nonce.contains('/')) {
        throw invalidInput("nonce must be base64url without line breaks")
    }
    val bytes = try {
        Base64.getUrlDecoder().decode(nonce)
    } catch (e: IllegalArgumentException) {
        throw invalidInput("nonce must be base64url")
    }
    if (bytes.size < 16 || bytes.size >= 500) {
        throw invalidInput("nonce must be 16 to 499 bytes before encoding")
    }
}

/** Which API raised an error: -17 means different things in the two. */
enum class Api { STANDARD, CLASSIC }

/** Play Integrity error codes (StandardIntegrityErrorCode / IntegrityErrorCode) to plugin codes. */
fun pluginCode(api: Api, code: Int): String = when (code) {
    -1 -> "UNSUPPORTED"
    -2, -4, -14 -> "PLAY_STORE_UNAVAILABLE"
    -3 -> "NETWORK"
    -5, -7 -> "APP_NOT_RECOGNIZED"
    -6, -15 -> "PLAY_SERVICES_UNAVAILABLE"
    -8 -> "RATE_LIMITED"
    -9 -> "BIND_FAILED"
    -10, -11, -13 -> "INVALID_INPUT"
    -12 -> "SERVICE_UNAVAILABLE"
    -16 -> "CLOUD_PROJECT_INVALID"
    // Standard: REQUEST_HASH_TOO_LONG. Classic: CLIENT_TRANSIENT_ERROR.
    -17 -> if (api == Api.STANDARD) "INVALID_INPUT" else "TRANSIENT"
    -18, -100 -> "TRANSIENT"
    -19 -> "PROVIDER_INVALID"
    else -> "UNKNOWN"
}

/** IntegrityDialogTypeCode for a remediation kind name. */
fun dialogTypeCode(kind: String): Int = when (kind) {
    "GET_LICENSED" -> 1
    "CLOSE_UNKNOWN_ACCESS_RISK" -> 2
    "CLOSE_ALL_ACCESS_RISK" -> 3
    "GET_INTEGRITY" -> 4
    "GET_STRONG_INTEGRITY" -> 5
    else -> throw invalidInput("unknown remediation kind: $kind")
}

/** IntegrityDialogResponseCode to the plugin's result names. */
fun dialogResult(code: Int): String = when (code) {
    3 -> "SUCCESSFUL"
    2 -> "CANCELLED"
    1 -> "FAILED"
    else -> "UNAVAILABLE"
}

/** A small least-recently-used map, for tokens and errors a dialog may still need. */
class Recent<V>(private val capacity: Int) {
    private val map = object : LinkedHashMap<String, V>(capacity, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, V>?): Boolean =
            size > capacity
    }

    @Synchronized fun put(key: String, value: V) {
        map[key] = value
    }

    @Synchronized fun get(key: String): V? = map[key]
}
