package com.shbmx.appintegrity

import android.app.Activity
import android.webkit.WebView
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin

// Device attestation for Tauri on Android: Google Play Integrity.
//
// The web side calls these through `plugin:app-integrity|<command>` (see guest-js/index.ts); the
// Rust side through `app.app_integrity()`. Client data arrives as base64; the Standard request
// hash is base64url-nopad(SHA-256(client data)). Rejections carry `code` and, under `data`,
// `platformCode` (the Play Integrity error code) and `errorId` (remediable errors). App Attest
// calls reject with UNSUPPORTED.

@InvokeArg
class PluginConfig {
    var cloudProjectNumber: Long? = null
    var prepareOnLoad: Boolean = false
}

@InvokeArg
class PrepareArgs {
    var cloudProjectNumber: Long? = null
}

@InvokeArg
class TokenArgs {
    var clientData: String = ""
    var optOutAppAccessRisk: Boolean = false
}

@InvokeArg
class ClassicArgs {
    var nonce: String = ""
    var cloudProjectNumber: Long? = null
}

@InvokeArg
class DialogArgs {
    var kind: String = ""
    var token: String? = null
    var errorId: String? = null
}

@InvokeArg
class AttestArgs {
    var clientData: String = ""
    var keyTag: String? = null
}

@TauriPlugin
class AppIntegrityPlugin(private val activity: Activity) : Plugin(activity) {
    private lateinit var play: PlayIntegrity

    override fun load(webView: WebView) {
        val config = try {
            getConfig(PluginConfig::class.java)
        } catch (e: Exception) {
            PluginConfig()
        }
        play = PlayIntegrity(activity.applicationContext, config.cloudProjectNumber)
        // Warm-up is best effort; a failure surfaces again on the first request.
        if (config.prepareOnLoad && config.cloudProjectNumber != null) play.prepare(null) { _, _ -> }
    }

    @Command
    fun getSupport(invoke: Invoke) {
        val result = JSObject()
        result.put("platform", "android")
        result.put("appAttest", false)
        result.put("playIntegrity", play.isAvailable())
        invoke.resolve(result)
    }

    @Command fun generateKey(invoke: Invoke) = appleOnly(invoke)
    @Command fun attestKey(invoke: Invoke) = appleOnly(invoke)
    @Command fun generateAssertion(invoke: Invoke) = appleOnly(invoke)
    @Command fun resetKey(invoke: Invoke) = appleOnly(invoke)

    @Command
    fun prepareIntegrityToken(invoke: Invoke) = guarded(invoke) {
        val args = invoke.parseArgs(PrepareArgs::class.java)
        play.prepare(args.cloudProjectNumber) { _, failure -> settle(invoke, failure) { invoke.resolve() } }
    }

    @Command
    fun requestIntegrityToken(invoke: Invoke) = guarded(invoke) {
        val args = invoke.parseArgs(TokenArgs::class.java)
        play.request(decodeClientData(args.clientData), args.optOutAppAccessRisk) { token, failure ->
            settle(invoke, failure) { invoke.resolve(JSObject().put("token", token)) }
        }
    }

    @Command
    fun requestClassicIntegrityToken(invoke: Invoke) = guarded(invoke) {
        val args = invoke.parseArgs(ClassicArgs::class.java)
        play.requestClassic(args.nonce, args.cloudProjectNumber) { token, failure ->
            settle(invoke, failure) { invoke.resolve(JSObject().put("token", token)) }
        }
    }

    @Command
    fun showRemediationDialog(invoke: Invoke) = guarded(invoke) {
        val args = invoke.parseArgs(DialogArgs::class.java)
        play.showDialog(activity, args.kind, args.token, args.errorId) { result, failure ->
            settle(invoke, failure) { invoke.resolve(JSObject().put("result", result)) }
        }
    }

    /** The high-level call: on Android, a Standard token over the client data. */
    @Command
    fun attest(invoke: Invoke) = guarded(invoke) {
        val args = invoke.parseArgs(AttestArgs::class.java)
        play.request(decodeClientData(args.clientData), false) { token, failure ->
            settle(invoke, failure) {
                invoke.resolve(JSObject().put("kind", "play-integrity").put("token", token))
            }
        }
    }

    private fun appleOnly(invoke: Invoke) =
        reject(invoke, PluginFailure("UNSUPPORTED", "App Attest is only available on Apple platforms"))

    /** Runs `work`, turning argument and validation failures into rejections. */
    private fun guarded(invoke: Invoke, work: () -> Unit) {
        try {
            work()
        } catch (failure: PluginFailure) {
            reject(invoke, failure)
        } catch (e: Exception) {
            reject(invoke, invalidInput("Invalid arguments: ${e.message}"))
        }
    }

    private fun settle(invoke: Invoke, failure: PluginFailure?, resolve: () -> Unit) {
        if (failure != null) reject(invoke, failure) else resolve()
    }

    private fun reject(invoke: Invoke, failure: PluginFailure) {
        val data = JSObject()
        failure.platformCode?.let { data.put("platformCode", it) }
        failure.errorId?.let { data.put("errorId", it) }
        invoke.reject(failure.message, failure.code, data)
    }
}
