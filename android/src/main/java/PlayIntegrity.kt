package com.shbmx.appintegrity

import android.app.Activity
import android.content.Context
import android.content.pm.PackageManager
import com.google.android.gms.tasks.Task
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.IntegrityServiceException
import com.google.android.play.core.integrity.IntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityException
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityDialogRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityDialogRequest.StandardIntegrityResponse
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityToken
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenProvider
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import com.google.android.play.core.integrity.model.StandardIntegrityVerdictOptOut
import java.util.UUID

typealias Callback<T> = (T?, PluginFailure?) -> Unit

/**
 * Google Play Integrity: the Standard API (a prepared token provider, kept in memory and prepared
 * again when it expires) and the Classic API (one token per server nonce).
 */
class PlayIntegrity(private val context: Context, private val configuredProject: Long?) {
    private val standard by lazy { IntegrityManagerFactory.createStandard(context) }
    private val classic by lazy { IntegrityManagerFactory.create(context) }

    @Volatile private var provider: StandardIntegrityTokenProvider? = null
    @Volatile private var preparedProject: Long? = null

    /** Tokens and remediable errors from this session, for showDialog. */
    private val tokens = Recent<StandardIntegrityToken>(8)
    private val errors = Recent<StandardIntegrityException>(8)

    /** The Play Store is installed (Play Integrity also needs Play services, checked by the API). */
    fun isAvailable(): Boolean = try {
        context.packageManager.getPackageInfo("com.android.vending", 0)
        true
    } catch (e: PackageManager.NameNotFoundException) {
        false
    }

    /** Prepares the Standard token provider and hands it to `done`. */
    fun prepare(project: Long?, done: Callback<StandardIntegrityTokenProvider>) {
        val number = project ?: preparedProject ?: configuredProject
            ?: return done(null, notPrepared())
        val request = PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(number).build()
        listen(standard.prepareIntegrityToken(request), Api.STANDARD) { prepared, failure ->
            if (prepared != null) {
                install(prepared, number)
                done(prepared, null)
            } else {
                done(null, failure)
            }
        }
    }

    /** A Standard token over `clientData`. Prepares on demand and once more if the provider expired. */
    fun request(clientData: ByteArray, optOutAppAccessRisk: Boolean, done: Callback<String>) {
        val hash = requestHash(clientData)
        val current = provider ?: return withPrepared(done) { prepared ->
            requestWith(hash, optOutAppAccessRisk, true, done, prepared)
        }
        requestWith(hash, optOutAppAccessRisk, true, done, current)
    }

    /** Prepares, then runs `next` with the provider this preparation produced. */
    private fun withPrepared(done: Callback<String>, next: (StandardIntegrityTokenProvider) -> Unit) {
        prepare(null) { prepared, failure ->
            if (prepared != null) next(prepared) else done(null, failure ?: notPrepared())
        }
    }

    @Synchronized
    private fun install(prepared: StandardIntegrityTokenProvider, number: Long) {
        provider = prepared
        preparedProject = number
    }

    /** Forgets `failed` unless another request has already replaced it. */
    @Synchronized
    private fun discard(failed: StandardIntegrityTokenProvider) {
        if (provider === failed) provider = null
    }

    private fun requestWith(
        hash: String,
        optOut: Boolean,
        mayRetry: Boolean,
        done: Callback<String>,
        ready: StandardIntegrityTokenProvider,
    ) {
        val builder = StandardIntegrityTokenRequest.builder().setRequestHash(hash)
        if (optOut) builder.setVerdictOptOut(setOf(StandardIntegrityVerdictOptOut.APP_ACCESS_RISK))
        listen(ready.request(builder.build()), Api.STANDARD) { token, failure ->
            when {
                token != null -> {
                    tokens.put(token.token(), token)
                    done(token.token(), null)
                }
                failure?.code == "PROVIDER_INVALID" && mayRetry -> {
                    discard(ready)
                    withPrepared(done) { prepared -> requestWith(hash, optOut, false, done, prepared) }
                }
                else -> done(null, failure)
            }
        }
    }

    fun requestClassic(nonce: String, project: Long?, done: Callback<String>) {
        checkClassicNonce(nonce)
        val builder = IntegrityTokenRequest.builder().setNonce(nonce)
        if (project != null) builder.setCloudProjectNumber(project)
        listen(classic.requestIntegrityToken(builder.build()), Api.CLASSIC) { response, failure ->
            if (response != null) done(response.token(), null) else done(null, failure)
        }
    }

    /** Shows a remediation dialog for a token or remediable error from this session. */
    fun showDialog(activity: Activity, kind: String, token: String?, errorId: String?, done: Callback<String>) {
        val typeCode = dialogTypeCode(kind)
        val response = responseFor(token, errorId)
        val request = StandardIntegrityDialogRequest.builder()
            .setActivity(activity)
            .setTypeCode(typeCode)
            .setStandardIntegrityResponse(response)
            .build()
        listen(standard.showDialog(request), Api.STANDARD) { code, failure ->
            if (code == null) return@listen done(null, failure)
            // Google: prepare again before the next token after any dialog.
            synchronized(this) { provider = null }
            done(dialogResult(code), null)
        }
    }

    private fun responseFor(token: String?, errorId: String?): StandardIntegrityResponse {
        if (token != null) {
            val held = tokens.get(token) ?: throw invalidInput("token is not from this app session")
            return StandardIntegrityResponse.TokenResponse(held)
        }
        if (errorId != null) {
            val held = errors.get(errorId) ?: throw invalidInput("errorId is not from this app session")
            return StandardIntegrityResponse.ExceptionDetails(held)
        }
        throw invalidInput("pass token or errorId")
    }

    private fun <T> listen(task: Task<T>, api: Api, done: Callback<T>) {
        task.addOnSuccessListener { done(it, null) }
            .addOnFailureListener { done(null, failureOf(it, api)) }
    }

    private fun failureOf(error: Exception, api: Api): PluginFailure {
        val message = error.message ?: "Play Integrity request failed"
        return when (error) {
            is StandardIntegrityException -> {
                val errorId = if (error.isRemediable) UUID.randomUUID().toString() else null
                if (errorId != null) errors.put(errorId, error)
                PluginFailure(pluginCode(api, error.errorCode), message, error.errorCode, errorId)
            }
            is IntegrityServiceException ->
                PluginFailure(pluginCode(api, error.errorCode), message, error.errorCode)
            is PluginFailure -> error
            else -> PluginFailure("UNKNOWN", message)
        }
    }

    private fun notPrepared() = PluginFailure(
        "NOT_PREPARED",
        "Call prepareIntegrityToken with a cloud project number, or set cloudProjectNumber in the plugin config",
    )
}
