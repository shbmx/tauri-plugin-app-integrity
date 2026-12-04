/**
 * Device attestation for Tauri apps: Apple App Attest on iOS 14+ (and macOS 27+), Google Play
 * Integrity on Android.
 *
 * Every call takes *client data*: bytes your server can rebuild (for example a canonical string
 * with the request method, path, body hash and a one-time server challenge). Strings are encoded
 * as UTF-8. The plugin hashes the bytes natively, the same way on every platform:
 *
 * - App Attest `clientDataHash` = `SHA-256(clientData)`
 * - Play Integrity `requestHash` = `base64url-nopad(SHA-256(clientData))`
 *
 * On Windows and Linux (and wherever a service is missing) {@link getSupport} reports `false` and
 * the other functions reject with an {@link AppIntegrityError} whose `code` is `"UNSUPPORTED"`.
 *
 * @module
 */

import { invoke } from '@tauri-apps/api/core'

/** Which attestation services this device offers. */
export interface Support {
  platform: 'apple' | 'android' | 'none'
  /** `DCAppAttestService.isSupported`: false in the simulator, before macOS 27, in extensions. */
  appAttest: boolean
  /** Google Play is installed, so Play Integrity can be asked. */
  playIntegrity: boolean
}

/** Bytes the plugin hashes; strings are encoded as UTF-8. */
export type ClientData = string | Uint8Array

/** What {@link attest} returns. */
export type AttestResult =
  /** A new key: register `attestation` with your server, then send `assertion`. */
  | { kind: 'apple-attestation'; keyId: string; attestation: string; assertion: string; rotated: boolean }
  /** An assertion with the stored, already attested key. */
  | { kind: 'apple-assertion'; keyId: string; assertion: string }
  /** A Standard Play Integrity token whose request hash covers the client data. */
  | { kind: 'play-integrity'; token: string }

/** Play Integrity remediation dialogs. */
export type RemediationKind =
  | 'GET_LICENSED'
  | 'CLOSE_UNKNOWN_ACCESS_RISK'
  | 'CLOSE_ALL_ACCESS_RISK'
  | 'GET_INTEGRITY'
  | 'GET_STRONG_INTEGRITY'

/** How a remediation dialog ended. After `SUCCESSFUL`, request a new token. */
export type DialogResult = 'SUCCESSFUL' | 'CANCELLED' | 'FAILED' | 'UNAVAILABLE'

/**
 * Why a call failed:
 *
 * - `UNSUPPORTED`: the service is unavailable here (platform, OS version, simulator, no Google Play).
 * - `INVALID_INPUT`: an argument was rejected.
 * - `INVALID_KEY`: App Attest rejected the key (reinstall, restore). Use a new key ({@link attest} does).
 * - `SERVICE_UNAVAILABLE`, `NETWORK`, `RATE_LIMITED`, `TRANSIENT`: retry with backoff ({@link AppIntegrityError.retryable}).
 * - `PROVIDER_INVALID`: the Play Integrity provider expired; prepare again.
 * - `NOT_PREPARED`: no cloud project number to prepare the Standard provider with.
 * - `PLAY_STORE_UNAVAILABLE`, `PLAY_SERVICES_UNAVAILABLE`: may be fixed with {@link showRemediationDialog}.
 * - `BIND_FAILED`, `CLOUD_PROJECT_INVALID`, `APP_NOT_RECOGNIZED`: Play Integrity setup or install problems.
 * - `KEY_STORAGE`: the Keychain could not store the App Attest key id.
 * - `INTERRUPTED`: the call was dropped (app shutting down).
 * - `UNKNOWN`: anything else, e.g. the command is not allowed by the app's capabilities.
 */
export type AppIntegrityErrorCode =
  | 'UNSUPPORTED'
  | 'INVALID_INPUT'
  | 'INVALID_KEY'
  | 'SERVICE_UNAVAILABLE'
  | 'NETWORK'
  | 'RATE_LIMITED'
  | 'TRANSIENT'
  | 'PROVIDER_INVALID'
  | 'NOT_PREPARED'
  | 'PLAY_STORE_UNAVAILABLE'
  | 'PLAY_SERVICES_UNAVAILABLE'
  | 'BIND_FAILED'
  | 'CLOUD_PROJECT_INVALID'
  | 'APP_NOT_RECOGNIZED'
  | 'KEY_STORAGE'
  | 'INTERRUPTED'
  | 'UNKNOWN'

const KNOWN_CODES: readonly AppIntegrityErrorCode[] = [
  'UNSUPPORTED',
  'INVALID_INPUT',
  'INVALID_KEY',
  'SERVICE_UNAVAILABLE',
  'NETWORK',
  'RATE_LIMITED',
  'TRANSIENT',
  'PROVIDER_INVALID',
  'NOT_PREPARED',
  'PLAY_STORE_UNAVAILABLE',
  'PLAY_SERVICES_UNAVAILABLE',
  'BIND_FAILED',
  'CLOUD_PROJECT_INVALID',
  'APP_NOT_RECOGNIZED',
  'KEY_STORAGE',
  'INTERRUPTED'
]

const RETRYABLE: ReadonlySet<AppIntegrityErrorCode> = new Set([
  'SERVICE_UNAVAILABLE',
  'NETWORK',
  'RATE_LIMITED',
  'TRANSIENT'
])

/** Most bytes of client data a call accepts. Hash larger payloads and pass the digest. */
export const MAX_CLIENT_DATA_BYTES = 64 * 1024

/** The error every function in this module rejects with. */
export class AppIntegrityError extends Error {
  /** Machine-readable reason; see {@link AppIntegrityErrorCode}. */
  readonly code: AppIntegrityErrorCode
  /** The raw `DCError` or Play Integrity error code, when the platform gave one. */
  readonly platformCode?: number
  /** Set for remediable Play Integrity errors: pass it to {@link showRemediationDialog}. */
  readonly errorId?: string

  constructor(code: AppIntegrityErrorCode, message: string, extra: { platformCode?: number; errorId?: string } = {}) {
    super(message)
    this.name = 'AppIntegrityError'
    this.code = code
    this.platformCode = extra.platformCode
    this.errorId = extra.errorId
  }

  /** Whether retrying later may succeed (Google suggests 5 s, 10 s, then 20 s). */
  get retryable(): boolean {
    return RETRYABLE.has(this.code)
  }

  /** Normalizes whatever `invoke` rejected with (an object from Swift, Kotlin or Rust, or a string). */
  static from(error: unknown): AppIntegrityError {
    if (error instanceof AppIntegrityError) return error
    if (typeof error !== 'object' || error === null) {
      const text = typeof error === 'string' ? error : 'Attestation call failed'
      return new AppIntegrityError('UNKNOWN', text)
    }
    const raw = error as Record<string, unknown>
    // Kotlin nests extra fields under `data`; Swift puts them at the top level.
    const data = typeof raw.data === 'object' && raw.data !== null ? (raw.data as Record<string, unknown>) : raw
    const code = KNOWN_CODES.find((value) => value === raw.code) ?? 'UNKNOWN'
    const message = typeof raw.message === 'string' ? raw.message : String(raw.code ?? 'Attestation call failed')
    const platformCode = typeof data.platformCode === 'number' ? data.platformCode : undefined
    const errorId = typeof data.errorId === 'string' ? data.errorId : undefined
    return new AppIntegrityError(code, message, { platformCode, errorId })
  }
}

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(`plugin:app-integrity|${command}`, args)
  } catch (error) {
    throw AppIntegrityError.from(error)
  }
}

function invalid(message: string): AppIntegrityError {
  return new AppIntegrityError('INVALID_INPUT', message)
}

/** Client data as standard base64, checked for size. */
export function encodeClientData(clientData: ClientData): string {
  const bytes = typeof clientData === 'string' ? new TextEncoder().encode(clientData) : clientData
  if (bytes.length === 0 || bytes.length > MAX_CLIENT_DATA_BYTES) {
    throw invalid(`client data must be 1 to ${MAX_CLIENT_DATA_BYTES} bytes`)
  }
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

function checkProject(cloudProjectNumber: number | undefined): void {
  if (cloudProjectNumber !== undefined && (!Number.isSafeInteger(cloudProjectNumber) || cloudProjectNumber <= 0)) {
    throw invalid('cloudProjectNumber must be a positive integer')
  }
}

/** Which attestation services this device offers. Never rejects for lack of support. */
export async function getSupport(): Promise<Support> {
  return await call<Support>('get_support')
}

// ---------------------------------------------------------------------------
// High level
// ---------------------------------------------------------------------------

/**
 * Proof for one request, with the key managed for you.
 *
 * - Apple: an assertion with the key stored in the Keychain under `keyTag` (one per user account
 *   per device). With no key yet, or after App Attest rejected it, a new key is generated and
 *   attested first, and the result carries the `attestation` to register with your server.
 * - Android: a Standard Play Integrity token (the provider is prepared on demand and again when it
 *   expires; set `cloudProjectNumber` in the plugin config).
 *
 * @example
 * ```ts
 * const proof = await attest(`POST\n/api/scores\n${bodyHash}\n${challenge}`)
 * ```
 */
export async function attest(clientData: ClientData, options: { keyTag?: string } = {}): Promise<AttestResult> {
  return await call<AttestResult>('attest', { clientData: encodeClientData(clientData), keyTag: options.keyTag })
}

/** Forgets the stored App Attest key for `keyTag`, e.g. when the server no longer knows it. */
export async function resetKey(options: { keyTag?: string } = {}): Promise<void> {
  await call<unknown>('reset_key', { keyTag: options.keyTag })
}

// ---------------------------------------------------------------------------
// App Attest, low level (iOS, macOS 27+)
// ---------------------------------------------------------------------------

/** Creates an App Attest key and returns its id (base64). Store it: it cannot be recovered. */
export async function generateKey(): Promise<string> {
  const { keyId } = await call<{ keyId: string }>('generate_key')
  return keyId
}

/** Asks Apple to attest `keyId`, binding `SHA-256(clientData)`. Returns the base64 attestation. */
export async function attestKey(keyId: string, clientData: ClientData): Promise<string> {
  if (!keyId) throw invalid('keyId must not be empty')
  const { attestation } = await call<{ attestation: string }>('attest_key', {
    keyId,
    clientData: encodeClientData(clientData)
  })
  return attestation
}

/** Signs `SHA-256(clientData)` with an attested key. Returns the base64 assertion. */
export async function generateAssertion(keyId: string, clientData: ClientData): Promise<string> {
  if (!keyId) throw invalid('keyId must not be empty')
  const { assertion } = await call<{ assertion: string }>('generate_assertion', {
    keyId,
    clientData: encodeClientData(clientData)
  })
  return assertion
}

// ---------------------------------------------------------------------------
// Play Integrity, low level (Android)
// ---------------------------------------------------------------------------

/**
 * Warms up the Standard token provider; call it at app start. Uses the configured
 * `cloudProjectNumber` unless one is given.
 */
export async function prepareIntegrityToken(options: { cloudProjectNumber?: number } = {}): Promise<void> {
  checkProject(options.cloudProjectNumber)
  await call<unknown>('prepare_integrity_token', { cloudProjectNumber: options.cloudProjectNumber })
}

/** A Standard Play Integrity token whose request hash is `base64url-nopad(SHA-256(clientData))`. */
export async function requestIntegrityToken(
  clientData: ClientData,
  options: { optOutAppAccessRisk?: boolean } = {}
): Promise<string> {
  const { token } = await call<{ token: string }>('request_integrity_token', {
    clientData: encodeClientData(clientData),
    optOutAppAccessRisk: options.optOutAppAccessRisk ?? false
  })
  return token
}

/** A Classic Play Integrity token for a server nonce (base64url, 16 to 499 bytes decoded). */
export async function requestClassicIntegrityToken(
  nonce: string,
  options: { cloudProjectNumber?: number } = {}
): Promise<string> {
  if (!nonce) throw invalid('nonce must not be empty')
  checkProject(options.cloudProjectNumber)
  const { token } = await call<{ token: string }>('request_classic_integrity_token', {
    nonce,
    cloudProjectNumber: options.cloudProjectNumber
  })
  return token
}

/**
 * Shows a Play Integrity remediation dialog for a token your server judged, or for a remediable
 * error (`error.errorId`) from this app session.
 */
export async function showRemediationDialog(
  kind: RemediationKind,
  from: { token: string } | { errorId: string }
): Promise<DialogResult> {
  const args = 'token' in from ? { token: from.token } : { errorId: from.errorId }
  const { result } = await call<{ result: DialogResult }>('show_remediation_dialog', { kind, ...args })
  return result
}
