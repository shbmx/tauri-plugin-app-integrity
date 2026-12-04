import {
  AppIntegrityError,
  attest,
  getSupport,
  resetKey,
  showRemediationDialog,
} from 'tauri-plugin-app-integrity-api'

const status = document.querySelector<HTMLParagraphElement>('#status')!
const log = document.querySelector<HTMLPreElement>('#log')!
let lastErrorId: string | undefined

function write(label: string, value: unknown) {
  log.textContent = `${label}\n${JSON.stringify(value, null, 2)}\n\n${log.textContent ?? ''}`
}

function report(label: string, e: unknown) {
  const error = AppIntegrityError.from(e)
  lastErrorId = error.errorId ?? lastErrorId
  write(`${label} failed`, { code: error.code, platformCode: error.platformCode, errorId: error.errorId, message: error.message })
}

// A real app gets the challenge from its server and builds client data the server can rebuild.
function sampleClientData(): string {
  const challenge = crypto.randomUUID()
  return `example/v1\nPOST\n/api/scores\n${challenge}`
}

getSupport()
  .then((s) => { status.textContent = `platform: ${s.platform}, App Attest: ${s.appAttest}, Play Integrity: ${s.playIntegrity}` })
  .catch((e) => report('getSupport', e))

document.querySelector('#attest')!.addEventListener('click', () => {
  attest(sampleClientData()).then((r) => write('attest', r)).catch((e) => report('attest', e))
})

document.querySelector('#reset')!.addEventListener('click', () => {
  resetKey().then(() => write('resetKey', 'done')).catch((e) => report('resetKey', e))
})

document.querySelector('#dialog')!.addEventListener('click', () => {
  if (lastErrorId === undefined) {
    write('showRemediationDialog', 'No remediable error yet: a failed attest with an errorId enables this.')
    return
  }
  showRemediationDialog('GET_INTEGRITY', { errorId: lastErrorId })
    .then((r) => write('showRemediationDialog', r))
    .catch((e) => report('showRemediationDialog', e))
})
