// The example page: a sign-in button and a readable list of the safe sign-in log.
import {fromFrappe} from '@atonota/idpass/frappe'

export const AUDIT_KEY = 'idpass-login-audit'
const LIMIT = 20
// Only these three fields are ever kept. Anything else from a caller is dropped.
const CODE = /^[a-z_]{1,64}$/
const REQUEST_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/

const SUCCESS = 'Giriş başarılı'
const FAILURE = 'Giriş başarısız'
const NO_REQUEST = 'İstek numarası yok'
const FAILED_START = 'Giriş başlatılamadı. Düğmeye basarak yeniden deneyin.'

// Returns a new row with the allowed fields, or undefined when the code is not safe.
function safeRow(entry, at) {
  if (!entry || typeof entry !== 'object' || typeof entry.code !== 'string' || !CODE.test(entry.code)) return undefined
  const row = {at, code: entry.code}
  if (typeof entry.transactionId === 'string' && REQUEST_ID.test(entry.transactionId)) row.transactionId = entry.transactionId
  return row
}

function readRows(storage) {
  try {
    const saved = JSON.parse(storage.getItem(AUDIT_KEY) ?? '[]')
    if (!Array.isArray(saved)) return []
    return saved.flatMap(item => {
      if (typeof item?.at !== 'string' || !TIME.test(item.at)) return []
      const row = safeRow(item, item.at)
      return row ? [row] : []
    }).slice(0, LIMIT)
  } catch {
    return []
  }
}

// Keycloak is the keycloak-js class. config holds url, realm and clientId from the app settings.
// boot is frappe.boot. It sets only the display language, never the identity.
export function mountAudit(Keycloak, {
  config, boot, window = globalThis.window, storage = window.sessionStorage,
  log = entry => console.info('idpass giriş kaydı', entry), now = () => new Date(),
}) {
  const {document} = window
  const status = document.getElementById('status')
  const signIn = document.getElementById('sign-in')
  const list = document.getElementById('audit')
  const empty = document.getElementById('empty')
  let rows = readRows(storage)

  function render() {
    list.replaceChildren(...rows.map(row => {
      const item = document.createElement('li')
      item.dataset.result = row.code === 'login_succeeded' ? 'success' : 'failure'
      const title = document.createElement('strong')
      title.textContent = row.code === 'login_succeeded' ? SUCCESS : FAILURE + ' (' + row.code + ')'
      const request = document.createElement('span')
      request.textContent = row.transactionId ? 'İstek numarası: ' + row.transactionId : NO_REQUEST
      const time = document.createElement('time')
      time.setAttribute('datetime', row.at)
      time.textContent = new Date(row.at).toLocaleString('tr-TR')
      item.append(title, request, time)
      return item
    }))
    empty.hidden = rows.length > 0
  }

  // idpass already removes unsafe fields. The page checks again before it stores or shows a row.
  function record(entry) {
    const row = safeRow(entry, now().toISOString())
    if (!row) return
    const {code, transactionId} = row
    try { log(Object.freeze(transactionId ? {code, transactionId} : {code})) } catch {}
    rows = [row, ...rows].slice(0, LIMIT)
    try { storage.setItem(AUDIT_KEY, JSON.stringify(rows)) } catch {}
    render()
  }

  // keycloak-js removes callback parameters during init. Keep only a boolean, never the URL.
  const returning = (() => {
    const url = new URL(window.location.href)
    return [url.searchParams, new URLSearchParams(url.hash.slice(1))].some(params =>
      Boolean(params.get('state') && (params.get('code') || params.get('error'))))
  })()
  let recorded = false
  function loginRecord(entry) {
    recorded = true
    if (returning && !REQUEST_ID.test(entry.transactionId ?? '')) {
      record({code: entry.code, transactionId: globalThis.crypto.randomUUID()})
    } else {
      record(entry)
    }
  }

  const adapter = new Keycloak(config)
  const auth = fromFrappe(adapter, boot, {
    returnTo: window.location.origin + '/', errorLog: loginRecord, sessionLog: loginRecord,
  })

  const button = document.createElement('button')
  button.type = 'button'
  button.textContent = 'idpass ile oturum aç'
  button.addEventListener('click', () => {
    status.textContent = ''
    auth.login().catch(() => { status.textContent = FAILED_START })
  })
  signIn.replaceChildren(button)
  render()

  const ready = auth.start().catch(() => {}).then(() => {
    // A rejected code exchange can yield an expired session without an error hook payload.
    if (returning && !recorded && auth.state.status === 'expired' && auth.state.reason === 'session-expired') {
      loginRecord({code: 'session_expired'})
    }
    signIn.hidden = auth.state.authenticated
  })
  return {auth, ready, record}
}
