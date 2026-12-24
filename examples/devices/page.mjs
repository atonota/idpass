// Example account center screen: the account's devices, a "Kapat" button for each other device,
// and the sign-in history under them. It only wires existing idpass code together:
//   SecurityCenter.closeDevice ends the sessions of one other device through the Keycloak Account API.
//   LoginHistory reads the LOGIN events Keycloak keeps.
// The request must carry the owner's own access token as "Authorization: Bearer ...".
// No token, session id or service key is ever written into the page.
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {LoginHistory} from '@atonota/idpass/history'
import {KeycloakAccountDevices, KeycloakSignInAlerts, SecurityCenter} from '@atonota/idpass/account/security-center'

export const PAGE_PATH = '/devices'
export const CLOSE_PATH = '/devices/close'

const SIGN_IN_NEEDED = 'Bu sayfayı görmek için giriş yapın.'
const SERVICE_DOWN = 'Cihaz listesi şu anda okunamıyor. Biraz sonra yeniden deneyin.'
const HISTORY_DOWN = 'Giriş geçmişi şu anda okunamıyor.'
const NO_DEVICE = 'Cihaz seçilmedi.'
const NOT_FOUND = 'Bu cihaz bulunamadı. Cihaz daha önce kapatılmış olabilir.'
const SESSION_ERRORS = new Set(['Geçersiz oturum', 'Oturum doğrulanamadı', 'Başka hesap için işlem yapılamaz'])

const escapeHtml = value => String(value).replace(/[&<>"']/g, ch => (
  {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch]
))

const STYLE = `
  :root {
    --font: Outfit, system-ui, sans-serif; --text-size: 1rem; --small-size: 0.875rem;
    --color-text: #1f2a2e; --color-muted: #4b5a5f; --color-page: #f4f6f5; --color-surface: #ffffff;
    --color-action: #8a2c1d; --color-action-hover: #6e2216; --color-on-action: #ffffff;
    --space: 1rem; --gap: 0.75rem; --radius: 0.5rem; --hit: 2.75rem;
    --motion: 160ms cubic-bezier(.65, 0, .35, 1);
  }
  body { margin: 0; padding: var(--space); font: var(--text-size)/1.5 var(--font); color: var(--color-text); background: var(--color-page); }
  main { max-width: 40rem; margin: 0 auto; }
  ul { list-style: none; margin: 0; padding: 0; display: grid; gap: var(--gap); }
  .device { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: var(--gap);
    padding: var(--space); background: var(--color-surface); border-radius: var(--radius); }
  .device form { margin: 0; }
  .note, .sign-in { color: var(--color-muted); }
  .note { font-size: var(--small-size); }
  button { min-height: var(--hit); padding: 0 calc(var(--space) * 1.25); border: 0; border-radius: var(--radius);
    font: inherit; color: var(--color-on-action); background: var(--color-action); cursor: pointer;
    transition: background-color var(--motion); }
  button:hover { background: var(--color-action-hover); }
  /* Keyboard focus is an underline, not a ring around the button. */
  button:focus-visible { outline: none; text-decoration: underline; text-decoration-thickness: 0.2em; text-underline-offset: 0.25em; }
  @media (forced-colors: active) { button:focus-visible { outline: 2px solid CanvasText; } }
  @media (prefers-reduced-motion: reduce) { button { transition: none; } }
`

function document(body) {
  return `<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Cihazlarım</title>
<style>${STYLE}</style>
</head>
<body>
<main>
${body}
</main>
</body>
</html>
`
}

const HEADERS = Object.freeze({
  'content-type': 'text/html; charset=utf-8',
  'cache-control': 'no-store',
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
  'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
})

const page = (status, body) => new Response(document(body), {status, headers: HEADERS})

const message = (status, text) => page(status, `<h1>Cihazlarım</h1>
<p role="alert">${escapeHtml(text)}</p>
<p><a href="${PAGE_PATH}">Cihaz listesine dönün</a></p>`)

function deviceRow(device) {
  const name = `<span><strong>${escapeHtml(device.label)}</strong>`
  if (device.current) {
    return `<li class="device">${name}<br><span class="note">Bu cihaz. Bu cihazdan çıkış yaparak kapatabilirsiniz.</span></span></li>`
  }
  if (device.canClose === false) {
    return `<li class="device">${name}<br><span class="note">Cihaz kimliği eksik. Bu oturumu buradan kapatamazsınız.</span></span></li>`
  }
  return `<li class="device">${name}</span>
<form method="post" action="${CLOSE_PATH}"><button type="submit" name="deviceId" value="${escapeHtml(device.id)}">Kapat</button></form></li>`
}

function render({view, history, notice}) {
  // A row with id null only groups alerts of sessions that already ended. It is not a device to close.
  const devices = view.devices.filter(device => device.id !== null)
  const signIns = history === null
    ? `<p class="note">${HISTORY_DOWN}</p>`
    : `<ul>${history.map(entry => `<li class="sign-in"><time datetime="${escapeHtml(entry.time)}">${escapeHtml(entry.when)}</time>: ${escapeHtml(entry.device)}</li>`).join('\n')}</ul>`
  return `<h1>Cihazlarım</h1>
<p role="status" aria-live="polite">${notice ? escapeHtml(notice) : ''}</p>
<p>Bir cihazı kaybettiyseniz o cihazın yanındaki "Kapat" düğmesine basın. Diğer cihazlarınız açık kalır.</p>
<ul>${devices.map(deviceRow).join('\n')}</ul>
<h2>Giriş geçmişi</h2>
${signIns}`
}

function bearer(request) {
  const match = /^Bearer ([^\s]+)$/.exec(request.headers.get('authorization') ?? '')
  return match ? match[1] : ''
}

// Builds the request handler. Every connection is an existing idpass class:
//   verifyAccessToken(token) checks the owner's token. Use KeycloakEntryVerifier in production.
//   serviceToken() returns a Keycloak service account token with view-events for the sign-in events.
export function createDeviceCenter({
  baseUrl, realm, audience = 'idpass-account', timeZone = 'Europe/Istanbul', verifyAccessToken, serviceToken,
  fetch = globalThis.fetch,
} = {}) {
  const center = new SecurityCenter({
    verifyAccessToken,
    devices: new KeycloakAccountDevices({baseUrl, realm, fetch}),
    alerts: new KeycloakSignInAlerts({baseUrl, realm, accessToken: serviceToken, fetch}),
    audience,
  })
  const history = new LoginHistory({keycloak: new KeycloakAdmin({url: baseUrl, realm, token: serviceToken, fetch}), timeZone})

  // A broken history must not hide the device list. The page says so instead.
  async function signIns(token) {
    try { return await history.forToken(token) } catch { return null }
  }

  async function load(token) {
    try {
      return await center.load({token})
    } catch (error) {
      if (SESSION_ERRORS.has(error?.message)) return null
      throw error
    }
  }

  async function show(token) {
    const view = await load(token)
    if (!view) return message(401, SIGN_IN_NEEDED)
    return page(200, render({view, history: await signIns(token)}))
  }

  async function close(request, token) {
    // The owner's token is checked before the form is read.
    const before = await load(token)
    if (!before) return message(401, SIGN_IN_NEEDED)
    let deviceId = ''
    if ((request.headers.get('content-type') ?? '').startsWith('application/x-www-form-urlencoded')) {
      deviceId = new URLSearchParams(await request.text()).get('deviceId') ?? ''
    }
    if (!deviceId) return message(400, NO_DEVICE)
    const label = before.devices.find(device => device.id === deviceId)?.label
    let view
    try {
      view = await center.closeDevice({token, deviceId})
    } catch (error) {
      if (error?.code === 'DEVICE_NOT_FOUND' || error instanceof TypeError) return message(404, NOT_FOUND)
      if (error?.code === 'CURRENT_DEVICE') return message(409, error.message)
      if (SESSION_ERRORS.has(error?.message)) return message(401, SIGN_IN_NEEDED)
      throw error
    }
    const notice = `"${label}" kapatıldı. Diğer cihazlarınız açık kaldı.`
    return page(200, render({view, history: await signIns(token), notice}))
  }

  return async function handle(request) {
    const {pathname} = new URL(request.url)
    if (pathname !== PAGE_PATH && pathname !== CLOSE_PATH) return message(404, 'Sayfa bulunamadı.')
    const allowed = pathname === PAGE_PATH ? 'GET' : 'POST'
    if (request.method !== allowed) {
      const response = message(405, 'Bu işlem desteklenmiyor.')
      response.headers.set('allow', allowed)
      return response
    }
    const token = bearer(request)
    if (!token) return message(401, SIGN_IN_NEEDED)
    try {
      return pathname === PAGE_PATH ? await show(token) : await close(request, token)
    } catch {
      return message(502, SERVICE_DOWN)
    }
  }
}
