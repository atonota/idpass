// Example account data screen: the owner downloads the own data, asks for the deletion of the account
// and takes that request back in time. It only wires existing idpass code together:
//   AccountExport builds the JSON file from the Keycloak Account API with the owner's own token.
//   OwnDeletionRequests records and cancels the deletion request inside the shared account lock.
// The account always comes from the verified token on the server. A subject in the form must be the same one.
// Nothing here approves or deletes an account. ApprovedAccountDeletion in deletion.mjs owns that.
// No token or other secret is ever written into the page.
import {AccountExport, KeycloakAccountExportSource} from '@atonota/idpass/account/export'
import {OwnDeletionRequests} from '@atonota/idpass/deletion-requests'

export const PAGE_PATH = '/account-data'
export const EXPORT_PATH = '/account-data/export'
export const DELETE_PATH = '/account-data/delete'
export const CANCEL_PATH = '/account-data/cancel'

const SIGN_IN_NEEDED = 'Bu sayfayı görmek için giriş yapın.'
const SIGN_IN_AGAIN = 'Bu işlem için yeniden giriş yapın. Sonra aynı düğmeye yeniden basın.'
const OTHER_ACCOUNT = 'Başka bir hesabın verisi için işlem yapılamaz.'
const SERVICE_DOWN = 'Hesap bilgisi şu anda okunamıyor. Biraz sonra yeniden deneyin.'
const REQUESTED = 'Silme talebiniz alındı.'
const CANCELLED = 'Silme talebiniz geri alındı. Hesabınız açık kalır.'
const KEPT = {
  'not-requested': 'Açık bir silme talebiniz yok. Hesabınız açık kalır.',
  'request-changed': 'Silme talebiniz bu sayfa açıldıktan sonra değişti. Sayfayı yenileyip yeniden deneyin.',
  'too-late': 'İptal süresi doldu. Silme talebi artık geri alınamaz.',
}
const SESSION_ERRORS = new Set(['Geçersiz oturum', 'Oturum doğrulanamadı', 'Oturum değişti'])

const escapeHtml = value => String(value).replace(/[&<>"']/g, ch => (
  {'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch]
))

const STYLE = `
  :root {
    --font: Outfit, system-ui, sans-serif; --text-size: 1rem; --small-size: 0.875rem;
    --color-text: #1d2a26; --color-muted: #4a5a55; --color-page: #f3f5f2; --color-surface: #ffffff;
    --color-action: #23574a; --color-action-hover: #1a4238; --color-on-action: #ffffff;
    --color-danger: #8a2c1d; --color-danger-hover: #6e2216;
    --space: 1rem; --gap: 0.75rem; --radius: 0.5rem; --hit: 2.75rem;
    --motion: 160ms cubic-bezier(.65, 0, .35, 1);
  }
  body { margin: 0; padding: var(--space); font: var(--text-size)/1.5 var(--font); color: var(--color-text); background: var(--color-page); }
  main { max-width: 40rem; margin: 0 auto; display: grid; gap: var(--space); }
  section { padding: var(--space); background: var(--color-surface); border-radius: var(--radius); }
  form { margin: 0; }
  .note { color: var(--color-muted); font-size: var(--small-size); }
  button { min-height: var(--hit); padding: 0 calc(var(--space) * 1.25); border: 0; border-radius: var(--radius);
    font: inherit; color: var(--color-on-action); background: var(--color-action); cursor: pointer;
    transition: background-color var(--motion); }
  button:hover { background: var(--color-action-hover); }
  button.danger { background: var(--color-danger); }
  button.danger:hover { background: var(--color-danger-hover); }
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
<title>Hesap verilerim</title>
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

const message = (status, text) => page(status, `<h1>Hesap verilerim</h1>
<p role="alert">${escapeHtml(text)}</p>
<p><a href="${PAGE_PATH}">Hesap verilerime dönün</a></p>`)

// "7 Ocak 2027 Perşembe günü saat 12.00" in the given time zone.
function when(iso, timeZone) {
  const ms = Date.parse(iso)
  const day = new Intl.DateTimeFormat('tr-TR', {day: 'numeric', month: 'long', year: 'numeric', weekday: 'long', timeZone}).format(ms)
  const hour = new Intl.DateTimeFormat('tr-TR', {hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZone}).format(ms)
  return `${day} günü saat ${hour.replace(':', '.')}`
}

function render(state, {notice, timeZone, now}) {
  let deletion
  if (state.status === 'pending') {
    deletion = '<p>Hesabınız için açık bir silme talebi var.</p>'
    if (!state.cancelBefore) {
      deletion += '<p class="note">İptal süresi okunamadı.</p>'
    } else if (now < Date.parse(state.cancelBefore)) {
      deletion += `<p>Talebinizi <time datetime="${escapeHtml(state.cancelBefore)}">${escapeHtml(when(state.cancelBefore, timeZone))}</time> zamanına kadar geri alabilirsiniz.</p>
<form method="post" action="${CANCEL_PATH}"><input type="hidden" name="requestedAt" value="${escapeHtml(state.requestedAt)}"><button type="submit">Silme talebini geri al</button></form>`
    } else if (notice !== KEPT['too-late']) {
      deletion += `<p class="note">${KEPT['too-late']}</p>`
    }
    deletion += '<p class="note">Hesap yalnız talep onaylanınca ve iptal süresi dolunca silinir.</p>'
  } else {
    deletion = `<p>Hesabınızın silinmesini isteyebilirsiniz. Talebi süre dolmadan geri alabilirsiniz.</p>
<form method="post" action="${DELETE_PATH}"><button type="submit" class="danger">Hesabımı sil</button></form>`
  }
  return `<h1>Hesap verilerim</h1>
<p role="status" aria-live="polite">${notice ? escapeHtml(notice) : ''}</p>
<section aria-labelledby="export-title">
<h2 id="export-title">Verimi indir</h2>
<p>Profilinizi ve uygulamalara verdiğiniz izinleri bir dosya olarak indirin. Dosyada parolanız yer almaz.</p>
<form method="post" action="${EXPORT_PATH}"><button type="submit">Verimi indir</button></form>
</section>
<section aria-labelledby="delete-title">
<h2 id="delete-title">Hesabımı sil</h2>
${deletion}
</section>`
}

function bearer(request) {
  const match = /^Bearer ([^\s]+)$/.exec(request.headers.get('authorization') ?? '')
  return match ? match[1] : ''
}

async function form(request) {
  const type = (request.headers.get('content-type') ?? '').split(';', 1)[0].trim().toLowerCase()
  if (type !== 'application/x-www-form-urlencoded') return new URLSearchParams()
  return new URLSearchParams(await request.text())
}

// Only a non-empty field is passed on. The classes refuse a subject that is not the token owner.
const optional = (fields, name) => fields.get(name) || undefined

// Maps a refusal of the idpass classes to a page. Anything else is a service fault.
function refusal(error) {
  if (error instanceof TypeError || SESSION_ERRORS.has(error?.message) || error?.message === 'Kullanıcı bulunamadı') {
    return message(401, SIGN_IN_NEEDED)
  }
  if (error?.code === 'REAUTH_REQUIRED' || error?.message === 'Yeniden giriş gerekli') return message(401, SIGN_IN_AGAIN)
  if (error?.message === 'Başka hesap için işlem yapılamaz') return message(403, OTHER_ACCOUNT)
  return null
}

// Builds the request handler. Every connection is a trusted server connection:
//   verifyAccessToken(token) checks the owner's token. Use KeycloakEntryVerifier in production.
//   deletionProvider is the {issuer, read, update} connection that OwnDeletionRequests documents.
//   withAccountLock is the same per-account lock that the deletion job takes.
export function createAccountData({
  baseUrl, realm, audience = 'idpass-account', cancelWindowMs, timeZone = 'Europe/Istanbul',
  verifyAccessToken, deletionProvider, withAccountLock, fetch = globalThis.fetch, now = () => Date.now(),
} = {}) {
  const exporter = new AccountExport({
    verifyAccessToken, audience, now, source: new KeycloakAccountExportSource({baseUrl, realm, fetch}),
  })
  const requests = new OwnDeletionRequests({
    verifyAccessToken, provider: deletionProvider, withAccountLock, audience, cancelWindowMs, now,
  })

  async function show(token, notice, status = 200) {
    const state = await requests.status({token})
    if (state.status === 'gone') return message(401, SIGN_IN_NEEDED)
    return page(status, render(state, {notice, timeZone, now: now()}))
  }

  const actions = {
    [PAGE_PATH]: async token => show(token),
    [EXPORT_PATH]: async (token, fields) => {
      const file = await exporter.export({token, subject: optional(fields, 'subject')})
      return new Response(file.body, {
        status: 200,
        headers: {
          'content-type': file.mediaType,
          'content-disposition': `attachment; filename="${file.filename}"`,
          'cache-control': 'no-store',
          'referrer-policy': 'no-referrer',
          'x-content-type-options': 'nosniff',
        },
      })
    },
    [DELETE_PATH]: async (token, fields) => {
      await requests.request({token, subject: optional(fields, 'subject')})
      return show(token, REQUESTED)
    },
    [CANCEL_PATH]: async (token, fields) => {
      const subject = optional(fields, 'subject')
      const values = fields.getAll('requestedAt')
      const [requestedAt] = values
      const timestamp = Date.parse(requestedAt)
      if (values.length !== 1 || !Number.isFinite(timestamp) || new Date(timestamp).toISOString() !== requestedAt) {
        // Preserve session and ownership checks without ever cancelling an unspecified request.
        await requests.status({token, subject})
        return message(400, 'Silme talebinin tarihi geçersiz. Sayfayı yenileyip yeniden deneyin.')
      }
      const result = await requests.cancel({token, subject, requestedAt})
      if (result.status === 'gone') return message(401, SIGN_IN_NEEDED)
      if (result.status === 'cancelled') return show(token, CANCELLED)
      return show(token, KEPT[result.reason] ?? KEPT['not-requested'], result.reason === 'not-requested' ? 200 : 409)
    },
  }

  return async function handle(request) {
    const {pathname} = new URL(request.url)
    const action = Object.hasOwn(actions, pathname) ? actions[pathname] : null
    if (!action) return message(404, 'Sayfa bulunamadı.')
    const allowed = pathname === PAGE_PATH ? 'GET' : 'POST'
    if (request.method !== allowed) {
      const response = message(405, 'Bu işlem desteklenmiyor.')
      response.headers.set('allow', allowed)
      return response
    }
    const token = bearer(request)
    if (!token) return message(401, SIGN_IN_NEEDED)
    try {
      return await action(token, allowed === 'POST' ? await form(request) : new URLSearchParams())
    } catch (error) {
      return refusal(error) ?? message(502, SERVICE_DOWN)
    }
  }
}
