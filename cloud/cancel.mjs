// Ends an add-on, such as the brand package, at the end of the paid period.
// The account keeps the add-on until that moment. Later periods carry no charge for it.
// Every time is a UTC instant. The end comes from the stored period, never from a local calendar day.
// Nothing here closes a user account or takes a payment.

const ID = /^[A-Za-z0-9._~-]{1,128}$/
// Strict UTC instant. A time without a zone would be read as local time.
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/

function cleanId(value, message) {
  if (typeof value !== 'string' || !ID.test(value) || value === '.' || value === '..') throw new TypeError(message)
  return value
}

function instant(value, Failure = Error) {
  if (typeof value !== 'string' || !INSTANT.test(value)) throw new Failure('Geçersiz zaman')
  const ms = Date.parse(value)
  // A day that does not exist, such as 30 February, must not roll over to another day.
  if (!Number.isFinite(ms) || new Date(ms).toISOString().slice(0, 19) !== value.slice(0, 19)) throw new Failure('Geçersiz zaman')
  return ms
}

function addonsOf(subscription, Failure = Error) {
  const addons = subscription?.addons
  if (!addons || typeof addons !== 'object' || Array.isArray(addons)) throw new Failure('Geçersiz abonelik verisi')
  for (const [name, line] of Object.entries(addons)) {
    if (name === '__proto__' || !ID.test(name) || !line || typeof line !== 'object' ||
        !Number.isSafeInteger(line.monthly) || line.monthly < 0) {
      throw new Failure('Geçersiz abonelik verisi')
    }
    if (line.cancelAt !== undefined) instant(line.cancelAt, Failure)
  }
  return addons
}

// The add-on charges of the period that starts at periodStart. Amounts are whole minor units, for example kuruş.
// An add-on whose end is at or before the start of the period costs nothing in it.
export function periodCharges(subscription, periodStart) {
  const start = instant(periodStart, TypeError)
  const lines = {}
  let total = 0
  for (const [name, line] of Object.entries(addonsOf(subscription, TypeError))) {
    const ended = line.cancelAt !== undefined && instant(line.cancelAt, TypeError) <= start
    lines[name] = ended ? 0 : line.monthly
    total += lines[name]
    if (!Number.isSafeInteger(total)) throw new TypeError('Toplam tutar sınırı aşıyor')
  }
  return Object.freeze({total, lines: Object.freeze(lines)})
}

// Whether the account may still use the add-on at the UTC instant at, given in milliseconds.
// A cancelled add-on stays open until its end and closes exactly at that moment.
export function addonActive(subscription, addon, at) {
  if (cleanId(addon, 'Geçersiz ek hizmet') === '__proto__') throw new TypeError('Geçersiz ek hizmet')
  if (!Number.isFinite(at)) throw new TypeError('Geçersiz zaman')
  const addons = addonsOf(subscription, TypeError)
  if (!Object.hasOwn(addons, addon)) return false
  const line = addons[addon]
  return line.cancelAt === undefined || at < instant(line.cancelAt, TypeError)
}

// verifyAccessToken(token) is the server's trusted check of a Keycloak access token: signature, expiry and type.
// It resolves to the verified claims {iss, aud, sub}.
//
// authorize({subject, account}) resolves to true only when Keycloak gives this user the billing right of the account.
//
// subscriptions is the server's trusted subscription store:
//   read({account})                      null, or {account, periodEnd, addons: {[name]: {monthly, cancelAt?}}}
//   scheduleCancel({account, addon, cancelAt})
//                                        one atomic step. It sets cancelAt on an add-on that has none yet.
//                                        It resolves to true when it changed the add-on, otherwise false.
export class AddonCancellation {
  #verify
  #authorize
  #subscriptions
  #issuer
  #audience
  #now

  constructor({verifyAccessToken, authorize, subscriptions, issuer, audience, now = () => Date.now()} = {}) {
    if (typeof verifyAccessToken !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
    if (typeof authorize !== 'function') throw new TypeError('Geçersiz yetki denetimi')
    if (!subscriptions || typeof subscriptions.read !== 'function' || typeof subscriptions.scheduleCancel !== 'function') {
      throw new TypeError('Geçersiz abonelik kaydı')
    }
    if (typeof issuer !== 'string' || issuer === '') throw new TypeError('Geçersiz kimlik sağlayıcı')
    if (typeof audience !== 'string' || audience === '') throw new TypeError('Geçersiz hedef uygulama')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#verify = verifyAccessToken
    this.#authorize = authorize
    this.#subscriptions = subscriptions
    this.#issuer = issuer
    this.#audience = audience
    this.#now = now
  }

  // The subject comes from the verified token only.
  async #caller(token) {
    let claims
    try {
      claims = await this.#verify(token)
    } catch {
      throw new Error('Oturum doğrulanamadı')
    }
    if (!claims || typeof claims !== 'object' || claims.iss !== this.#issuer) throw new Error('Oturum doğrulanamadı')
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    if (!audiences.includes(this.#audience)) throw new Error('Oturum doğrulanamadı')
    if (typeof claims.sub !== 'string' || !ID.test(claims.sub)) throw new Error('Oturum doğrulanamadı')
    return claims.sub
  }

  async #read(account) {
    let row
    try {
      row = await this.#subscriptions.read({account})
    } catch {
      throw new Error('Abonelik kaydı yanıt vermedi')
    }
    if (row === null) return null
    if (!row || typeof row !== 'object' || row.account !== account) throw new Error('Geçersiz abonelik verisi')
    return {periodEnd: row.periodEnd, end: instant(row.periodEnd), addons: addonsOf(row)}
  }

  // input is {token, account, addon}. The add-on stays until the end of the current period.
  // Asking again returns the saved end and never moves it.
  async cancel({token, account, addon} = {}) {
    if (typeof token !== 'string' || token === '') throw new TypeError('Geçersiz oturum')
    cleanId(account, 'Geçersiz hesap')
    cleanId(addon, 'Geçersiz ek hizmet')

    const subject = await this.#caller(token)
    let allowed
    try {
      allowed = await this.#authorize({subject, account})
    } catch {
      throw new Error('Yetki denetlenemedi')
    }
    if (allowed !== true) throw new Error('Bu işlem için yetkiniz yok')

    const current = await this.#read(account)
    if (current === null) throw new Error('Abonelik bulunamadı')
    const line = Object.hasOwn(current.addons, addon) ? current.addons[addon] : undefined
    if (!line) throw new Error('Ek hizmet bulunamadı')
    const answer = (created, cancelAt) => Object.freeze({status: 'scheduled', created, account, addon, cancelAt})
    if (line.cancelAt !== undefined) return answer(false, line.cancelAt)

    // A period that has already ended must be renewed first. Its end is not the end of the paid time any more.
    const now = this.#now()
    if (!Number.isFinite(now)) throw new Error('Geçersiz saat')
    if (now >= current.end) throw new Error('Dönem bilgisi güncel değil')

    const cancelAt = new Date(current.end).toISOString()
    let changed
    try {
      changed = await this.#subscriptions.scheduleCancel({account, addon, cancelAt})
    } catch {
      throw new Error('Abonelik kaydı yanıt vermedi')
    }
    const saved = await this.#read(account)
    const savedAt = saved?.addons?.[addon]?.cancelAt
    if (savedAt === undefined) throw new Error('İptal kaydedilemedi')
    // Another approved request may have saved the same end first.
    return answer(changed === true && savedAt === cancelAt, savedAt)
  }
}
