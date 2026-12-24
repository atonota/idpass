// Selects sign-in help links strictly from verified records while keeping general support available.
// User-supplied addresses, query parameters and visual theme tokens never enter the help resolution.

const ORG_KEY = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/
const SUPPORTED_LOCALES = /^(?:tr|en|ar)(?:[-_][A-Za-z0-9]+)*$/i
const CONTROL_OR_SPACE = /[\u0000-\u0020\u007f]/
const CREDENTIAL_FIELD = /^(?:password|passcode|pwd|secret|clientsecret|token|accesstoken|idtoken|refreshtoken|code|otp|session|sid)$/i
const SECRET_PARAM = /^(?:password|passcode|pwd|secret|clientsecret|token|accesstoken|idtoken|refreshtoken|code|otp|session|sid|auth|key)$/i

const HELP_LABELS = Object.freeze({
  tr: Object.freeze({
    title: 'Giriş yardımı',
    general: 'Genel destek',
    organization: 'Kurum giriş yardımı',
  }),
  en: Object.freeze({
    title: 'Sign-in help',
    general: 'General support',
    organization: 'Organization sign-in help',
  }),
  ar: Object.freeze({
    title: 'مساعدة تسجيل الدخول',
    general: 'الدعم العام',
    organization: 'مساعدة تسجيل الدخول للمؤسسة',
  }),
})

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return (proto === Object.prototype || proto === null) && Object.getOwnPropertySymbols(value).length === 0
}

function hasCredentialField(value) {
  if (!value || typeof value !== 'object') return false
  return Object.keys(value).some(key => CREDENTIAL_FIELD.test(key.replace(/[_-\s]/g, '')))
}

function hasThemeField(value) {
  if (!value || typeof value !== 'object') return false
  return Object.hasOwn(value, 'theme') || Object.hasOwn(value, 'tokens')
}

function normalizeLocale(locale) {
  if (typeof locale === 'string' && SUPPORTED_LOCALES.test(locale.trim())) {
    return locale.trim().slice(0, 2).toLowerCase()
  }
  return 'tr'
}

function verifiedHelpUrl(value, message) {
  if (typeof value !== 'string') throw new TypeError(message)
  const trimmed = value.trim()
  if (!trimmed || CONTROL_OR_SPACE.test(trimmed) || /["'<>\\]/.test(trimmed)) {
    throw new TypeError(message)
  }
  let url
  try {
    url = new URL(trimmed)
  } catch {
    throw new TypeError(message)
  }
  if (url.protocol !== 'https:' || url.username || url.password ||
      !url.hostname || !/^[A-Za-z0-9.-]+$/.test(url.hostname) ||
      url.hostname.startsWith('.') || url.hostname.endsWith('.')) {
    throw new TypeError(message)
  }
  for (const key of url.searchParams.keys()) {
    if (SECRET_PARAM.test(key.replace(/[_-\s]/g, ''))) {
      throw new TypeError(message)
    }
  }
  return url.href
}

function parsePropertiesText(text) {
  const entries = {}
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line || line.startsWith('#')) continue
    const sep = line.indexOf('=')
    if (sep <= 0) continue
    entries[line.slice(0, sep).trim()] = line.slice(sep + 1).trim()
  }
  return entries
}

export class LoginHelp {
  static DEFAULT_GENERAL_URL = 'https://destek.idpass.local/giris'
  static PROPERTY_PREFIX = 'atLoginHelp.'

  #general
  #organizations

  constructor(config) {
    if (!isPlainObject(config)) throw new TypeError('Geçersiz giriş yardımı yapılandırması')
    if (hasCredentialField(config)) throw new TypeError('Arayüz parola veya kimlik bilgisi almaz')
    if (hasThemeField(config)) throw new TypeError('Tema yapılandırması görsel katmanda tutulmalıdır')

    const {general, organizations = {}} = config
    const generalUrl = verifiedHelpUrl(general, 'Geçersiz genel destek adresi')
    if (!isPlainObject(organizations)) throw new TypeError('Geçersiz kurum yardım kaydı')

    const entries = new Map()
    for (const [rawKey, rawEntry] of Object.entries(organizations)) {
      const key = LoginHelp.parseKey(rawKey)
      let rawUrl
      if (typeof rawEntry === 'string') {
        rawUrl = rawEntry
      } else if (isPlainObject(rawEntry)) {
        if (hasCredentialField(rawEntry)) throw new TypeError('Arayüz parola veya kimlik bilgisi almaz')
        if (hasThemeField(rawEntry)) throw new TypeError('Tema yapılandırması görsel katmanda tutulmalıdır')
        if (Object.keys(rawEntry).some(field => field !== 'url')) {
          throw new TypeError('Geçersiz kurum yardım kaydı')
        }
        rawUrl = rawEntry.url
      } else {
        throw new TypeError('Geçersiz kurum yardım kaydı')
      }
      entries.set(key, verifiedHelpUrl(rawUrl, 'Geçersiz kurum destek adresi'))
    }

    this.#general = generalUrl
    this.#organizations = entries
    Object.freeze(this)
  }

  static DEFAULT = new LoginHelp({general: LoginHelp.DEFAULT_GENERAL_URL})

  static parseKey(value) {
    if (typeof value !== 'string') throw new TypeError('Geçersiz kurum anahtarı')
    const key = value.trim()
    if (!key || key === 'default' || !ORG_KEY.test(key)) {
      throw new TypeError('Geçersiz kurum anahtarı')
    }
    return key
  }

  static fromProperties(source) {
    const props = typeof source === 'string'
      ? parsePropertiesText(source)
      : (isPlainObject(source) ? source : null)
    if (!props) throw new TypeError('Geçersiz tema özellikleri')

    let general
    const organizations = {}
    for (const [name, value] of Object.entries(props)) {
      if (!name.startsWith(LoginHelp.PROPERTY_PREFIX)) continue
      const suffix = name.slice(LoginHelp.PROPERTY_PREFIX.length).trim()
      if (suffix === 'default') {
        general = value
      } else {
        organizations[suffix] = value
      }
    }
    return new LoginHelp({general, organizations})
  }

  get generalUrl() { return this.#general }

  organizations() {
    return Object.freeze([...this.#organizations.keys()])
  }

  hasOrganization(key) {
    if (typeof key !== 'string') return false
    const trimmed = key.trim()
    return trimmed !== 'default' && ORG_KEY.test(trimmed) && this.#organizations.has(trimmed)
  }

  // Resolves sign-in help for an optional organization key. Untrusted URLs or unknown keys
  // never appear in the result; only registered verified records are returned.
  resolve(context = {}) {
    if (arguments.length > 1) throw new TypeError('Geçersiz yardım bağlamı')

    let candidateOrg
    let rawLocale
    if (context === undefined) {
      candidateOrg = undefined
    } else if (typeof context === 'string') {
      candidateOrg = context
    } else if (isPlainObject(context)) {
      if (hasCredentialField(context)) throw new TypeError('Arayüz parola veya kimlik bilgisi almaz')
      if (hasThemeField(context)) throw new TypeError('Tema yapılandırması görsel katmanda tutulmalıdır')
      candidateOrg = context.organization
      rawLocale = context.locale
    } else {
      throw new TypeError('Geçersiz yardım bağlamı')
    }

    const locale = normalizeLocale(rawLocale)
    const labels = HELP_LABELS[locale] ?? HELP_LABELS.tr
    const general = Object.freeze({
      kind: 'general',
      label: labels.general,
      url: this.#general,
    })

    let matchedKey = null
    if (typeof candidateOrg === 'string') {
      const trimmed = candidateOrg.trim()
      if (trimmed !== 'default' && ORG_KEY.test(trimmed) && this.#organizations.has(trimmed)) {
        matchedKey = trimmed
      }
    }

    if (!matchedKey) {
      return Object.freeze({
        locale,
        title: labels.title,
        organization: null,
        organizationHelp: null,
        general,
        url: this.#general,
        links: Object.freeze([general]),
      })
    }

    const orgUrl = this.#organizations.get(matchedKey)
    const organizationHelp = Object.freeze({
      kind: 'organization',
      organization: matchedKey,
      label: labels.organization,
      url: orgUrl,
    })
    const links = orgUrl === this.#general
      ? Object.freeze([organizationHelp])
      : Object.freeze([organizationHelp, general])

    return Object.freeze({
      locale,
      title: labels.title,
      organization: matchedKey,
      organizationHelp,
      general,
      url: orgUrl,
      links,
    })
  }
}

// Addresses that never belong to a live service: loopback, IP literals, single-label names and the
// reserved names of RFC 2606, RFC 6761 and RFC 8375. A product link that points to one is a setup mistake.
const RESERVED_SUFFIXES = ['localhost', 'local', 'test', 'example', 'invalid', 'internal', 'lan', 'home.arpa',
  'example.com', 'example.net', 'example.org']

function realServiceUrl(value) {
  const message = 'Gerçek hizmet adresi gerekli'
  let url
  try { url = new URL(value) } catch { throw new TypeError(message) }
  const host = url.hostname.toLowerCase().replace(/\.$/, '')
  if (url.protocol !== 'https:' || url.username || url.password || url.hash ||
      !host.includes('.') || host.startsWith('[') || /^[\d.]+$/.test(host) ||
      RESERVED_SUFFIXES.some(suffix => host === suffix || host.endsWith('.' + suffix))) {
    throw new TypeError(message)
  }
  return url
}

// The sign-in link of the customer area. It names the provider and goes to the account center.
// Every address must be a live service. The provider document must name the same issuer before a link exists.
// fetch is the platform fetch. Tests give a stand-in.
export async function customerSignInLink({provider, issuer, accountCenter, help, locale} = {}, {fetch = globalThis.fetch} = {}) {
  const name = typeof provider === 'string' ? provider.trim() : ''
  if (!name || name.length > 100 || CONTROL_OR_SPACE.test(name.replaceAll(' ', '')) || /[<>"'\\]/.test(name)) {
    throw new TypeError('Geçersiz sağlayıcı adı')
  }
  const pinned = realServiceUrl(issuer)
  if (pinned.href !== issuer || !/^\/realms\/[A-Za-z0-9._-]+$/.test(pinned.pathname)) {
    throw new TypeError('Gerçek hizmet adresi gerekli')
  }
  const href = realServiceUrl(accountCenter ?? issuer + '/account').href
  if (!(help instanceof LoginHelp)) throw new TypeError('Yardım bağlantısı gerekli')
  const links = help.resolve({locale}).links.map(link => {
    realServiceUrl(link.url)
    return Object.freeze({kind: link.kind, label: link.label, url: link.url})
  })

  let document
  try {
    const response = await fetch(issuer + '/.well-known/openid-configuration', {
      redirect: 'error', credentials: 'omit', signal: AbortSignal.timeout(10000),
    })
    document = response.ok ? await response.json() : null
  } catch {
    document = null
  }
  if (document?.issuer !== issuer) throw new Error('Sağlayıcı doğrulanamadı')

  return Object.freeze({provider: name, issuer, href, help: Object.freeze(links)})
}
