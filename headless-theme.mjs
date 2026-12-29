
// Readable labels for the data an app asks Keycloak for. Only these scopes can be explained.
export const SCOPE_TEXT = Object.freeze({
  profile: {
    tr: {label: 'Adınız ve soyadınız', purpose: 'Uygulama sizi adınızla gösterir.'},
    en: {label: 'Your full name', purpose: 'The app shows you by your name.'},
  },
  email: {
    tr: {label: 'E-posta adresiniz', purpose: 'Uygulama size e-posta ile ulaşır.'},
    en: {label: 'Your email address', purpose: 'The app contacts you by email.'},
  },
})
export const REQUIREMENT_TEXT = Object.freeze({
  tr: {true: 'Zorunlu', false: 'İsteğe bağlı'},
  en: {true: 'Required', false: 'Optional'},
})

// Explains which data the app receives and hands over only what the user may share.
export class Disclosure {
  #scopes

  constructor(scopes = {}) {
    if (!scopes || typeof scopes !== 'object' || Array.isArray(scopes)) throw new TypeError('Geçersiz kapsam listesi')
    const list = []
    for (const [scope, rule] of Object.entries(scopes)) {
      if (!Object.hasOwn(SCOPE_TEXT, scope)) throw new TypeError('Bilinmeyen kapsam')
      if (!rule || typeof rule !== 'object' || typeof rule.required !== 'boolean') throw new TypeError('Geçersiz kapsam kuralı')
      if (rule.purpose !== undefined && (typeof rule.purpose !== 'string' || !rule.purpose.trim())) {
        throw new TypeError('Geçersiz kapsam amacı')
      }
      list.push(Object.freeze({scope, required: rule.required, purpose: rule.purpose?.trim()}))
    }
    this.#scopes = Object.freeze(list)
  }

  get empty() { return this.#scopes.length === 0 }

  // Keycloak scope parameter. keycloak-js adds openid itself.
  get scope() { return this.#scopes.map(item => item.scope).join(' ') }

  // An optional email must not block sign-in. It is simply not shared until Keycloak verifies it.
  get emailOptional() { return this.#scopes.some(item => item.scope === 'email' && !item.required) }

  describe(locale = 'tr') {
    const lang = Object.hasOwn(REQUIREMENT_TEXT, locale) ? locale : 'tr'
    const view = {required: [], optional: []}
    for (const {scope, required, purpose} of this.#scopes) {
      const text = SCOPE_TEXT[scope][lang]
      view[required ? 'required' : 'optional'].push(Object.freeze({
        scope, label: text.label, requirement: REQUIREMENT_TEXT[lang][required], purpose: purpose ?? text.purpose,
      }))
    }
    return Object.freeze({required: Object.freeze(view.required), optional: Object.freeze(view.optional)})
  }

  // Copies only requested, verified fields out of the parsed token. Tokens themselves stay inside.
  share(token) {
    if (!token || typeof token !== 'object') return Object.freeze({})
    const data = {}
    for (const {scope} of this.#scopes) {
      if (scope === 'profile') {
        const name = typeof token.name === 'string' && token.name.trim()
          ? token.name.trim()
          : [token.given_name, token.family_name].filter(part => typeof part === 'string' && part.trim()).join(' ')
        if (name) data.name = name
      }
      if (scope === 'email' && token.email_verified === true && typeof token.email === 'string' && token.email) {
        data.email = token.email
      }
    }
    return Object.freeze(data)
  }
}

export const LIGHT_TOKENS = Object.freeze({
  background: '#f4f5f7',
  surface: '#ffffff',
  text: '#1b1f24',
  mutedText: '#4b5563',
  primary: '#00aacc',
  border: '#cfd4dc',
  radius: '10px',
})

export const DARK_TOKENS = Object.freeze({
  background: '#17171a',
  surface: '#1f1f23',
  text: '#ececf0',
  mutedText: '#a8a8b3',
  primary: '#16b1d0',
  border: '#3a3a42',
  radius: '10px',
})

export const FORBIDDEN_THEME_KEYS = new Set([
  'status', 'authenticated', 'identity', 'issuer', 'iss', 'subject', 'sub',
  'token', 'accesstoken', 'idtoken', 'refreshtoken', 'actiontoken', 'sessiontoken', 'csrftoken',
  'password', 'passcode', 'secret', 'clientsecret', 'code', 'codeverifier', 'authorizationcode',
  'session', 'sessionstate', 'ticket', 'returnto', 'redirecturi', 'username', 'email',
])

export function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return (proto === Object.prototype || proto === null) && Object.getOwnPropertySymbols(value).length === 0
}

// Immutable visual configuration kept strictly outside authentication state.
export class ThemeConfig {
  constructor(config) {
    const raw = typeof config === 'string' ? {mode: config} : config
    if (!isPlainObject(raw)) throw new TypeError('Geçersiz tema yapılandırması')
    const {mode, name, tokens} = raw
    if (typeof mode !== 'string' || !/^(light|dark)$/i.test(mode.trim())) {
      throw new TypeError('Geçersiz tema kipi')
    }
    const normalizedMode = mode.trim().toLowerCase()
    const normalizedName = name === undefined ? normalizedMode : (typeof name === 'string' ? name.trim() : '')
    if (!normalizedName) throw new TypeError('Geçersiz tema adı')

    let resolvedTokens
    if (tokens === undefined) {
      resolvedTokens = normalizedMode === 'dark' ? DARK_TOKENS : LIGHT_TOKENS
    } else {
      if (!isPlainObject(tokens)) throw new TypeError('Geçersiz görsel yapılandırma')
      const clean = {}
      for (const [key, value] of Object.entries(tokens)) {
        const trimmedKey = key.trim()
        if (!trimmedKey) throw new TypeError('Geçersiz görsel anahtar')
        const normalizedKey = trimmedKey.replace(/[_-\s]/g, '').toLowerCase()
        if (FORBIDDEN_THEME_KEYS.has(normalizedKey) || /password|secret|passcode/i.test(trimmedKey)) {
          throw new TypeError('Tema yapılandırması oturum veya gizli veri taşıyamaz')
        }
        if (!(typeof value === 'string' || (typeof value === 'number' && Number.isFinite(value)))) {
          throw new TypeError('Geçersiz görsel değer')
        }
        clean[trimmedKey] = value
      }
      resolvedTokens = Object.freeze(clean)
    }

    this.mode = normalizedMode
    this.name = normalizedName
    this.tokens = resolvedTokens
    Object.freeze(this)
  }

  static LIGHT = new ThemeConfig({mode: 'light', name: 'light', tokens: LIGHT_TOKENS})
  static DARK = new ThemeConfig({mode: 'dark', name: 'dark', tokens: DARK_TOKENS})

  static from(input) {
    if (input instanceof ThemeConfig) return input
    if (input === 'light') return ThemeConfig.LIGHT
    if (input === 'dark') return ThemeConfig.DARK
    if (typeof input === 'string') return new ThemeConfig(input)
    if (isPlainObject(input)) return new ThemeConfig(input)
    throw new TypeError('Geçersiz tema yapılandırması')
  }

  static equals(left, right) {
    if (left === right) return true
    if (!(left instanceof ThemeConfig) || !(right instanceof ThemeConfig)) return false
    if (left.mode !== right.mode || left.name !== right.name) return false
    const leftKeys = Object.keys(left.tokens), rightKeys = Object.keys(right.tokens)
    if (leftKeys.length !== rightKeys.length) return false
    return leftKeys.every(key => Object.hasOwn(right.tokens, key) && Object.is(left.tokens[key], right.tokens[key]))
  }
}

// Separate named visual theme catalog (e.g. light and dark palettes).
export class ThemeCatalog {
  #themes = new Map()
  #names

  constructor(themes) {
    if (!isPlainObject(themes)) throw new TypeError('Geçersiz tema kataloğu')
    const entries = Object.entries(themes)
    if (entries.length === 0) throw new TypeError('Tema kataloğu boş olamaz')
    for (const [rawKey, definition] of entries) {
      const key = rawKey.trim()
      if (!key) throw new TypeError('Geçersiz tema adı')
      if (definition instanceof ThemeConfig) {
        this.#themes.set(key, definition)
      } else if (isPlainObject(definition)) {
        const inferredMode = definition.mode ?? (/^(light|dark)$/i.test(key) ? key : undefined)
        const resolvedName = definition.name ?? key
        this.#themes.set(key, new ThemeConfig({...definition, mode: inferredMode, name: resolvedName}))
      } else {
        throw new TypeError('Geçersiz tema yapılandırması')
      }
    }
    this.#names = Object.freeze([...this.#themes.keys()])
    Object.freeze(this)
  }

  static DEFAULT = new ThemeCatalog({light: ThemeConfig.LIGHT, dark: ThemeConfig.DARK})

  has(name) {
    return typeof name === 'string' && this.#themes.has(name.trim())
  }

  get(name) {
    if (typeof name !== 'string') throw new RangeError('Tema bulunamadı')
    const theme = this.#themes.get(name.trim())
    if (!theme) throw new RangeError('Tema bulunamadı')
    return theme
  }

  names() {
    return this.#names
  }
}

