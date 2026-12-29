// Shared rules for the rolling upgrade trial: node names, versions, trusted addresses and login form parsing.

export const NAME = /^[a-z0-9][a-z0-9_.-]{0,62}$/
const VERSION = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/
const IMAGE = /^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]*$/
export const SHARED_NETWORKS = new Set(['bridge', 'host', 'none', 'default'])
export const FORBIDDEN_LOGIN_KEYS = ['password', 'passcode', 'secret', 'username', 'code', 'otp']
export const MAX_REDIRECTS = 5

export function base64url(bytes) {
  return Buffer.from(bytes).toString('base64url')
}

export function decodePayload(jwt) {
  const parts = typeof jwt === 'string' ? jwt.split('.') : []
  if (parts.length !== 3 || !parts[1]) return null
  try {
    const parsed = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'))
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null
  } catch {
    return null
  }
}

function htmlDecode(text) {
  return text.replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>')
}

export function passwordForm(html) {
  for (const match of String(html).matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    if (!/name=["']password["']/i.test(match[2])) continue
    const action = match[1].match(/\baction=["']([^"']+)["']/i)?.[1]
    if (action) return htmlDecode(action)
  }
  return null
}

export function trustedAddress(value, {allowPath = false} = {}) {
  if (typeof value !== 'string') throw new TypeError('Geçersiz sunucu adresi')
  const url = new URL(value)
  const local = url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)
  if (url.username || url.password || url.hash || url.search || !(url.protocol === 'https:' || local)) {
    throw new TypeError('Geçersiz sunucu adresi')
  }
  if (!allowPath && url.pathname !== '/' && url.pathname !== '') {
    throw new TypeError('Geçersiz sunucu adresi')
  }
  return allowPath ? url.href.replace(/\/+$/, '') : url.origin
}

export function imageVersion(image) {
  if (typeof image !== 'string' || !IMAGE.test(image)) throw new Error('Geçersiz imaj')
  const withoutDigest = image.split('@')[0]
  const slash = withoutDigest.lastIndexOf('/')
  const colon = withoutDigest.lastIndexOf(':')
  const tag = colon > slash ? withoutDigest.slice(colon + 1) : 'latest'
  if (!VERSION.test(tag)) throw new Error('Geçersiz sürüm bilgisi')
  return tag
}

// One Keycloak node participating in a rolling upgrade trial.
export class UpgradeNode {
  constructor({name, url, health, version}) {
    if (typeof name !== 'string' || !NAME.test(name)) throw new TypeError('Geçersiz sunucu adı')
    if (typeof version !== 'string' || !VERSION.test(version)) throw new TypeError('Geçersiz sürüm bilgisi')
    this.name = name
    this.url = trustedAddress(url)
    this.health = trustedAddress(health, {allowPath: true})
    this.version = version
    Object.freeze(this)
  }
}
