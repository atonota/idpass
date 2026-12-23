// The "Secured by idpass" badge on hosted sign-in pages.
// Only the server's signed plan answer can hide the badge. A wish from the page or the browser is ignored.
// Any missing, broken, expired or foreign plan answer counts as the free plan, so the badge stays.
// The badge is plain text. It is not a link, loads nothing and sends nothing, so it tracks no one.

export const BRAND_TEXT = 'Secured by idpass'
export const REMOVE_BRANDING = 'remove-branding'

const SEGMENT = /^[A-Za-z0-9._~-]{1,128}$/
const B64URL = /^[A-Za-z0-9_-]+$/
const MAX_TOKEN = 4096

// Decisions made by brandingFor. A hand-made object is never accepted by mountBrandedLogin.
const issued = new WeakSet()

function decodeBase64Url(text) {
  const bytes = atob(text.replaceAll('-', '+').replaceAll('_', '/'))
  return Uint8Array.from(bytes, byte => byte.charCodeAt(0))
}

// Pin the public JWK in the host configuration. Never read a key from a plan token.
function publicKeyFrom(value) {
  if (value?.type === 'public' && value.asymmetricKeyType === 'ed25519') {
    value = value.export({format: 'jwk'})
  }
  if (value?.kty !== 'OKP' || value.crv !== 'Ed25519' || 'd' in value ||
      typeof value.x !== 'string' || value.x.length !== 43 || !B64URL.test(value.x)) {
    throw new TypeError('Geçersiz plan anahtarı')
  }
  return structuredClone(value)
}

// Checks a plan answer signed by the idpass cloud server with Ed25519.
// Format: base64url(JSON payload) "." base64url(signature over the first part).
// Payload: {iss, tenant, plan, features: [string], exp}. exp is in seconds.
export class PlanVerifier {
  #key
  #issuer
  #now

  constructor({publicKey, issuer, now = () => Date.now()} = {}) {
    this.#key = publicKeyFrom(publicKey)
    if (typeof issuer !== 'string' || issuer === '') throw new TypeError('Geçersiz plan kaynağı')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat kaynağı')
    this.#issuer = issuer
    this.#now = now
  }

  // Returns {plan, features} for this tenant, or null when anything is wrong.
  async verify(token, {tenant} = {}) {
    if (typeof token !== 'string' || token.length > MAX_TOKEN || typeof tenant !== 'string' || !SEGMENT.test(tenant)) return null
    const parts = token.split('.')
    if (parts.length !== 2 || !B64URL.test(parts[0]) || !B64URL.test(parts[1])) return null
    let payload
    try {
      const {subtle} = globalThis.crypto
      const key = await subtle.importKey('jwk', this.#key, 'Ed25519', false, ['verify'])
      const signature = decodeBase64Url(parts[1])
      if (!await subtle.verify('Ed25519', key, signature, new TextEncoder().encode(parts[0]))) return null
      payload = JSON.parse(new TextDecoder('utf-8', {fatal: true}).decode(decodeBase64Url(parts[0])))
    } catch {
      // Browsers without Ed25519 support also retain the free badge.
      return null
    }
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null
    if (payload.iss !== this.#issuer || payload.tenant !== tenant) return null
    if (typeof payload.plan !== 'string' || !SEGMENT.test(payload.plan)) return null
    const now = this.#now()
    if (!Number.isFinite(now) || !Number.isSafeInteger(payload.exp) || payload.exp <= now / 1000) return null
    if (!Array.isArray(payload.features) || !payload.features.every(feature => typeof feature === 'string' && SEGMENT.test(feature))) {
      return null
    }
    return Object.freeze({plan: payload.plan, features: Object.freeze([...payload.features])})
  }
}

// Send only the signed plan token to the browser. Await brandingFor in the same
// module instance that mounts the button. A serialized decision is never trusted.
export async function brandingFor({verifier, planToken, tenant} = {}) {
  if (!(verifier instanceof PlanVerifier)) throw new TypeError('Geçersiz plan doğrulayıcı')
  const plan = await verifier.verify(planToken, {tenant})
  const removable = plan !== null && plan.plan !== 'free' && plan.features.includes(REMOVE_BRANDING)
  const decision = Object.freeze({showBrand: !removable, plan: plan?.plan ?? 'free', text: BRAND_TEXT})
  issued.add(decision)
  return decision
}

// The badge element. It has no tabindex, link or image, so keyboard focus goes straight to the sign-in.
export function createBrandBadge(document, decision) {
  if (!issued.has(decision)) throw new TypeError('Geçersiz marka kararı')
  if (!decision.showBrand) return null
  if (!document || typeof document.createElement !== 'function') throw new TypeError('Geçersiz belge')
  const badge = document.createElement('p')
  badge.setAttribute('data-idpass-brand', '')
  badge.textContent = BRAND_TEXT
  return badge
}

// The hosted sign-in block: the sign-in button first, then the badge when the plan needs it.
// auth is an Idpass instance from headless.mjs, or anything with the same login() method.
export function mountBrandedLogin({document = globalThis.document, auth, decision, onError, createLoginButton} = {}) {
  if (!issued.has(decision)) throw new TypeError('Geçersiz marka kararı')
  if (!document || typeof document.createElement !== 'function') throw new TypeError('Geçersiz belge')
  const element = document.createElement('div')
  const button = createLoginButton(auth, {document, onError})
  element.appendChild(button.element)
  const badge = createBrandBadge(document, decision)
  if (badge) element.appendChild(badge)
  return Object.freeze({element, button, badge})
}
