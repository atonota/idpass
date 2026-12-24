// The "Secured by idpass" badge and permitted application logo on hosted sign-in pages.
// Only the server's signed plan answer can hide the badge or apply an application's brand right.
// A wish from the page or the browser is ignored. Any missing, broken, expired or foreign plan
// answer counts as the free plan, so the badge stays and no custom logo is shown.
// The badge is plain text and any permitted logo is cleaned inline PNG bytes, so nothing tracks anyone.
import {cleanPng} from './logo.mjs'
import {createLoginButton as defaultCreateLoginButton} from '../sdk/button.mjs'

export const BRAND_TEXT = 'Secured by idpass'
export const REMOVE_BRANDING = 'remove-branding'

const SEGMENT = /^[A-Za-z0-9._~-]{1,128}$/
const B64URL = /^[A-Za-z0-9_-]+$/
const MAX_TOKEN = 4096

// Decisions made by brandingFor. A hand-made object is never accepted by mountBrandedLogin.
const issued = new WeakMap()
const mounted = new WeakMap()

function validTenant(value) {
  return typeof value === 'string' && SEGMENT.test(value) && value !== '.' && value !== '..' ? value : null
}

function encodeBase64(bytes) {
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary)
}

function clearContainer(container) {
  const previous = mounted.get(container)
  if (previous) {
    mounted.delete(container)
    previous.destroy?.()
  }
  if (typeof container.replaceChildren === 'function') {
    container.replaceChildren()
  } else if (typeof container.removeChild === 'function' && 'firstChild' in container) {
    while (container.firstChild) container.removeChild(container.firstChild)
  } else if (Array.isArray(container.children)) {
    container.children.length = 0
  }
}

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
    if (typeof token !== 'string' || token.length > MAX_TOKEN || !validTenant(tenant)) return null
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
// When logos (AppLogos) is given, the application's own cleaned PNG is attached only
// if both the signed plan right and the server's brand entitlement permit it.
export async function brandingFor({verifier, planToken, tenant, logos} = {}) {
  if (!(verifier instanceof PlanVerifier)) throw new TypeError('Geçersiz plan doğrulayıcı')
  if (logos !== undefined && (!logos || typeof logos.show !== 'function')) {
    throw new TypeError('Geçersiz logo hizmeti')
  }
  const owner = validTenant(tenant)
  const plan = owner ? await verifier.verify(planToken, {tenant: owner}) : null
  const removable = plan !== null && plan.plan !== 'free' && plan.features.includes(REMOVE_BRANDING)
  let logoSrc = null
  if (removable && logos !== undefined) {
    const shown = await logos.show(owner)
    if (shown !== null && shown !== undefined) {
      const png = cleanPng(shown?.body)
      logoSrc = 'data:image/png;base64,' + encodeBase64(png.bytes)
    }
  }
  const decision = Object.freeze({
    tenant: owner,
    showBrand: !removable,
    hasLogo: logoSrc !== null,
    plan: plan?.plan ?? 'free',
    text: BRAND_TEXT,
  })
  issued.set(decision, {tenant: owner, logoSrc})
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

// The permitted application logo element, or null when the application has no active brand right or logo.
export function createBrandLogo(document, decision) {
  const meta = issued.get(decision)
  if (!meta) throw new TypeError('Geçersiz marka kararı')
  if (!meta.logoSrc) return null
  if (!document || typeof document.createElement !== 'function') throw new TypeError('Geçersiz belge')
  const logo = document.createElement('img')
  logo.setAttribute('data-idpass-logo', meta.tenant)
  logo.setAttribute('src', meta.logoSrc)
  logo.setAttribute('alt', '')
  logo.setAttribute('aria-hidden', 'true')
  return logo
}

// The hosted sign-in block: permitted logo (when entitled), the sign-in button, then the badge when the plan needs it.
// auth is an Idpass instance from headless.mjs, or anything with the same login() method.
export function mountBrandedLogin({
  document = globalThis.document,
  container,
  auth,
  tenant,
  decision,
  onError,
  createLoginButton = defaultCreateLoginButton,
} = {}) {
  if (container !== undefined) {
    if (!container || typeof container.appendChild !== 'function') throw new TypeError('Geçersiz kapsayıcı')
    clearContainer(container)
  }
  const meta = issued.get(decision)
  if (!meta) throw new TypeError('Geçersiz marka kararı')
  if (tenant !== undefined) {
    const expected = validTenant(tenant)
    if (!expected) throw new TypeError('Geçersiz uygulama')
    if (meta.tenant !== expected) throw new TypeError('Geçersiz marka kararı: başka uygulamaya ait')
  }
  const authClient = typeof auth?.clientId === 'string' && auth.clientId !== '' ? auth.clientId : null
  if (authClient !== null && (meta.tenant !== authClient || (tenant !== undefined && tenant !== authClient))) {
    throw new TypeError('Geçersiz marka kararı: başka uygulamaya ait')
  }
  if (!document || typeof document.createElement !== 'function') throw new TypeError('Geçersiz belge')
  const element = document.createElement('div')
  if (meta.tenant) element.setAttribute('data-idpass-tenant', meta.tenant)
  const logo = createBrandLogo(document, decision)
  if (logo) element.appendChild(logo)
  const button = createLoginButton(auth, {document, onError})
  element.appendChild(button.element)
  const badge = createBrandBadge(document, decision)
  if (badge) element.appendChild(badge)
  if (container !== undefined) {
    container.appendChild(element)
    mounted.set(container, button)
  }
  return Object.freeze({element, logo, button, badge})
}
