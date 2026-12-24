// Keeps the traffic of one customer (organization) apart from the others.
// Every organization has its own request counter, so a busy organization never blocks another one.
// The organization comes only from the verified Keycloak access token (idp_tenant claim).
// A header that names an organization is never trusted. When it names another one, the request is refused.
// Runs on a server, never in the browser. No token, password or session value is stored.
import {LoginLimit} from '../login-limit.mjs'

// Header some clients send to name an organization. It is checked, never used for the count.
export const TENANT_HEADER = 'x-idpass-tenant'

// Same rule for an organization number as in org-admin.mjs.
const ORGANIZATION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const BEARER = /^Bearer +([^\s]+)$/i

const tenantOf = claims => {
  const value = claims?.idp_tenant
  if (Array.isArray(value) && value.length !== 1) return null
  const tenant = Array.isArray(value) ? value[0] : value
  return typeof tenant === 'string' && ORGANIZATION_ID.test(tenant) ? tenant : null
}

// Server side traffic separation for one Keycloak realm.
//
// verifyAccessToken(token) is the server's trusted check of a Keycloak access token: signature,
// expiry and token type. It resolves to the verified claims {iss, aud, sub, azp, idp_tenant}.
// Nothing here decodes a token by itself.
//
// max and windowSeconds are the limit of one organization. storage and now are passed to LoginLimit.
export class TenantTraffic {
  #verify
  #issuer
  #audience
  #limit

  constructor({verifyAccessToken, issuer, audience, max = LoginLimit.DEFAULT.max, windowSeconds = LoginLimit.DEFAULT.windowSeconds} = {}, {storage, now} = {}) {
    if (typeof verifyAccessToken !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
    if (typeof issuer !== 'string' || issuer === '') throw new TypeError('Geçersiz kimlik sağlayıcı')
    if (typeof audience !== 'string' || audience === '') throw new TypeError('Geçersiz hedef uygulama')
    this.#verify = verifyAccessToken
    this.#issuer = issuer
    this.#audience = audience
    // LoginLimit refuses a wrong max or window. Its take() runs without a pause,
    // so requests that arrive at the same time can never pass the limit together.
    this.#limit = new LoginLimit({max, windowSeconds}, {storage, now})
  }

  // Decides one request. Answers {status: 200, context} or {status, error, retryAfter?}.
  async admit(request) {
    const match = BEARER.exec(request?.headers?.get('authorization') ?? '')
    if (!match) return {status: 401, error: 'Giriş gerekli'}

    let claims
    try {
      claims = await this.#verify(match[1])
    } catch {
      return {status: 401, error: 'Oturum doğrulanamadı'}
    }
    if (!claims || typeof claims !== 'object' || claims.iss !== this.#issuer) {
      return {status: 401, error: 'Oturum doğrulanamadı'}
    }
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    if (!audiences.includes(this.#audience) || typeof claims.sub !== 'string' || claims.sub === '') {
      return {status: 401, error: 'Oturum doğrulanamadı'}
    }
    const tenant = tenantOf(claims)
    if (!tenant) return {status: 403, error: 'Kurum bilgisi bulunamadı'}

    // The count uses only the verified organization. The header has no effect on it.
    const answer = this.#limit.take(JSON.stringify(['tenant', this.#issuer, tenant]))
    if (!answer.allowed) return {status: 429, error: 'Çok fazla istek', retryAfter: answer.retryAfter}

    // A header that names another organization is refused after the count,
    // so trying it still uses the caller's own limit and never the other one's.
    const named = request.headers.get(TENANT_HEADER)
    if (named !== null && named !== tenant) return {status: 403, error: 'Başka kurum adına istek yapılamaz'}

    return {
      status: 200,
      context: Object.freeze({
        issuer: this.#issuer,
        tenant,
        subject: claims.sub,
        client: typeof claims.azp === 'string' && claims.azp !== '' ? claims.azp : null,
      }),
    }
  }
}

const json = (status, body, headers = {}) => new Response(JSON.stringify(body), {
  status,
  headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers},
})

// Web standard request handler. It lets a request reach next(request, context) only within
// the limit of the caller's own organization. An application over its limit gets 429 and Retry-After.
export function isolatedHandler(traffic, next) {
  if (typeof traffic?.admit !== 'function') throw new TypeError('Eksik trafik ayırıcı')
  if (typeof next !== 'function') throw new TypeError('Eksik istek işleyici')
  return async request => {
    let decision
    try {
      decision = await traffic.admit(request)
    } catch {
      return json(503, {error: 'İstek şu anda işlenemiyor'})
    }
    if (decision.status === 429) {
      return json(429, {error: decision.error, retryAfter: decision.retryAfter}, {'retry-after': String(decision.retryAfter)})
    }
    if (decision.status !== 200) return json(decision.status, {error: decision.error})
    try {
      return await next(request, decision.context)
    } catch {
      return json(502, {error: 'İstek şu anda işlenemiyor'})
    }
  }
}
