import {AppRegistration} from '../registration.mjs'

// Supply the server's registered applications. A browser cannot add an origin
// through the lookup request. This endpoint is public and grants no access.
export class PublicConfig {
  #apps = new Map()

  constructor(registrations) {
    for (const {origin, issuer, clientId, redirectUri} of registrations) {
      const match = typeof issuer === 'string' && /^https:\/\/[^/]+\/realms\/([a-zA-Z0-9._-]+)$/.exec(issuer)
      if (!match || new URL(issuer).href !== issuer) throw new TypeError('Geçersiz sağlayıcı')
      const {url} = AppRegistration.read({url: new URL(issuer).origin, realm: match[1], clientId, redirectUri})
      if (issuer !== url + '/realms/' + match[1] || typeof origin !== 'string' ||
          new URL(redirectUri).origin !== origin || new URL(redirectUri).href !== redirectUri) {
        throw new TypeError('Kayıtlı adresler uyuşmuyor')
      }
      if (!this.#apps.has(clientId)) this.#apps.set(clientId, new Map())
      const sites = this.#apps.get(clientId)
      if (sites.has(origin)) throw new TypeError('Yinelenen uygulama kaydı')
      sites.set(origin, Object.freeze({issuer, clientId, redirectUri}))
    }
  }

  resolve(clientId, origin) {
    const settings = this.#apps.get(clientId)?.get(origin)
    if (!settings) throw new Error('Uygulama veya köken kayıtlı değil')
    return settings
  }

  respond(request, clientId) {
    const headers = {'Cache-Control': 'no-store', 'Vary': 'Origin'}
    if (request.method !== 'GET') return new Response(null, {status: 405, headers})
    const origin = request.headers.get('Origin')
    const settings = this.#apps.get(clientId)?.get(origin)
    if (!settings) return new Response(null, {status: 403, headers})
    return Response.json(settings, {headers: {...headers, 'Access-Control-Allow-Origin': origin}})
  }
}
