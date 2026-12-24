import {connect} from '../registration.mjs'

const clientIdPattern = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,254}$/
const issuerPattern = /^https:\/\/pass\.idpass\.dev\/realms\/([a-zA-Z0-9][a-zA-Z0-9._-]{0,254})$/

// Only the client ID comes from the application. The registered origin and
// provider must match before a Keycloak adapter can see a redirect address.
export function createLogin(Keycloak, {
  fetch = globalThis.fetch, origin = globalThis.location?.origin,
  location = globalThis.location, storage, screens = [],
} = {}) {
  return async function login(clientId) {
    const path = location?.pathname
    if (typeof clientId !== 'string' || !clientIdPattern.test(clientId)) throw new TypeError('Geçersiz uygulama')
    const response = await fetch('https://api.idpass.dev/v1/apps/' + encodeURIComponent(clientId), {
      credentials: 'omit', redirect: 'error', cache: 'no-store', referrerPolicy: 'no-referrer'
    })
    if (!response.ok) throw new Error('Uygulama ayarları alınamadı')
    const data = await response.json()
    const match = typeof data?.issuer === 'string' && issuerPattern.exec(data.issuer)
    if (!match || Object.keys(data).length !== 3 || data.clientId !== clientId ||
        typeof data.redirectUri !== 'string' || new URL(data.redirectUri).origin !== origin ||
        new URL(data.redirectUri).href !== data.redirectUri) {
      throw new Error('Uygulama ayarları eşleşmedi')
    }
    const client = connect({
      url: 'https://pass.idpass.dev', realm: match[1], clientId, redirectUri: data.redirectUri
    }, Keycloak, {screens, location, storage})
    const state = await client.start()
    if (state.status === 'guest') {
      if (path && screens.includes(path)) await client.login({returnPath: path})
      else await client.login()
    }
    return client
  }
}

export async function login(clientId) {
  const {default: Keycloak} = await import('keycloak-js')
  return createLogin(Keycloak)(clientId)
}
