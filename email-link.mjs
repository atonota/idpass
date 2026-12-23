// Server-side bridge for a Keycloak provider that supports passwordless mail.
// The browser starts PKCE. The provider chooses the account's verified
// recipient. Its redeemOnce must atomically finish that same transaction and
// return an authorization-code callback, never an access token. The standard
// Keycloak adapter still has to exchange the code before any session opens.
import {randomBytes} from 'node:crypto'
import {AppRegistration} from './registration.mjs'

const fresh = () => randomBytes(32).toString('base64url')
const invalid = () => new Error('Giriş bağlantısı geçersiz')
const text = value => typeof value === 'string' && value.length > 0 && value.length <= 1024

// One instance per registered app. Require sticky routing for the five-minute
// challenge. A restart invalidates outstanding links. The host supplies the
// session binding from a protected server session, never from a query parameter.
export class EmailLinkLogin {
  #pending = new Map()
  #target
  #provider
  #send
  #now

  constructor(definition, {provider, send, now = Date.now} = {}) {
    const {url, realm, clientId, redirectUri} = AppRegistration.read(definition)
    if ([provider?.begin, provider?.redeemOnce, send, now].some(fn => typeof fn !== 'function')) {
      throw new TypeError('E-posta ile giriş sağlayıcısı eksik')
    }
    this.#target = Object.freeze({issuer: url + '/realms/' + realm, clientId, redirectUri})
    this.#provider = provider
    this.#send = send
    this.#now = now
  }

  #time() {
    const time = this.#now()
    if (!Number.isSafeInteger(time) || time < 0) throw invalid()
    for (const [key, item] of this.#pending) {
      if (time < item.start || time - item.start >= 300000) this.#pending.delete(key)
    }
    return time
  }

  // The app uses keycloak-js createLoginUrl with responseMode=query.
  // Keep its state, nonce and S256 challenge. The verifier never leaves the browser.
  #authorization(raw) {
    let url
    try { url = new URL(raw) } catch { throw invalid() }
    const {issuer, clientId, redirectUri} = this.#target
    const params = url.searchParams
    const field = key => params.getAll(key).length === 1 ? params.get(key) : null
    const state = field('state'), nonce = field('nonce'), codeChallenge = field('code_challenge')
    if (typeof raw !== 'string' || !raw.startsWith(issuer + '/protocol/openid-connect/auth?') ||
        url.hash || field('response_type') !== 'code' || field('response_mode') !== 'query' ||
        field('client_id') !== clientId || field('redirect_uri') !== redirectUri ||
        field('code_challenge_method') !== 'S256' || !/^[A-Za-z0-9_-]{43}$/.test(codeChallenge) ||
        !text(state) || !text(nonce) || !field('scope')?.split(' ').includes('openid')) throw invalid()
    return {state, nonce, codeChallenge, codeChallengeMethod: 'S256', responseMode: 'query'}
  }

  // The page always receives the same result, including for an unknown account.
  async request(email, session, authorizationUrl) {
    if (!text(email) || !text(session) || /[\r\n]/.test(email)) throw invalid()
    const start = this.#time()
    if (this.#pending.size >= 1000) return
    const authorization = this.#authorization(authorizationUrl)
    const {state} = authorization
    const key = fresh()
    const {issuer, clientId, redirectUri} = this.#target
    try {
      const flow = await this.#provider.begin({...this.#target, email, ...authorization})
      if (flow?.issuer !== issuer || flow.clientId !== clientId || flow.state !== state ||
          !text(flow.transaction) || !text(flow.recipient) || /[\r\n]/.test(flow.recipient) ||
          this.#pending.size >= 1000) return
      this.#pending.set(key, {start, state, session, transaction: flow.transaction})
      // A mail scanner's GET cannot consume the link. The app posts the fragment on confirmation.
      await this.#send({to: flow.recipient, url: redirectUri + '#idpass_link=' + key})
    } catch {
      this.#pending.delete(key)
    }
  }

  async redeem(key, session) {
    this.#time()
    const item = this.#pending.get(key)
    if (!item || item.session !== session) throw invalid()
    this.#pending.delete(key) // Claim before yielding, including when the provider fails.
    const {state, transaction} = item
    const {issuer, redirectUri} = this.#target
    try {
      const result = await this.#provider.redeemOnce({...this.#target, state, transaction})
      if (typeof result !== 'string') throw invalid()
      const destination = new URL(result)
      const params = new URLSearchParams(destination.search)
      destination.search = ''
      if (result.startsWith(redirectUri + '?') && destination.href === redirectUri && params.get('state') === state &&
          params.get('iss') === issuer && text(params.get('code')) &&
          [...params.keys()].every(k => ['code', 'iss', 'state', 'session_state'].includes(k) &&
            params.getAll(k).length === 1)) return result
    } catch { /* Do not expose provider errors, URLs or the authorization code. */ }
    throw invalid()
  }
}
