export function createAdapter({authServerUrl, realm, clientId}) {
  const issuer = authServerUrl + '/realms/' + realm
  let pending = null
  const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  const parse = token => JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')))
  const adapter = {
    authServerUrl, realm, clientId, authenticated: false,
    async init() { return false },
    async login() { throw new Error('page redirect is not used in an extension') },
    async createLoginUrl(options) {
      const verifier = b64(crypto.getRandomValues(new Uint8Array(32)))
      const state = crypto.randomUUID()
      const challenge = b64(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)))
      pending = {verifier, state, redirectUri: options.redirectUri}
      const params = new URLSearchParams({client_id: clientId, redirect_uri: options.redirectUri, state,
        response_mode: 'fragment', response_type: 'code', scope: 'openid',
        code_challenge: challenge, code_challenge_method: 'S256'})
      return issuer + '/protocol/openid-connect/auth?' + params
    },
    async acceptCallback(callbackUrl) {
      const params = new URLSearchParams(new URL(callbackUrl).hash.slice(1))
      if (!pending || params.get('state') !== pending.state) throw new Error('state mismatch')
      const {verifier, redirectUri} = pending
      pending = null
      const response = await fetch(issuer + '/protocol/openid-connect/token', {method: 'POST',
        headers: {'content-type': 'application/x-www-form-urlencoded'},
        body: new URLSearchParams({grant_type: 'authorization_code', code: params.get('code'),
          code_verifier: verifier, redirect_uri: redirectUri, client_id: clientId})})
      if (!response.ok) throw new Error('code exchange refused')
      const tokens = await response.json()
      Object.assign(adapter, {authenticated: true, token: tokens.access_token, idToken: tokens.id_token,
        refreshToken: tokens.refresh_token, tokenParsed: parse(tokens.access_token), idTokenParsed: parse(tokens.id_token)})
    },
    async updateToken() { return adapter.authenticated },
    async logout() { adapter.clearToken() },
    clearToken() {
      Object.assign(adapter, {authenticated: false, token: undefined, idToken: undefined, refreshToken: undefined,
        tokenParsed: undefined, idTokenParsed: undefined})
    },
  }
  return adapter
}
