// keys.mjs ships without a type file. Under strict checking an application would stop with TS7016.
// The ignored import is typed below with the one constructor this file uses.
// @ts-ignore TS7016 in applications that type check the installed package
import {IdentityTokenVerifier as UntypedVerifier} from '../../keys.mjs'

type Registration = Readonly<{issuer: string, clientId: string, redirectUri: string}>
type Identity = Readonly<{issuer: string, subject: string}>
const IdentityTokenVerifier: new (options: {issuer: string, clientId: string, library: unknown, algorithms: string[]}) => {
  verify(idToken: string, options: {nonce: string}): Promise<Identity>
} = UntypedVerifier
type Adapter = new (config: {url: string, realm: string, clientId: string}) => {
  init(options: {flow: 'standard', pkceMethod: 'S256', useNonce: true, responseMode: 'query',
    redirectUri: string, checkLoginIframe: false}): Promise<boolean>
  createLoginUrl(options: {redirectUri: string}): Promise<string>
  clearToken(): void
  idToken?: string
}

function single(params: URLSearchParams, name: string): string {
  const value = params.get(name)
  if (!value || params.getAll(name).length !== 1) throw Error('Geçersiz giriş yanıtı')
  return value
}

// Supply keycloak-js and jose from the application. Call on sign-in and on the registered callback.
// A null result means navigation started. Only a verified callback returns an identity.
export async function signIn(
  {issuer, clientId, redirectUri}: Registration,
  Keycloak: Adapter,
  jose: Pick<typeof import('jose'), 'jwtVerify' | 'createLocalJWKSet'>,
  page: Pick<Window, 'location' | 'sessionStorage'> = window
): Promise<Identity | null> {
  const auth = new URL(issuer)
  const realm = /^\/realms\/([A-Za-z0-9._-]+)$/.exec(auth.pathname)?.[1]
  const here = new URL(page.location.href)
  const callback = new URL(redirectUri)
  if (!realm || issuer !== auth.origin + auth.pathname || auth.protocol !== 'https:' ||
      here.origin !== callback.origin || callback.protocol !== 'https:' ||
      redirectUri !== callback.origin + callback.pathname) throw Error('Geçersiz giriş ayarları')
  const options = {issuer, clientId, library: jose, algorithms: ['RS256']}
  const verifier = new IdentityTokenVerifier(options)
  const key = JSON.stringify(['idpass', issuer, clientId, redirectUri])
  const params = here.searchParams
  const returning = ['state', 'code', 'error', 'iss'].some(name => params.has(name))
  let nonce: string | undefined
  if (returning) {
    if (here.pathname !== callback.pathname || here.hash || params.has('error') ||
        (params.has('iss') && single(params, 'iss') !== issuer)) throw Error('Geçersiz dönüş adresi')
    single(params, 'code')
    const saved = page.sessionStorage.getItem(key)
    const pending = saved && JSON.parse(saved)
    if (!pending || single(params, 'state') !== pending.state || !(pending.until > Date.now()) ||
        typeof pending.nonce !== 'string' || !pending.nonce) throw Error('Giriş isteği eşleşmedi')
    page.sessionStorage.removeItem(key)
    nonce = pending.nonce
  }
  const client = new Keycloak({url: auth.origin, realm, clientId})
  try {
    const active = await client.init({flow: 'standard', pkceMethod: 'S256', useNonce: true,
      responseMode: 'query', redirectUri, checkLoginIframe: false})
    if (returning) {
      if (!active || !client.idToken || !nonce) throw Error('Giriş doğrulanamadı')
      return await verifier.verify(client.idToken, {nonce})
    }
    const url = new URL(await client.createLoginUrl({redirectUri}))
    const query = url.searchParams
    if (url.origin + url.pathname !== issuer + '/protocol/openid-connect/auth' || url.username ||
        url.password || url.hash || single(query, 'client_id') !== clientId ||
        single(query, 'redirect_uri') !== redirectUri || single(query, 'response_type') !== 'code' ||
        single(query, 'code_challenge_method') !== 'S256') throw Error('Geçersiz giriş adresi')
    single(query, 'code_challenge')
    page.sessionStorage.setItem(key, JSON.stringify({state: single(query, 'state'),
      nonce: single(query, 'nonce'), until: Date.now() + 600000}))
    page.location.assign(url.href)
    return null
  } catch {
    client.clearToken()
    throw Error('Giriş doğrulanamadı')
  }
}
