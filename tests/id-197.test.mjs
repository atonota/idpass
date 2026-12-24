import test from 'node:test'
import assert from 'node:assert/strict'
import {readFile} from 'node:fs/promises'
import {createHash, randomUUID} from 'node:crypto'
import {IdentityTokenVerifier} from '../keys.mjs'
import {createNextLogin, idpassAuthConfig} from '../sdk/nextjs/login.mjs'

const realm = JSON.parse(await readFile(new URL('../keycloak.json', import.meta.url), 'utf8'))
const clientId = 'idpass-nextjs'
const origin = 'http://localhost:3000'
process.env.AUTH_URL = origin
const redirectUri = `${origin}/api/auth/callback/keycloak`
// keycloak.json has no Next.js client yet. The trial registers one server-side client in memory.
const client = {clientId, enabled: true, protocol: 'openid-connect', publicClient: false,
  standardFlowEnabled: true, redirectUris: [redirectUri]}
const trialRealm = {...realm, clients: [...realm.clients, client]}
const issuer = `http://localhost:8080/realms/${realm.realm}`
const app = {url: 'http://localhost:8080', realm: realm.realm, clientId, redirectUri}

const b64 = bytes => Buffer.from(bytes).toString('base64url')
const json = value => b64(new TextEncoder().encode(JSON.stringify(value)))
const sha256 = value => b64(createHash('sha256').update(value).digest())
const RS256 = {name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'}

// Stands in for the jose package. Signatures are checked with WebCrypto.
const jose = {
  createLocalJWKSet(jwks) {
    return async header => {
      const found = jwks.keys.filter(key => key.kid === header.kid)
      if (found.length !== 1) throw Object.assign(new Error('no key'), {code: 'ERR_JWKS_NO_MATCHING_KEY'})
      return crypto.subtle.importKey('jwk', {kty: 'RSA', n: found[0].n, e: found[0].e}, RS256, false, ['verify'])
    }
  },
  async jwtVerify(token, getKey, {issuer: iss, audience, algorithms}) {
    const [h, p, s] = token.split('.')
    const header = JSON.parse(Buffer.from(h, 'base64url'))
    if (!algorithms.includes(header.alg)) throw new Error('alg')
    const key = await getKey(header, {payload: p, signature: s})
    const ok = await crypto.subtle.verify(RS256, key, Buffer.from(s, 'base64url'), new TextEncoder().encode(`${h}.${p}`))
    if (!ok) throw new Error('signature')
    const payload = JSON.parse(Buffer.from(p, 'base64url'))
    if (payload.iss !== iss || ![payload.aud].flat().includes(audience)) throw new Error('claims')
    return {payload, protectedHeader: header}
  },
}

// One Keycloak realm per trial. The demo person signs in there and gets a code.
// forge: the realm signs the ID token with a key it never published.
async function trialServer({forge = false} = {}) {
  const pair = await crypto.subtle.generateKey(RS256, true, ['sign', 'verify'])
  const other = await crypto.subtle.generateKey(RS256, true, ['sign', 'verify'])
  const {n, e} = await crypto.subtle.exportKey('jwk', pair.publicKey)
  const jwk = {kid: 'k1', kty: 'RSA', alg: 'RS256', use: 'sig', n, e}
  const clientSecret = randomUUID()
  const codes = new Map()
  const issued = []
  const sign = async claims => {
    const now = Math.floor(Date.now() / 1000)
    const head = json({alg: 'RS256', typ: 'JWT', kid: 'k1'})
    const body = json({typ: 'ID', iss: issuer, aud: clientId, azp: clientId, sub: 'demo-user', iat: now, exp: now + 300, ...claims})
    const key = forge ? other.privateKey : pair.privateKey
    const signature = await crypto.subtle.sign(RS256, key, new TextEncoder().encode(`${head}.${body}`))
    return `${head}.${body}.${b64(new Uint8Array(signature))}`
  }
  const server = {
    clientSecret,
    issued,
    exchanged: 0,
    fetch: async url => {
      assert.equal(url, `${issuer}/protocol/openid-connect/certs`)
      return {ok: true, json: async () => ({keys: [jwk]})}
    },
    // Keycloak sends the code only to a registered return address and only for S256.
    authorize(url) {
      const params = url.searchParams
      assert.equal(url.origin + url.pathname, `${issuer}/protocol/openid-connect/auth`)
      assert.equal(params.get('client_id'), clientId)
      assert.ok(client.redirectUris.includes(params.get('redirect_uri')))
      assert.equal(params.get('response_type'), 'code')
      assert.equal(params.get('code_challenge_method'), 'S256')
      const code = randomUUID()
      codes.set(code, {challenge: params.get('code_challenge'), redirectUri: params.get('redirect_uri'), nonce: params.get('nonce')})
      const back = new URL(params.get('redirect_uri'))
      back.searchParams.set('state', params.get('state'))
      back.searchParams.set('session_state', 's1')
      back.searchParams.set('iss', issuer)
      back.searchParams.set('code', code)
      return back
    },
    async token({code, code_verifier, redirect_uri, client_id, client_secret}) {
      server.exchanged++
      const entry = codes.get(code)
      codes.delete(code)
      if (!entry || client_id !== clientId || client_secret !== clientSecret || redirect_uri !== entry.redirectUri ||
          typeof code_verifier !== 'string' || sha256(code_verifier) !== entry.challenge) return null
      const tokens = {id_token: await sign({nonce: entry.nonce}), access_token: randomUUID(), token_type: 'Bearer', expires_in: 300}
      issued.push(tokens)
      return tokens
    },
  }
  return server
}

// Stands in for next-auth/providers/keycloak. The real one has the same id and type.
const Keycloak = options => ({id: 'keycloak', name: 'Keycloak', type: 'oidc', options})

class CookieJar {
  #items = new Map()
  set(name, value) { this.#items.set(name, value) }
  get(name) { return this.#items.get(name) }
  has(name) { return this.#items.has(name) }
  take(name) { const value = this.#items.get(name); this.#items.delete(name); return value }
}

// Stands in for next-auth 5. It follows the OIDC steps Auth.js takes: check cookies chosen by
// `checks` (Auth.js uses only pkce by default), code exchange, then the signIn, jwt and session
// callbacks. Like Auth.js with oauth4webapi, it checks iss, aud and nonce, but not the signature.
// The session map stands in for the encrypted session cookie.
function nextAuthFor(server, seen) {
  return function NextAuth(config) {
    const provider = config.providers[0]
    const {clientId: id, clientSecret, issuer: iss, checks = ['pkce']} = provider.options
    const callbackUrl = `${origin}${config.basePath}/callback/${provider.id}`
    const sessions = new Map()
    const fail = error => ({status: 302, error})
    return {
      async signIn(jar) {
        const url = new URL(`${iss}/protocol/openid-connect/auth`)
        const params = {client_id: id, redirect_uri: callbackUrl, response_type: 'code', scope: 'openid profile email'}
        if (checks.includes('state')) jar.set('authjs.state', params.state = randomUUID())
        if (checks.includes('nonce')) jar.set('authjs.nonce', params.nonce = randomUUID())
        if (checks.includes('pkce')) {
          const verifier = b64(crypto.getRandomValues(new Uint8Array(32)))
          jar.set('authjs.pkce.code_verifier', verifier)
          Object.assign(params, {code_challenge: sha256(verifier), code_challenge_method: 'S256'})
        }
        for (const [name, value] of Object.entries(params)) url.searchParams.set(name, value)
        return url
      },
      async callback(url, jar) {
        const params = url.searchParams
        const state = jar.take('authjs.state'), nonce = jar.take('authjs.nonce'), verifier = jar.take('authjs.pkce.code_verifier')
        if (url.origin + url.pathname !== callbackUrl) return fail('Configuration')
        if (checks.includes('state') && (!state || params.get('state') !== state)) return fail('InvalidCheck')
        if (params.get('iss') !== iss) return fail('CallbackRouteError')
        const tokens = await server.token({code: params.get('code'), code_verifier: verifier, redirect_uri: callbackUrl,
          client_id: id, client_secret: clientSecret})
        if (!tokens) return fail('CallbackRouteError')
        const profile = JSON.parse(Buffer.from(tokens.id_token.split('.')[1], 'base64url'))
        if (profile.iss !== iss || profile.aud !== id) return fail('CallbackRouteError')
        if (checks.includes('nonce') && profile.nonce !== nonce) return fail('InvalidCheck')
        const user = {id: profile.sub, name: profile.name ?? null, email: profile.email ?? null}
        const account = {...tokens, provider: provider.id, type: provider.type, providerAccountId: profile.sub}
        seen.signIn++
        if (await config.callbacks.signIn({user, account, profile}) !== true) return fail('AccessDenied')
        const token = await config.callbacks.jwt({token: {name: user.name, email: user.email, sub: user.id},
          user, account, profile, trigger: 'signIn'})
        if (!token) return fail('CallbackRouteError')
        const cookie = randomUUID()
        sessions.set(cookie, token)
        jar.set('authjs.session-token', cookie)
        return {status: 302, location: '/'}
      },
      // What /api/auth/session sends to the browser.
      async auth(jar) {
        const stored = sessions.get(jar.get('authjs.session-token'))
        if (!stored) return null
        const token = await config.callbacks.jwt({token: stored})
        if (!token) return null
        const expires = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString()
        return config.callbacks.session({session: {user: {name: token.name, email: token.email}, expires}, token})
      },
    }
  }
}

async function trial(options) {
  const server = await trialServer(options)
  const seen = {signIn: 0}
  const verifier = IdentityTokenVerifier.forClient(trialRealm, clientId, {library: jose, fetch: server.fetch, cooldownMs: 0})
  const login = createNextLogin({NextAuth: nextAuthFor(server, seen), Keycloak, app, verifier, clientSecret: server.clientSecret})
  return {server, seen, verifier, login, jar: new CookieJar()}
}

test('ID-197-A Next.js uygulaması ve kayıtlı dönüş adresi: demo hesabı tanınır', async () => {
  const {server, login, jar} = await trial()
  const loginUrl = await login.signIn(jar)
  assert.equal(loginUrl.searchParams.get('redirect_uri'), redirectUri)
  assert.equal(loginUrl.searchParams.get('code_challenge_method'), 'S256')
  assert.ok(loginUrl.searchParams.get('state'))
  assert.ok(loginUrl.searchParams.get('nonce'))
  // The secret stays on the server. The browser address never carries it.
  assert.equal(loginUrl.href.includes(server.clientSecret), false)

  const back = server.authorize(loginUrl)
  assert.deepEqual(await login.callback(back, jar), {status: 302, location: '/'})
  const session = await login.auth(jar)
  assert.deepEqual(session.user, {issuer, subject: 'demo-user'})

  const sent = JSON.stringify(session)
  const [tokens] = server.issued
  assert.equal(sent.includes(tokens.id_token), false)
  assert.equal(sent.includes(tokens.access_token), false)
  assert.equal(sent.includes(server.clientSecret), false)
})

test('ID-197-B Next.js için farklı state değeri: istek reddedilir, oturum oluşmaz', async () => {
  const {server, seen, login, jar} = await trial()
  const back = server.authorize(await login.signIn(jar))
  back.searchParams.set('state', 'baska-state')

  assert.deepEqual(await login.callback(back, jar), {status: 302, error: 'InvalidCheck'})
  assert.equal(server.exchanged, 0)
  assert.equal(seen.signIn, 0)
  assert.equal(jar.has('authjs.session-token'), false)
  assert.equal(await login.auth(jar), null)
})

test('ID-197-B Next.js başka bir girişin yanıtını reddeder', async () => {
  const {server, login, jar} = await trial()
  const other = new CookieJar()
  await login.signIn(jar)
  // Someone else's sign-in returns to this browser with their own code and state.
  const foreign = server.authorize(await login.signIn(other))

  assert.equal((await login.callback(foreign, jar)).error, 'InvalidCheck')
  assert.equal(await login.auth(jar), null)
})

test('ID-197-B Next.js yayımlanmamış anahtarla imzalı kimlik yanıtını reddeder', async () => {
  const {server, seen, login, jar} = await trial({forge: true})
  const back = server.authorize(await login.signIn(jar))

  assert.deepEqual(await login.callback(back, jar), {status: 302, error: 'AccessDenied'})
  assert.equal(server.exchanged, 1)
  assert.equal(seen.signIn, 1)
  assert.equal(jar.has('authjs.session-token'), false)
  assert.equal(await login.auth(jar), null)
})

test('ID-197-B Next.js kurulumu uyumsuz doğrulayıcıyı ve Auth.js dışı dönüş adresini reddeder', async () => {
  const server = await trialServer()
  const verifier = IdentityTokenVerifier.forClient(trialRealm, clientId, {library: jose, fetch: server.fetch})
  const other = IdentityTokenVerifier.forClient(realm, 'idpass-local', {library: jose, fetch: server.fetch})
  const options = {Keycloak, app, verifier, clientSecret: server.clientSecret}
  try {
    for (const url of ['https://elsewhere.example/api/auth', origin + '/wrong', origin + '/?forward=other']) {
      process.env.AUTH_URL = url
      assert.throws(() => idpassAuthConfig(options), /AUTH_URL/)
    }
    delete process.env.AUTH_URL
    delete process.env.NEXTAUTH_URL
    assert.throws(() => idpassAuthConfig(options), /AUTH_URL/)
  } finally {
    process.env.AUTH_URL = origin
  }

  assert.throws(() => idpassAuthConfig({...options, verifier: other}), /Geçersiz kimlik doğrulayıcı/)
  assert.throws(() => idpassAuthConfig({...options, app: {...app, redirectUri: `${origin}/`}}), /Auth.js dönüş yolu/)
  assert.throws(() => idpassAuthConfig({...options, clientSecret: ''}), /istemci anahtarı/)
  // The secret is never part of the app definition that browser code may read.
  assert.throws(() => idpassAuthConfig({...options, app: {...app, clientSecret: server.clientSecret}}), /gizli anahtar/)
})
