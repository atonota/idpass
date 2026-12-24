import test from 'node:test'
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import {ReactNativeLogin, reactNativeLinking} from '../sdk/reactnative/login.mjs'

const issuer = 'https://id.example.test/realms/demo'
const clientId = 'idpass-reactnative'
const redirectUri = 'com.example.demo:/callback'
const RS256 = {name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'}
const encode = text => new TextEncoder().encode(text)
const b64 = value => Buffer.from(value).toString('base64url')

// Stands in for Keycloak: the sign-in page, the token endpoint and jose jwtVerify with the realm keys.
async function keycloak({answerState, answerNonce, extraIss, ttl = 300, error} = {}) {
  const keys = await crypto.subtle.generateKey(RS256, false, ['sign', 'verify'])
  const pending = new Map()
  const calls = {token: 0}

  async function sign(payload) {
    const head = b64(JSON.stringify({alg: 'RS256', typ: 'JWT', kid: 'demo'}))
    const body = b64(JSON.stringify(payload))
    const signature = await crypto.subtle.sign(RS256, keys.privateKey, encode(`${head}.${body}`))
    return `${head}.${body}.${b64(signature)}`
  }

  // The person approves the sign-in in the system browser.
  function approve(url) {
    const address = new URL(url)
    assert.equal(address.origin + address.pathname, `${issuer}/protocol/openid-connect/auth`)
    const query = address.searchParams
    assert.equal(query.get('client_id'), clientId)
    assert.equal(query.get('redirect_uri'), redirectUri)
    assert.equal(query.get('response_type'), 'code')
    assert.equal(query.get('scope'), 'openid')
    assert.equal(query.get('code_challenge_method'), 'S256')
    assert.ok(query.get('code_challenge') && query.get('state') && query.get('nonce'))
    const code = `code-${randomUUID()}`
    pending.set(code, {challenge: query.get('code_challenge'), nonce: answerNonce ?? query.get('nonce')})
    const back = new URL(query.get('redirect_uri'))
    back.searchParams.set('state', answerState ?? query.get('state'))
    back.searchParams.set('iss', issuer)
    if (extraIss) back.searchParams.append('iss', extraIss)
    if (error) back.searchParams.set('error', error)
    else back.searchParams.set('code', code)
    return back.href
  }

  async function fetch(url, init) {
    calls.token++
    assert.equal(url, `${issuer}/protocol/openid-connect/token`)
    assert.equal(init.method, 'POST')
    const form = new URLSearchParams(init.body)
    const entry = pending.get(form.get('code'))
    pending.delete(form.get('code'))
    const proof = b64(await crypto.subtle.digest('SHA-256', encode(form.get('code_verifier') ?? '')))
    if (!entry || proof !== entry.challenge || form.get('grant_type') !== 'authorization_code' ||
        form.get('client_id') !== clientId || form.get('redirect_uri') !== redirectUri) {
      return {ok: false, status: 400, json: async () => ({error: 'invalid_grant'})}
    }
    const now = Math.floor(Date.now() / 1000)
    const idToken = await sign({iss: issuer, aud: clientId, azp: clientId, sub: 'demo-user',
      preferred_username: 'demo', email: 'demo@example.test', nonce: entry.nonce, iat: now, exp: now + 300})
    return {ok: true, status: 200,
      json: async () => ({token_type: 'Bearer', access_token: `access-${randomUUID()}`, expires_in: ttl, id_token: idToken})}
  }

  async function verify(token, {issuer: iss, audience, algorithms, maxTokenAge}) {
    const [head, body, signature] = token.split('.')
    const header = JSON.parse(Buffer.from(head, 'base64url'))
    if (!algorithms.includes(header.alg) || header.alg !== 'RS256') throw new Error('alg')
    const ok = await crypto.subtle.verify(RS256, keys.publicKey, Buffer.from(signature, 'base64url'), encode(`${head}.${body}`))
    if (!ok) throw new Error('signature verification failed')
    const payload = JSON.parse(Buffer.from(body, 'base64url'))
    const now = Math.floor(Date.now() / 1000)
    if (payload.iss !== iss || ![payload.aud].flat().includes(audience)) throw new Error('claim')
    if (payload.exp <= now || now - payload.iat > maxTokenAge) throw new Error('expired')
    return {payload, protectedHeader: header}
  }

  return {approve, fetch, verify, calls}
}

// Stands in for React Native Linking on the phone.
function phone(provider, {cancel = false} = {}) {
  const handlers = new Set()
  const opened = []
  let removed = 0
  const Linking = {
    addEventListener(name, handler) {
      assert.equal(name, 'url')
      handlers.add(handler)
      return {remove() { removed++; handlers.delete(handler) }}
    },
    async openURL(url) {
      opened.push(url)
      // When the person cancels, the browser never returns to the app.
      if (cancel) return
      setTimeout(() => {
        // Another deep link arrives first. Only the registered return address may end the sign-in.
        for (const handler of handlers) handler({url: 'com.example.demo:/other?code=x&state=y'})
        const back = provider.approve(url)
        for (const handler of handlers) handler({url: back})
      }, 1)
    },
  }
  return {Linking, opened, removed: () => removed, listening: () => handlers.size}
}

async function setup(options = {}) {
  const provider = await keycloak(options)
  const device = phone(provider, options)
  const login = new ReactNativeLogin({issuer, clientId, redirectUri, verify: provider.verify,
    fetch: options.browserFetch ? undefined : provider.fetch, authorize: reactNativeLinking({Linking: device.Linking, timeoutMs: options.timeoutMs}),
    now: options.now})
  return {provider, device, login}
}

test('ID-191-A: React Native uygulaması ve kayıtlı dönüş adresi ile demo hesabı tanınır', async () => {
  const {provider, device, login} = await setup()
  const account = await login.signIn()
  assert.deepEqual(account, {subject: 'demo-user', username: 'demo', email: 'demo@example.test'})
  assert.deepEqual(login.account, account)
  assert.match(login.accessToken, /^access-/)
  assert.equal(provider.calls.token, 1)
  assert.equal(device.opened.length, 1)
  assert.equal(device.removed(), 1)
  assert.equal(device.listening(), 0)
})

test('ID-191-B: React Native için farklı state değeri reddedilir ve oturum oluşmaz', async () => {
  const {provider, device, login} = await setup({answerState: 'baska-girisin-state-degeri'})
  await assert.rejects(login.signIn(), /Bu giriş yanıtı bu girişe ait değil/)
  assert.equal(login.account, null)
  assert.equal(login.accessToken, null)
  assert.equal(provider.calls.token, 0)
  assert.equal(device.listening(), 0)
})

test('ID-191: başka girişin nonce değeri reddedilir ve oturum oluşmaz', async () => {
  const {login} = await setup({answerNonce: 'baska-girisin-nonce-degeri'})
  await assert.rejects(login.signIn(), /Geçersiz kimlik yanıtı/)
  assert.equal(login.account, null)
})

test('ID-191: dönüş adresinde ikinci iss değeri varsa yanıt reddedilir', async () => {
  for (const extraIss of ['https://evil.example.test/realms/demo', issuer]) {
    const {provider, device, login} = await setup({extraIss})
    await assert.rejects(login.signIn(), /Bu giriş yanıtı bu girişe ait değil/)
    assert.equal(login.account, null)
    assert.equal(login.accessToken, null)
    assert.equal(provider.calls.token, 0)
    assert.equal(device.listening(), 0)
  }
})

test('ID-191: kimlik süresi dolunca oturum bilgisi verilmez', async () => {
  let clock
  const {login} = await setup({now: () => clock ?? Date.now()})
  const start = Date.now()
  const account = await login.signIn()
  // The ID token expires 300 seconds after sign-in. One second earlier it is still valid.
  clock = start + 299_000
  assert.deepEqual(login.account, account)
  assert.match(login.accessToken, /^access-/)
  clock = Date.now() + 301_000
  assert.equal(login.account, null)
  assert.equal(login.accessToken, null)
  // An expired session does not come back when the clock moves back.
  clock = start
  assert.equal(login.account, null)
  assert.equal(login.accessToken, null)
})

test('ID-191: kişi girişi iptal ederse oturum açılmaz', async () => {
  const {provider, device, login} = await setup({cancel: true, timeoutMs: 20})
  assert.equal(await login.signIn(), null)
  assert.equal(login.account, null)
  assert.equal(provider.calls.token, 0)
  assert.equal(device.listening(), 0)
})

test('ID-191: güvenli olmayan dönüş adresi kabul edilmez', async () => {
  const {provider} = await setup()
  for (const address of ['demo:/callback', 'http://demo.example.test/callback', `${redirectUri}?x=1`]) {
    assert.throws(() => new ReactNativeLogin({issuer, clientId, redirectUri: address, verify: provider.verify,
      fetch: provider.fetch, authorize: async () => null}), TypeError)
  }
})

test('ID-191 erişim süresi daha kısaysa oturum önce o sürede biter', async () => {
  let now = Date.now()
  const {login} = await setup({ttl: 10, now: () => now})
  await login.signIn()
  assert.ok(login.accessToken)
  now += 10000
  assert.equal(login.accessToken, null)
  assert.equal(login.account, null)
})

test('ID-191 iptal ve hizmet kesintisi ayrı sonuçlar verir', async () => {
  const cancelled = await setup({error: 'access_denied'})
  assert.equal(await cancelled.login.signIn(), null)
  const unavailable = await setup({error: 'temporarily_unavailable'})
  await assert.rejects(unavailable.login.signIn(), /sağlayıcı/)
  assert.equal(unavailable.provider.calls.token, 0)
})

test('ID-191 tarayıcı isteği doğru pencereye bağlıdır', async t => {
  let send
  t.mock.method(globalThis, 'fetch', function (...args) {
    assert.equal(this === globalThis, true)
    return send(...args)
  })
  const device = await setup({browserFetch: true})
  send = device.provider.fetch
  assert.ok(await device.login.signIn())
})
