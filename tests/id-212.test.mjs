import test from 'node:test'
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {AccountEntry, MemoryEntryTransactions, MemoryBrowserSessions, KeycloakTokenEndpoint} from '../account/entry.mjs'

const ISSUER = 'https://id.example/realms/idpass'
const CLIENT = 'idpass-account'
const REDIRECT = 'https://account.idpass.example/callback'
const NOW = 1_800_000_000_000
const FAILED = /Hesap ekranı açılamadı/

const jwt = payload => [{alg: 'RS256'}, payload].map(part => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.') + '.sig'

// Stands in for the Keycloak signature check. It accepts any token it was told is signed,
// so the client checks in AccountEntry are what must refuse a foreign answer.
function signatureOnly() {
  return async idToken => {
    const payload = JSON.parse(Buffer.from(idToken.split('.')[1], 'base64url').toString())
    if (payload.iss !== ISSUER) throw new Error('bad')
    return {issuer: ISSUER, subject: payload.sub}
  }
}

function tokenEndpoint(answer) {
  const calls = []
  return {calls, async exchange(request) { calls.push(request); return answer(request) }}
}

// One server: its session store, its waiting sign-ins and the account entry.
function server(endpoint, {time = () => NOW, verifyAccessToken = async token => ({iss: ISSUER, aud: CLIENT, azp: CLIENT, sub: token, exp: NOW / 1000 + 60})} = {}) {
  const sessions = new MemoryBrowserSessions({now: time})
  const account = new AccountEntry({
    issuer: ISSUER, clientId: CLIENT, redirectUri: REDIRECT, tokens: endpoint, verifyIdToken: signatureOnly(),
    sessions, verifyAccessToken, transactions: new MemoryEntryTransactions({now: time}), now: time,
  })
  // A browser keeps only its cookie. The server resolves the session from that cookie on each request.
  const browser = () => {
    const {cookie} = sessions.issue()
    return {cookie, session: () => sessions.resolve(cookie)}
  }
  return {sessions, account, browser}
}

// The answer Keycloak gives for the nonce of the sign-in it is answering.
function ownAnswer(sub = 'user-1') {
  const nonces = []
  const endpoint = tokenEndpoint(() => ({access_token: sub, id_token: jwt({iss: ISSUER, aud: CLIENT, azp: CLIENT, sub, nonce: nonces.at(-1)})}))
  return {endpoint, remember: start => nonces.push(new URL(start.url).searchParams.get('nonce'))}
}

const callback = (start, extra = {}) => REDIRECT + '?' + new URLSearchParams({state: start.state, code: 'code-1', ...extra})

test('ID-212-A hesap adresine geçerli oturumla dönüşte kişinin kendi güvenlik ekranı açılır', async () => {
  const {endpoint, remember} = ownAnswer()
  const {account, browser} = server(endpoint)
  const person = browser()
  const start = await account.start(person.session())
  remember(start)
  const url = new URL(start.url)
  assert.equal(url.origin + url.pathname, ISSUER + '/protocol/openid-connect/auth')
  assert.equal(url.searchParams.get('client_id'), CLIENT)
  assert.equal(url.searchParams.get('redirect_uri'), REDIRECT)
  assert.equal(url.searchParams.get('response_type'), 'code')
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256')
  assert.match(url.searchParams.get('scope'), /\bopenid\b/)

  const screen = await account.complete({url: callback(start, {iss: ISSUER}), session: person.session()})
  assert.deepEqual(screen, {screen: 'security', issuer: ISSUER, subject: 'user-1'})
  // The code went back with this client's own PKCE proof.
  const [call] = endpoint.calls
  assert.equal(call.clientId, CLIENT)
  assert.equal(call.redirectUri, REDIRECT)
  assert.equal(createHash('sha256').update(call.codeVerifier).digest('base64url'), url.searchParams.get('code_challenge'))
  // Nothing secret is handed to the page, and the session id never leaves the server.
  assert.equal(JSON.stringify(screen).includes('code-1'), false)
  assert.deepEqual(Object.keys(person.session()), [])
})

test('ID-212-B başka istemciye düzenlenmiş yanıtta hesap ekranı açılmaz', async () => {
  const foreign = [
    nonce => ({id_token: jwt({iss: ISSUER, aud: 'other-app', sub: 'user-1', nonce})}),
    nonce => ({id_token: jwt({iss: ISSUER, aud: [CLIENT, 'other-app'], azp: 'other-app', sub: 'user-1', nonce})}),
    () => ({id_token: jwt({iss: ISSUER, aud: CLIENT, azp: CLIENT, sub: 'user-1', nonce: 'other-nonce'})}),
    () => ({}),
  ]
  for (const answer of foreign) {
    let nonce
    const {account, browser} = server(tokenEndpoint(() => answer(nonce)))
    const person = browser()
    const start = await account.start(person.session())
    nonce = new URL(start.url).searchParams.get('nonce')
    await assert.rejects(account.complete({url: callback(start), session: person.session()}), FAILED)
  }
})

test('ID-212 başka tarayıcı aynı dönüş adresiyle girişi açamaz ve asıl girişi tüketemez', async () => {
  const {endpoint, remember} = ownAnswer()
  const {account, browser} = server(endpoint)
  const person = browser()
  const attacker = browser()
  const start = await account.start(person.session())
  remember(start)

  // The attacker got the full callback address, but has its own cookie.
  await assert.rejects(account.complete({url: callback(start), session: attacker.session()}), FAILED)
  await assert.rejects(account.complete({url: callback(start), session: attacker.session()}), FAILED)
  assert.equal(endpoint.calls.length, 0)

  // The person who started the sign-in can still finish it.
  const screen = await account.complete({url: callback(start), session: person.session()})
  assert.equal(screen.subject, 'user-1')
  assert.equal(endpoint.calls.length, 1)
})

test('ID-212 oturum kimliği adres veya istemci verisinden alınmaz', async () => {
  const {endpoint, remember} = ownAnswer()
  const {account, browser, sessions} = server(endpoint)
  const person = browser()
  const start = await account.start(person.session())
  remember(start)

  // Values the page could send are not sessions.
  for (const session of [person.cookie, start.state, {id: person.cookie}, {}, Object.freeze(Object.create(null)), null, undefined]) {
    await assert.rejects(account.complete({url: callback(start), session}), FAILED)
    await assert.rejects(account.start(session), FAILED)
  }
  // A session named in the callback address is ignored.
  await assert.rejects(account.complete({url: callback(start, {session: person.cookie})}), FAILED)
  // A session from another server's store is not this server's session.
  const other = new MemoryBrowserSessions({now: () => NOW}).issue().session
  await assert.rejects(account.complete({url: callback(start), session: other}), FAILED)
  // A cookie that this server never issued gives no session.
  assert.equal(sessions.resolve('A'.repeat(43)), null)
  assert.equal(sessions.resolve('not a cookie'), null)
  assert.equal(endpoint.calls.length, 0)

  // None of the tries above burned the real sign-in.
  assert.equal((await account.complete({url: callback(start), session: person.session()})).subject, 'user-1')
})

test('ID-212 tekrar kullanılan dönüş reddedilir ve eşzamanlı iki dönüşten yalnız biri açılır', async () => {
  const {endpoint, remember} = ownAnswer()
  const {account, browser} = server(endpoint)
  const person = browser()

  const first = await account.start(person.session())
  remember(first)
  assert.equal((await account.complete({url: callback(first), session: person.session()})).subject, 'user-1')
  await assert.rejects(account.complete({url: callback(first), session: person.session()}), FAILED)

  const second = await account.start(person.session())
  remember(second)
  const results = await Promise.allSettled([
    account.complete({url: callback(second), session: person.session()}),
    account.complete({url: callback(second), session: person.session()}),
  ])
  assert.deepEqual(results.map(result => result.status).sort(), ['fulfilled', 'rejected'])
  assert.equal(endpoint.calls.length, 2)
})

test('ID-212 bozuk dönüş ve tekrarlı iss reddedilir', async () => {
  const {endpoint, remember} = ownAnswer()
  const {account, browser} = server(endpoint)
  const person = browser()
  const session = person.session()

  const start = await account.start(session)
  remember(start)
  await assert.rejects(account.complete({url: callback({state: 'forged'}), session}), FAILED)
  await assert.rejects(account.complete({
    url: 'https://evil.example/callback?' + new URLSearchParams({state: start.state, code: 'c'}), session,
  }), FAILED)
  await assert.rejects(account.complete({url: callback(start, {error: 'access_denied'}), session}), FAILED)
  // The failed try above used the state once. It cannot be used again.
  await assert.rejects(account.complete({url: callback(start), session}), FAILED)

  const repeated = await account.start(session)
  remember(repeated)
  const twice = new URL(callback(repeated))
  twice.searchParams.append('iss', ISSUER)
  twice.searchParams.append('iss', ISSUER)
  await assert.rejects(account.complete({url: twice.href, session}), FAILED)

  const foreignIss = await account.start(session)
  remember(foreignIss)
  await assert.rejects(account.complete({url: callback(foreignIss, {iss: 'https://evil.example/realms/idpass'}), session}), FAILED)
  assert.equal(endpoint.calls.length, 0)

  const good = await account.start(session)
  remember(good)
  assert.equal((await account.complete({url: callback(good), session})).subject, 'user-1')
})

test('ID-212 süresi geçen giriş ve sona eren oturum kullanılamaz', async () => {
  let time = NOW
  const {endpoint, remember} = ownAnswer()
  const {account, browser, sessions} = server(endpoint, {time: () => time})
  const person = browser()

  const late = await account.start(person.session())
  remember(late)
  time += 11 * 60 * 1000
  await assert.rejects(account.complete({url: callback(late), session: person.session()}), FAILED)

  const ended = await account.start(person.session())
  remember(ended)
  const session = person.session()
  sessions.end(session)
  assert.equal(person.session(), null)
  await assert.rejects(account.complete({url: callback(ended), session}), FAILED)
  assert.equal(endpoint.calls.length, 0)
})

test('ID-212 giriş başlatma yalnız sunucu oturumunu kabul eder', async () => {
  const {account, browser} = server(tokenEndpoint(() => ({})))
  await assert.rejects(account.start(), /Giriş seçenekleri sunucuda belirlenir/)
  await assert.rejects(account.start(browser().session(), {prompt: 'none'}), /Giriş seçenekleri sunucuda belirlenir/)
  assert.throws(() => new AccountEntry({
    issuer: ISSUER, clientId: CLIENT, redirectUri: REDIRECT, tokens: tokenEndpoint(() => ({})), verifyIdToken: signatureOnly(),
  }), /Geçersiz oturum deposu/)
})

test('ID-212 Keycloak belirteç bağdaştırıcısı kodu kendi istemcisiyle değiştirir', async () => {
  const requests = []
  const tokens = new KeycloakTokenEndpoint({
    issuer: ISSUER,
    fetch: async (url, init) => { requests.push({url, init}); return {ok: true, status: 200, json: async () => ({id_token: 'x'})} },
  })
  assert.deepEqual(await tokens.exchange({code: 'c', codeVerifier: 'v', clientId: CLIENT, redirectUri: REDIRECT}), {id_token: 'x'})
  assert.equal(requests[0].url, ISSUER + '/protocol/openid-connect/token')
  const body = new URLSearchParams(requests[0].init.body)
  assert.equal(body.get('grant_type'), 'authorization_code')
  assert.equal(body.get('client_id'), CLIENT)
  assert.equal(body.get('code_verifier'), 'v')
  assert.throws(() => new KeycloakTokenEndpoint({issuer: 'http://id.example/realms/idpass'}), /Geçersiz kimlik sağlayıcı adresi/)
})

test('ID-212: the server binds the access grant to the verified browser only', async () => {
  const {endpoint, remember} = ownAnswer()
  const {sessions, account, browser} = server(endpoint)
  const owner = browser(), other = browser()
  const start = await account.start(owner.session())
  remember(start)
  await account.complete({url: callback(start), session: owner.session()})
  assert.equal(sessions.access(owner.session()).subject, 'user-1')
  assert.equal(sessions.access(other.session()), null)
  sessions.end(owner.session())
  assert.equal(sessions.access(owner.session()), null)
})

test('ID-212: reject foreign, mismatched or expired access before storing it', async () => {
  for (const change of [{azp: 'other'}, {aud: 'other'}, {sub: 'other'}, {iss: 'other'}, {exp: NOW / 1000}]) {
    const {endpoint, remember} = ownAnswer()
    const {sessions, account, browser} = server(endpoint, {
      verifyAccessToken: async () => ({iss: ISSUER, azp: CLIENT, aud: CLIENT, sub: 'user-1', exp: NOW / 1000 + 60, ...change})
    })
    const owner = browser()
    const start = await account.start(owner.session())
    remember(start)
    await assert.rejects(account.complete({url: callback(start), session: owner.session()}), FAILED)
    assert.equal(sessions.access(owner.session()), null)
  }
})
