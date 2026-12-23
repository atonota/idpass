import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass} from '@atonota/idpass'
import {KeycloakLoginMetricsSource, LoginMetrics} from '@atonota/idpass/metrics'
import {connect} from '@atonota/idpass/registration'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`
const serviceToken = 'service-events-token'
const [firstClient, secondClient] = ['idpass-local', 'idpass-local-second'].map(id =>
  realm.clients.find(client => client.clientId === id),
)

class FakeClock {
  time = Date.now()
  now = () => this.time
  advance(ms) { this.time += ms }
}

class MemoryStorage {
  #items = new Map()
  getItem(key) { return this.#items.has(key) ? this.#items.get(key) : null }
  setItem(key, value) { this.#items.set(key, String(value)) }
  removeItem(key) { this.#items.delete(key) }
  values() { return [...this.#items.values()] }
}

// Stands in for Keycloak 26.8.2 configured by keycloak.json: checks passwords only on the server,
// stores LOGIN and LOGIN_ERROR events when enabled in keycloak.json, and serves the admin events API.
class LocalKeycloak {
  events = []
  requests = []
  #users = new Map()
  #clock
  #seq = 0

  constructor(clock) {
    this.#clock = clock
  }

  addUser(username, password, subject = 'user-' + (this.#users.size + 1)) {
    this.#users.set(username, {subject, password})
    return subject
  }

  recordAttempt({clientId, username, ok, durationMs, code = 'otp-654321'}) {
    const startedAt = this.#clock.now()
    this.#clock.advance(durationMs)
    const time = this.#clock.now()
    const type = ok ? 'LOGIN' : 'LOGIN_ERROR'
    if (!realm.eventsEnabled || !realm.enabledEventTypes.includes(type)) return
    const id = 'ev-' + (++this.#seq)
    const user = this.#users.get(username)
    this.events.push({
      id,
      type,
      realmId: realm.realm,
      clientId,
      userId: ok ? user?.subject ?? 'user-x' : undefined,
      sessionId: 'session-secret-' + id,
      ipAddress: '198.51.100.42',
      startedAt,
      time,
      ...(ok ? {} : {error: 'invalid_user_credentials ' + username}),
      details: {
        auth_method: 'openid-connect',
        username,
        code_id: 'code-secret-' + id,
        verification_code: code,
        duration_ms: String(durationMs),
      },
    })
  }

  KeycloakAdapter = (() => {
    const kc = this
    return class Adapter {
      nextFormInput = null
      authenticated = false

      constructor({url, realm: realmName, clientId}) {
        this.authServerUrl = url
        this.realm = realmName
        this.clientId = clientId
      }

      async init() { return this.authenticated }

      async login(options) {
        const registered = realm.clients.find(c => c.clientId === this.clientId)
        assert.ok(registered?.redirectUris.includes(options.redirectUri))
        // The person types credentials on Keycloak's own form, never in Idpass.
        const {username, password, durationMs} = this.nextFormInput
        this.nextFormInput = null
        const user = kc.#users.get(username)
        const ok = Boolean(user && user.password === password)
        kc.recordAttempt({clientId: this.clientId, username, ok, durationMs})
        if (!ok) throw Object.assign(new Error('invalid_user_credentials'), {error: 'invalid_grant'})
        const token = 'access-secret-' + (++kc.#seq)
        this.authenticated = true
        this.token = token
        this.tokenParsed = {
          iss: issuer,
          sub: user.subject,
          azp: this.clientId,
          exp: Math.floor(kc.#clock.now() / 1000) + 300,
          email_verified: true,
        }
      }

      clearToken() {
        this.authenticated = false
        this.token = undefined
        this.tokenParsed = undefined
      }
    }
  })()

  fetch = async (input, init = {}) => {
    const url = new URL(input)
    const auth = init.headers?.authorization ?? init.headers?.Authorization ?? ''
    this.requests.push({pathname: url.pathname, search: url.search, redirect: init.redirect})
    if (auth !== 'Bearer ' + serviceToken) return new Response(null, {status: 401})
    if (url.pathname !== `/admin/realms/${realm.realm}/events`) return new Response(null, {status: 404})
    const types = url.searchParams.getAll('type')
    const first = Number(url.searchParams.get('first') ?? 0)
    const max = Number(url.searchParams.get('max') ?? 100)
    // Keycloak returns matching events newest first.
    const matching = this.events
      .filter(event => types.length === 0 || types.includes(event.type))
      .sort((a, b) => b.time - a.time)
      .slice(first, first + max)
    return Response.json(matching)
  }
}

function createWorkspace() {
  const clock = new FakeClock()
  const keycloak = new LocalKeycloak(clock)
  const subject = keycloak.addUser('ayse@deneme.test', 'Dogru-Parola-123', 'user-20')
  const clientMetrics = new LoginMetrics({now: clock.now})
  const serverMetrics = new LoginMetrics({now: clock.now})
  const source = new KeycloakLoginMetricsSource({
    url: origin,
    realm: realm.realm,
    token: async () => serviceToken,
    fetch: keycloak.fetch,
  })

  const adapters = new Map()
  class TrackedKeycloak extends keycloak.KeycloakAdapter {
    constructor(config) {
      super(config)
      adapters.set(config.clientId, this)
    }
  }

  const appA = connect({
    url: origin,
    realm: realm.realm,
    clientId: firstClient.clientId,
    redirectUri: firstClient.redirectUris[0],
  }, TrackedKeycloak, {metrics: clientMetrics, clock})

  const appB = connect({
    url: origin,
    realm: realm.realm,
    clientId: secondClient.clientId,
    redirectUri: secondClient.redirectUris[0],
  }, TrackedKeycloak, {metrics: clientMetrics, clock})

  return {
    clock,
    keycloak,
    subject,
    clientMetrics,
    serverMetrics,
    source,
    appA,
    appB,
    adapterA: adapters.get(firstClient.clientId),
    adapterB: adapters.get(secondClient.clientId),
    close() { appA.close(); appB.close() },
  }
}

function assertNoSecrets(serialized, extras = []) {
  for (const secret of [
    'ayse@deneme.test',
    'ayse',
    'deneme.test',
    'Dogru-Parola-123',
    'Yanlis-Parola-99',
    'otp-654321',
    'access-secret-',
    'session-secret-',
    'code-secret-',
    serviceToken,
    'user-20',
    '198.51.100',
    ...extras,
  ]) {
    assert.equal(serialized.includes(secret), false, `gizli veri sızmamalı: ${secret}`)
  }
}

test('ID-20-A yalnız ilk uygulamada hatalı giriş denendiğinde hata sayısı yalnız ilk uygulamada artar', async () => {
  const ws = createWorkspace()
  try {
    ws.adapterA.nextFormInput = {username: 'ayse@deneme.test', password: 'Yanlis-Parola-99', durationMs: 180}
    await assert.rejects(ws.appA.login(), {message: 'Kimlik işlemi tamamlanamadı'})
    assert.equal(ws.appA.state.status, 'error')
    assert.equal(ws.appA.state.authenticated, false)
    assert.equal(ws.appB.state.authenticated, false)

    assert.equal(await ws.serverMetrics.collect(ws.source), 1)

    for (const metrics of [ws.clientMetrics, ws.serverMetrics]) {
      const first = metrics.forApp(firstClient.clientId)
      const second = metrics.forApp(secondClient.clientId)
      assert.equal(first.failures, 1)
      assert.equal(first.successes, 0)
      assert.equal(first.attempts, 1)
      assert.equal(first.lastDurationMs, 180)
      assert.equal(first.totalDurationMs, 180)
      assert.equal(first.averageDurationMs, 180)

      assert.equal(second.failures, 0)
      assert.equal(second.successes, 0)
      assert.equal(second.attempts, 0)
      assert.equal(second.lastDurationMs, null)
      assert.equal(second.totalDurationMs, 0)

      assertNoSecrets(JSON.stringify(metrics.snapshot()))
      assertNoSecrets(metrics.toPrometheus())
    }
  } finally {
    ws.close()
  }
})

test('ID-20-B ikinci uygulamada geçerli hesapla giriş başarılı olur ve hata sayılmaz', async () => {
  const ws = createWorkspace()
  try {
    ws.adapterB.nextFormInput = {username: 'ayse@deneme.test', password: 'Dogru-Parola-123', durationMs: 240}
    const state = await ws.appB.login()
    assert.deepEqual(state, {status: 'authenticated', authenticated: true})
    assert.deepEqual(ws.appB.identity, {issuer, subject: ws.subject})

    assert.equal(await ws.serverMetrics.collect(ws.source), 1)

    for (const metrics of [ws.clientMetrics, ws.serverMetrics]) {
      const first = metrics.forApp(firstClient.clientId)
      const second = metrics.forApp(secondClient.clientId)
      assert.equal(second.failures, 0)
      assert.equal(second.successes, 1)
      assert.equal(second.attempts, 1)
      assert.equal(second.lastDurationMs, 240)
      assert.equal(second.totalDurationMs, 240)
      assert.equal(second.averageDurationMs, 240)

      assert.equal(first.failures, 0)
      assert.equal(first.successes, 0)
      assert.equal(first.attempts, 0)

      assertNoSecrets(JSON.stringify(metrics.snapshot()))
      assertNoSecrets(metrics.toPrometheus())
    }
    assertNoSecrets(JSON.stringify(ws.appB.state))
  } finally {
    ws.close()
  }
})

test('Deneme: ölçüm kaynağına A için bir hata ve B için bir başarı eklendiğinde sayılar ve süreler uygulama bazında ayrılır', async () => {
  const ws = createWorkspace()
  try {
    ws.keycloak.recordAttempt({
      clientId: firstClient.clientId,
      username: 'ayse@deneme.test',
      ok: false,
      durationMs: 135,
    })
    ws.keycloak.recordAttempt({
      clientId: secondClient.clientId,
      username: 'ayse@deneme.test',
      ok: true,
      durationMs: 260,
    })

    assert.equal(await ws.serverMetrics.collect(ws.source), 2)
    // Re-collecting the same events must not double-count.
    assert.equal(await ws.serverMetrics.collect(ws.source), 0)

    const a = ws.serverMetrics.forApp(firstClient.clientId)
    const b = ws.serverMetrics.forApp(secondClient.clientId)
    assert.deepEqual(a, {
      clientId: firstClient.clientId,
      failures: 1,
      successes: 0,
      attempts: 1,
      measuredAttempts: 1,
      totalDurationMs: 135,
      averageDurationMs: 135,
      minDurationMs: 135,
      maxDurationMs: 135,
      lastDurationMs: 135,
    })
    assert.deepEqual(b, {
      clientId: secondClient.clientId,
      failures: 0,
      successes: 1,
      attempts: 1,
      measuredAttempts: 1,
      totalDurationMs: 260,
      averageDurationMs: 260,
      minDurationMs: 260,
      maxDurationMs: 260,
      lastDurationMs: 260,
    })

    const prom = ws.serverMetrics.toPrometheus()
    assert.match(prom, /idpass_login_failures_total\{client_id="idpass-local"\} 1/)
    assert.match(prom, /idpass_login_failures_total\{client_id="idpass-local-second"\} 0/)
    assert.match(prom, /idpass_login_successes_total\{client_id="idpass-local"\} 0/)
    assert.match(prom, /idpass_login_successes_total\{client_id="idpass-local-second"\} 1/)
    assert.match(prom, /idpass_login_duration_milliseconds_sum\{client_id="idpass-local"\} 135/)
    assert.match(prom, /idpass_login_duration_milliseconds_sum\{client_id="idpass-local-second"\} 260/)
    assertNoSecrets(prom)
  } finally {
    ws.close()
  }
})

test('Yönlendirme dönüşünde giriş süresi ve sonucu uygulama bazında ölçülür, depoya gizli veri yazılmaz', async () => {
  const clock = new FakeClock()
  const metrics = new LoginMetrics({now: clock.now})
  const storageA = new MemoryStorage()
  const storageB = new MemoryStorage()

  // Application A redirects to Keycloak, then returns with an authentication error after 320 ms.
  const page1A = new Idpass({
    authServerUrl: origin,
    realm: realm.realm,
    clientId: firstClient.clientId,
    authenticated: false,
    init: async () => false,
    login: () => new Promise(() => {}),
  }, {returnTo: firstClient.redirectUris[0], storage: storageA, metrics, clock})
  page1A.login().catch(() => {})
  await new Promise(resolve => setImmediate(resolve))
  for (const stored of storageA.values()) assertNoSecrets(stored)

  clock.advance(320)
  const locationA = {href: firstClient.redirectUris[0] + '?error=invalid_request&state=st-a'}
  const historyA = {state: null, replaceState(_, __, url) { locationA.href = url }}
  const adapterReturnA = {
    authServerUrl: origin,
    realm: realm.realm,
    clientId: firstClient.clientId,
    authenticated: false,
    async init() {
      this.onAuthError?.({error: 'invalid_request'})
      return false
    },
  }
  const page2A = new Idpass(adapterReturnA, {
    returnTo: firstClient.redirectUris[0],
    location: locationA,
    history: historyA,
    storage: storageA,
    metrics,
    clock,
  })
  await page2A.start()
  page1A.close()
  page2A.close()

  // Application B redirects to Keycloak, then returns with a valid authorization code after 410 ms.
  const page1B = new Idpass({
    authServerUrl: origin,
    realm: realm.realm,
    clientId: secondClient.clientId,
    authenticated: false,
    init: async () => false,
    login: () => new Promise(() => {}),
  }, {returnTo: secondClient.redirectUris[0], storage: storageB, metrics, clock})
  page1B.login().catch(() => {})
  await new Promise(resolve => setImmediate(resolve))

  clock.advance(410)
  const locationB = {href: secondClient.redirectUris[0] + '?code=secret-auth-code&state=st-b'}
  const historyB = {state: null, replaceState(_, __, url) { locationB.href = url }}
  const adapterReturnB = {
    authServerUrl: origin,
    realm: realm.realm,
    clientId: secondClient.clientId,
    authenticated: false,
    async init() {
      this.authenticated = true
      this.tokenParsed = {
        iss: issuer,
        sub: 'user-20',
        azp: secondClient.clientId,
        exp: Math.floor(clock.now() / 1000) + 300,
        email_verified: true,
      }
      return true
    },
  }
  const page2B = new Idpass(adapterReturnB, {
    returnTo: secondClient.redirectUris[0],
    location: locationB,
    history: historyB,
    storage: storageB,
    metrics,
    clock,
  })
  await page2B.start()
  assert.equal(page2B.state.authenticated, true)
  page1B.close()

  // Re-mounting on the already initialized adapter does not double-count.
  page2B.close()
  const remountB = new Idpass(adapterReturnB, {
    returnTo: secondClient.redirectUris[0],
    location: locationB,
    history: historyB,
    storage: storageB,
    metrics,
    clock,
  })
  await remountB.start()
  remountB.close()

  assert.equal(metrics.forApp(firstClient.clientId).failures, 1)
  assert.equal(metrics.forApp(firstClient.clientId).successes, 0)
  assert.equal(metrics.forApp(firstClient.clientId).lastDurationMs, 320)

  assert.equal(metrics.forApp(secondClient.clientId).failures, 0)
  assert.equal(metrics.forApp(secondClient.clientId).successes, 1)
  assert.equal(metrics.forApp(secondClient.clientId).lastDurationMs, 410)
  assert.deepEqual(storageA.values(), [])
  assert.deepEqual(storageB.values(), [])
  assertNoSecrets(JSON.stringify(metrics.snapshot()), ['secret-auth-code', 'st-a', 'st-b'])
})

test('Keycloak ayarları LOGIN ve LOGIN_ERROR olaylarını saklar ve güvensiz girdiler reddedilir', () => {
  assert.equal(realm.eventsEnabled, true)
  assert.ok(realm.enabledEventTypes.includes('LOGIN'))
  assert.ok(realm.enabledEventTypes.includes('LOGIN_ERROR'))
  const serviceAccount = realm.users.find(user => user.serviceAccountClientId === 'idpass-alerts')
  assert.ok(serviceAccount?.clientRoles?.['realm-management']?.includes('view-events'))

  let requests = 0
  const fetch = async () => { requests++; throw new Error('network') }
  for (const badUrl of [
    'http://keycloak.example.test',
    'https://user:pass@keycloak.example.test',
    'https://keycloak.example.test/?x=1',
    'https://keycloak.example.test/#frag',
  ]) {
    assert.throws(() => new KeycloakLoginMetricsSource({
      url: badUrl,
      realm: realm.realm,
      token: async () => serviceToken,
      fetch,
    }), TypeError)
  }
  assert.throws(() => new KeycloakLoginMetricsSource({
    url: 'https://keycloak.example.test',
    realm: '..',
    token: async () => serviceToken,
    fetch,
  }), TypeError)
  assert.equal(requests, 0)

  const metrics = new LoginMetrics()
  assert.throws(() => metrics.recordFailure('ayse@deneme.test', 50), TypeError)
  assert.throws(() => metrics.recordFailure('aaaaaaaaaa.bbbbbbbbbb.cccccccccc', 50), TypeError)
  assert.throws(() => metrics.recordFailure('idpass-local', -1), TypeError)
  assert.throws(() => metrics.recordFailure('idpass-local', Number.NaN), TypeError)
  assert.throws(() => new Idpass({init: async () => false}, {returnTo: 'http://localhost:5173/', metrics: {}}), TypeError)
})

test('Çoklu giriş süreleri özetlenir, giriş dışı olaylar ve yinelenen tamamlamalar sayılmaz', async () => {
  const clock = new FakeClock()
  const metrics = new LoginMetrics({now: clock.now})

  const first = metrics.startAttempt(firstClient.clientId)
  clock.advance(100)
  first.fail()
  clock.advance(500)
  first.succeed() // second settle on same attempt is ignored

  await assert.rejects(metrics.measure(firstClient.clientId, async () => {
    clock.advance(300)
    throw new Error('wrong_password')
  }))

  await metrics.measure(secondClient.clientId, async () => {
    clock.advance(150)
    return 'ok'
  })

  // Non-login events are ignored.
  assert.equal(metrics.handle({id: 'r-1', type: 'REFRESH_TOKEN', clientId: firstClient.clientId, time: clock.now()}), false)
  assert.equal(metrics.handle({id: 'u-1', type: 'UPDATE_EMAIL', clientId: firstClient.clientId, time: clock.now()}), false)

  const summaryA = metrics.forApp(firstClient.clientId)
  assert.equal(summaryA.failures, 2)
  assert.equal(summaryA.successes, 0)
  assert.equal(summaryA.attempts, 2)
  assert.equal(summaryA.minDurationMs, 100)
  assert.equal(summaryA.maxDurationMs, 300)
  assert.equal(summaryA.averageDurationMs, 200)
  assert.equal(summaryA.totalDurationMs, 400)
  assert.equal(summaryA.lastDurationMs, 300)

  const summaryB = metrics.forApp(secondClient.clientId)
  assert.equal(summaryB.failures, 0)
  assert.equal(summaryB.successes, 1)
  assert.equal(summaryB.averageDurationMs, 150)
})

