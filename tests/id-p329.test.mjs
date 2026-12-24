// ID-P329 (IP-S06): the management service is cut off for a short time.
// The existing client signs in before, during and after the cut. Related work: ID-172.
// No Frappe site runs in CI. A small local HTTP server stands in for the Frappe panel API,
// and a second one stands in for the Keycloak 26 token introspection endpoint.
// The panel server really stops: it closes its socket and drops open connections.
// A real Frappe site and a real Keycloak are not verified by this file.
// Every organization, client, user and token is made for this run. No production service is used.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {randomUUID} from 'node:crypto'
import {ControlOutageLogin, HttpControlPanel, KeycloakIntrospection, MemorySettingsStore} from '@atonota/idpass/cloud/control-outage'

const realm = 'idpass-deneme-p329'
const audience = 'idpass-gateway-p329'
const panelToken = 'panel-' + randomUUID()
const clientAuth = 'Basic ' + Buffer.from('idpass-gateway-p329:' + randomUUID()).toString('base64')

async function listen(server, port = 0) {
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', () => { server.off('error', reject); resolve() })
  })
  return server.address().port
}

async function shut(server) {
  if (!server.listening) return
  const closed = new Promise(resolve => server.close(resolve))
  server.closeAllConnections()
  await closed
}

// The Frappe panel API. `apps` holds the trial settings. `stop()` and `start()` cut and restore it.
function frappePanel() {
  const apps = new Map()
  const log = []
  let server, port
  // Each answer closes its connection, so a later request always opens a new one to the current server.
  const make = () => createServer((req, res) => {
    log.push(req.url)
    res.shouldKeepAlive = false
    const match = new URL(req.url, 'http://127.0.0.1').pathname.match(/^\/api\/organizations\/([^/]+)\/applications\/([^/]+)$/)
    if (req.method !== 'GET' || !match || req.headers.authorization !== 'Bearer ' + panelToken) {
      res.writeHead(match ? 401 : 404).end()
      return
    }
    const app = apps.get(decodeURIComponent(match[1]) + '/' + decodeURIComponent(match[2]))
    if (!app) { res.writeHead(404).end(); return }
    res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(app))
  })
  return {
    apps, log,
    set: (organization, clientId, value) => apps.set(organization + '/' + clientId, {organization, clientId, ...value}),
    get url() { return `http://127.0.0.1:${port}` },
    async start() { server = make(); port = await listen(server, port) },
    async stop() { await shut(server) },
  }
}

// The Keycloak introspection endpoint. It answers only for tokens it issued in this run.
function keycloakServer() {
  const tokens = new Map()
  let calls = 0
  let server, port
  return {
    get calls() { return calls },
    get url() { return `http://127.0.0.1:${port}` },
    issue(claims) {
      const token = 'at-' + randomUUID()
      tokens.set(token, {active: true, typ: 'Bearer', aud: audience, exp: Math.floor(Date.now() / 1000) + 300, ...claims})
      return token
    },
    async start() {
      server = createServer(async (req, res) => {
        calls++
        let text = ''
        for await (const chunk of req) text += chunk
        const path = `/realms/${realm}/protocol/openid-connect/token/introspect`
        if (req.method !== 'POST' || req.url !== path) { res.writeHead(404).end(); return }
        if (req.headers.authorization !== clientAuth) { res.writeHead(401).end(); return }
        const claims = tokens.get(new URLSearchParams(text).get('token'))
        const body = claims?.active ? {iss: `${this.url}/realms/${realm}`, ...claims} : {active: false}
        res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(body))
      })
      port = await listen(server)
    },
    async stop() { await shut(server) },
  }
}

async function trial(t) {
  const panel = frappePanel()
  const keycloak = keycloakServer()
  await panel.start()
  await keycloak.start()
  t.after(async () => { await panel.stop(); await keycloak.stop() })
  panel.set('kurum-p329', 'muhasebe-p329', {enabled: true, version: 1})
  const store = new MemorySettingsStore()
  const createLogin = panelTimeout => new ControlOutageLogin({
    audience,
    store,
    maxAge: 5 * 60_000,
    panel: new HttpControlPanel({url: panel.url, token: async () => panelToken, timeout: panelTimeout}),
    keycloak: new KeycloakIntrospection({url: keycloak.url, realm, clientAuth: async () => clientAuth}),
  })
  const token = (extra = {}) => keycloak.issue({sub: 'deneme-kisi-p329', azp: 'muhasebe-p329', organization: ['kurum-p329'], ...extra})
  const request = (extra = {}) => ({organization: 'kurum-p329', clientId: 'muhasebe-p329', accessToken: token(extra), ...extra.request})
  return {panel, keycloak, store, login: createLogin(), createLogin, token, request}
}

const signedIn = source => ({ok: true, subject: 'deneme-kisi-p329', organization: 'kurum-p329', clientId: 'muhasebe-p329', source})

test('IP-S06: panel kısa süre kesilince mevcut istemcinin oturumu sürer', async t => {
  const {panel, keycloak, login, request} = await trial(t)

  // 1. The panel is up. The existing client signs in and the panel setting is checked.
  assert.deepEqual(await login.login(request()), signedIn('panel'))

  // 2. The panel stops. The same client signs in again with the verified setting.
  await panel.stop()
  await assert.rejects(fetch(panel.url + '/api/organizations/kurum-p329/applications/muhasebe-p329'), 'Panel gerçekten kapalı olmalı')
  const asked = panel.log.length
  const before = keycloak.calls
  assert.deepEqual(await login.login(request()), signedIn('cache'))
  assert.deepEqual(await login.login(request()), signedIn('cache'))
  assert.equal(panel.log.length, asked, 'Kapalı panel hiçbir isteği yanıtlamadı')
  assert.equal(keycloak.calls, before + 2, 'Keycloak kesinti sırasında da her oturumu doğruladı')

  // 3. The panel returns. The next sign-in reads the panel again.
  await panel.start()
  assert.deepEqual(await login.login(request()), signedIn('panel'))
  assert.equal(panel.log.length, asked + 1)
})

test('IP-S06 red: panel kesintisinde yeni yetki kendiliğinden verilmez', async t => {
  const {panel, login, request} = await trial(t)
  assert.deepEqual(await login.login(request()), signedIn('panel'))

  // The panel grants a second application, but the panel stops before anyone reads it.
  panel.set('kurum-p329', 'bordro-p329', {enabled: true, version: 1})
  await panel.stop()
  const unavailable = {ok: false, reason: 'control-unavailable'}

  // A client that was never verified gets no access from the outage.
  assert.deepEqual(await login.login(request({azp: 'bordro-p329', request: {clientId: 'bordro-p329'}})), unavailable)
  // A known client cannot borrow its setting for another organization.
  assert.deepEqual(await login.login(request({organization: ['kurum-p329', 'kurum-yeni-p329'], request: {organization: 'kurum-yeni-p329'}})), unavailable)
  // A session for another organization or another client is still refused.
  assert.deepEqual(await login.login(request({organization: ['kurum-yeni-p329']})), {ok: false, reason: 'organization-mismatch'})
  assert.deepEqual(await login.login(request({azp: 'bordro-p329'})), {ok: false, reason: 'application-mismatch'})
  // Extra role claims in the session do not reach the result.
  const result = await login.login(request({realm_access: {roles: ['admin']}}))
  assert.deepEqual(result, signedIn('cache'))

  // After the panel returns, only the panel's own answer opens the second application.
  await panel.start()
  assert.equal((await login.login(request({azp: 'bordro-p329', request: {clientId: 'bordro-p329'}}))).ok, true)
})

test('IP-S06 red: panel kesintide kaldırılan izni dönüşte kapatır', async t => {
  const {panel, login, request} = await trial(t)
  assert.deepEqual(await login.login(request()), signedIn('panel'))
  await panel.stop()
  panel.apps.delete('kurum-p329/muhasebe-p329')
  assert.deepEqual(await login.login(request()), signedIn('cache'))
  await panel.start()
  assert.deepEqual(await login.login(request()), {ok: false, reason: 'application-removed'})
  await panel.stop()
  assert.deepEqual(await login.login(request()), {ok: false, reason: 'application-removed'})
})

test('IP-S06: yanıt vermeyen panel bekleme süresi dolunca kayıtlı ayara döner', async t => {
  const {panel, login, request, createLogin} = await trial(t)
  assert.deepEqual(await login.login(request()), signedIn('panel'))
  // The panel accepts the connection but never answers, as a hung Frappe worker would.
  await panel.stop()
  let held = 0
  const hung = createServer(() => { held++ })
  await listen(hung, Number(new URL(panel.url).port))
  t.after(() => shut(hung))
  // Only the stalled panel call uses the short deadline. Keep the primed store.
  const stalled = createLogin(200)
  const started = performance.now()
  assert.deepEqual(await stalled.login(request()), signedIn('cache'))
  const waited = performance.now() - started
  assert.equal(held, 1, 'İstek askıda kalan panele ulaştı')
  assert.ok(waited >= 150 && waited < 2000, 'Giriş bekleme süresi kadar bekler, sonra sürer')
})
