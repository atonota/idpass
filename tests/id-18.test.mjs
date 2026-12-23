import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'
import {ReadyServers} from '../servers.mjs'

const PUBLIC = 'https://id.example.com'
const FIRST = 'https://kc-1.example.com'
const SECOND = 'https://kc-2.example.com'

// Sahte sağlık denetimi: ilk sunucu hazır, ikinci sunucu hâlâ başlıyor.
function setup() {
  const health = []
  const fetch = async url => {
    health.push(url)
    if (url === FIRST + ':9000/health/ready') return new Response(JSON.stringify({status: 'UP', checks: []}), {status: 200})
    if (url === SECOND + ':9000/health/ready') return new Response(JSON.stringify({status: 'DOWN', checks: []}), {status: 503})
    throw new Error('beklenmeyen istek ' + url)
  }
  const servers = new ReadyServers([
    {url: FIRST, health: FIRST + ':9000/health/ready'},
    {url: SECOND, health: SECOND + ':9000/health/ready'},
  ], {fetch})
  const reached = new Map([[FIRST, 0], [SECOND, 0]])
  const client = {
    authServerUrl: PUBLIC, realm: 'idpass-local', clientId: 'web',
    init: async () => false,
    login: async () => { reached.set(client.authServerUrl, (reached.get(client.authServerUrl) ?? 0) + 1) },
    register: async () => { reached.set(client.authServerUrl, (reached.get(client.authServerUrl) ?? 0) + 1) },
  }
  const app = new Idpass(client, {returnTo: 'http://localhost:5173/', servers})
  return {app, client, reached, health}
}

test('ID-18-A: bir sunucu başlarken deneme girişini hazır sunucu karşılar', async () => {
  const {app, reached, health} = setup()
  await app.login()
  assert.equal(reached.get(FIRST), 1)
  assert.ok(health.includes(FIRST + ':9000/health/ready'))
  assert.ok(health.includes(SECOND + ':9000/health/ready'))
})

test('ID-18-B: hazır olmayan sunucuya giriş isteği ulaşmaz', async () => {
  const {app, reached} = setup()
  for (let i = 0; i < 4; i++) await app.login()
  await app.register()
  assert.equal(reached.get(SECOND), 0)
  assert.equal(reached.get(FIRST), 5)
})

test('Hazır sunucu yoksa giriş başlamaz ve hiçbir sunucuya istek gitmez', async () => {
  const servers = new ReadyServers([{url: SECOND, health: SECOND + ':9000/health/ready'}], {
    fetch: async () => new Response('{"status":"DOWN"}', {status: 503}),
  })
  let calls = 0
  const client = {authServerUrl: PUBLIC, realm: 'r', clientId: 'c', init: async () => false, login: async () => { calls++ }}
  const app = new Idpass(client, {returnTo: 'http://localhost:5173/', servers})
  await assert.rejects(app.login())
  assert.equal(calls, 0)
  assert.equal(client.authServerUrl, PUBLIC)
})

test('Hazır sunucular sırayla istek alır, erişilemeyen sunucu atlanır', async () => {
  const third = 'https://kc-3.example.com'
  const servers = new ReadyServers([
    {url: FIRST, health: FIRST + '/health/ready'},
    {url: SECOND, health: SECOND + '/health/ready'},
    {url: third, health: third + '/health/ready'},
  ], {fetch: async url => {
    if (url.startsWith(SECOND)) throw new Error('bağlantı yok')
    return new Response('{"status":"UP"}', {status: 200})
  }})
  assert.deepEqual([await servers.pick(), await servers.pick(), await servers.pick()], [FIRST, third, FIRST])
})

test('Geçersiz sunucu adresi kabul edilmez', () => {
  assert.throws(() => new ReadyServers([{url: 'http://kc.example.com', health: 'https://kc.example.com/health/ready'}], {fetch: async () => {}}))
  assert.throws(() => new ReadyServers([], {fetch: async () => {}}))
})

test('Geç sunucu seçimi yeni oturumda giriş başlatmaz', async () => {
  const ready = Promise.withResolvers(), started = Promise.withResolvers()
  const {client, reached} = setup()
  const servers = {pick() { started.resolve(); return ready.promise }}
  const settings = {returnTo: 'http://localhost:5173/', servers}
  const old = new Idpass(client, settings)
  const login = old.login()
  await started.promise
  const next = new Idpass(client, settings)
  ready.resolve(FIRST)
  await login.catch(() => {})
  assert.equal(reached.get(FIRST), 0)
  assert.equal(client.authServerUrl, PUBLIC)
  next.close()
})
