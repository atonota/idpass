import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '@atonota/idpass'
import {ProviderOutages} from '@atonota/idpass/outages'
import {claims} from './provider.mjs'

const PROVIDERS = [
  {alias: 'google', displayName: 'Google', enabled: true},
  {alias: 'github', displayName: 'GitHub', enabled: true},
  {alias: 'microsoft', displayName: 'Microsoft', enabled: true},
]

// Each example builds its own local provider answers, clock and adapter. No real social account is used.
function sandbox(down, {threshold = 2, pause = 60000} = {}) {
  let time = 1000
  const clock = {now: () => time, setTimeout: () => 0, clearTimeout: () => {}}
  const calls = []
  const adapter = {...claims('user-109'), authenticated: false, init: async () => false,
    login: async options => {
      calls.push(options.idpHint)
      // The local Keycloak broker answers like a provider that does not respond.
      if (down.has(options.idpHint)) throw new Error('broker: upstream 502')
      adapter.tokenParsed.identity_provider = options.idpHint
      adapter.authenticated = true
    }}
  const outages = new ProviderOutages({threshold, pause, now: clock.now})
  const auth = new Idpass(adapter, {returnTo: 'http://localhost:5173/', identityProviders: async () => PROVIDERS, outages, clock})
  const signOut = () => { adapter.authenticated = false }
  return {auth, calls, outages, signOut, advance: ms => { time += ms }}
}

test('ID-109-A bir kesinti ve iki sağlam sağlayıcı: sağlam iki seçenek çalışır', async () => {
  const {auth, calls, outages, signOut} = sandbox(new Set(['github']))
  await auth.start()
  for (let attempt = 0; attempt < 2; attempt++) {
    await assert.rejects(auth.loginWith('idp:github'))
  }
  // Only the failing provider is paused. The healthy two stay on the screen.
  assert.deepEqual(await auth.identityProviders(), [
    {label: 'Google', action: 'idp:google'},
    {label: 'Microsoft', action: 'idp:microsoft'},
  ])
  for (const action of ['idp:google', 'idp:microsoft']) {
    signOut()
    const state = await auth.loginWith(action)
    assert.equal(state.authenticated, true, action)
  }
  // Response status is measured per provider.
  const report = Object.fromEntries(outages.report().map(item => [item.alias, item]))
  assert.equal(report.github.status, 'paused')
  assert.equal(report.github.failures, 2)
  assert.equal(report.google.status, 'up')
  assert.equal(report.google.successes, 1)
  assert.equal(report.microsoft.status, 'up')
  assert.equal(report.microsoft.failures, 0)
  assert.deepEqual(calls, ['github', 'github', 'google', 'microsoft'])
  auth.close()
})

test('ID-109-B hatalı hizmete ardışık istek: sorunlu hedefe sınırsız çağrı gitmez', async () => {
  const {auth, calls, advance} = sandbox(new Set(['github']), {threshold: 3, pause: 30000})
  await auth.start()
  for (let attempt = 0; attempt < 50; attempt++) {
    await assert.rejects(auth.loginWith('idp:github'))
  }
  assert.equal(calls.length, 3)
  await assert.rejects(auth.loginWith('idp:github'), {message: 'Sağlayıcı geçici olarak durduruldu'})
  assert.equal(auth.state.authenticated, false)

  // After the pause one trial request goes out. A failed trial pauses the provider again.
  advance(30000)
  for (let attempt = 0; attempt < 20; attempt++) {
    await assert.rejects(auth.loginWith('idp:github'))
  }
  assert.equal(calls.length, 4)
  auth.close()
})

test('Sağlayıcı düzelince deneme isteği sayacı sıfırlar', async () => {
  const down = new Set(['github'])
  const {auth, calls, outages, advance} = sandbox(down)
  await auth.start()
  await assert.rejects(auth.loginWith('idp:github'))
  await assert.rejects(auth.loginWith('idp:github'))
  assert.equal(outages.status('github'), 'paused')
  down.delete('github')
  advance(60000)
  assert.deepEqual((await auth.identityProviders()).map(item => item.label), ['Google', 'GitHub', 'Microsoft'])
  const state = await auth.loginWith('idp:github')
  assert.equal(state.authenticated, true)
  assert.equal(outages.status('github'), 'up')
  assert.equal(outages.report().find(item => item.alias === 'github').failures, 0)
  assert.deepEqual(calls, ['github', 'github', 'github'])
  auth.close()
})

test('Vazgeçme kesinti sayılmaz', async () => {
  const outages = new ProviderOutages({threshold: 1})
  const adapter = {...claims('user-109'), authenticated: false, init: async () => false,
    login: async () => { throw {error: 'access_denied'} }}
  const auth = new Idpass(adapter, {returnTo: 'http://localhost:5173/', identityProviders: async () => PROVIDERS, outages})
  await auth.start()
  await assert.rejects(auth.loginWith('idp:google'))
  await assert.rejects(auth.loginWith('idp:google'))
  assert.equal(outages.status('google'), 'up')
  auth.close()
})

test('Keycloak dönüşündeki sağlayıcı hatası kayıtlı sağlayıcıya yazılır', async () => {
  const data = new Map()
  const storage = {setItem: (k, v) => data.set(k, v), getItem: k => data.get(k) ?? null, removeItem: k => data.delete(k)}
  const outages = new ProviderOutages({threshold: 1, storage})
  const options = {returnTo: 'http://localhost:5173/', identityProviders: async () => PROVIDERS, outages, storage}
  const first = {...claims('user-109'), authenticated: false, init: async () => false, login: async () => {}}
  let auth = new Idpass(first, options)
  await auth.loginWith('idp:github')
  auth.close()
  // The broker answered with an OAuth error at the return address.
  const next = {...claims('user-109'), authenticated: false, login: async () => {},
    init: async () => { throw {error: 'temporarily_unavailable'} }}
  auth = new Idpass(next, {...options, location: {href: 'http://localhost:5173/#error=temporarily_unavailable&state=s'}})
  await auth.start()
  assert.equal(outages.status('github'), 'paused')
  // A new page reads the same pause from storage.
  assert.equal(new ProviderOutages({threshold: 1, storage}).status('github'), 'paused')
  assert.equal(new ProviderOutages({threshold: 1, storage}).status('google'), 'up')
  for (const value of data.values()) assert.doesNotMatch(value, /token|code|state/i)
  auth.close()
})

test('Geçersiz kesinti ayarı reddedilir', () => {
  assert.throws(() => new ProviderOutages({threshold: 0}), TypeError)
  assert.throws(() => new ProviderOutages({pause: -1}), TypeError)
  const adapter = {...claims('x'), init: async () => false, login: async () => {}}
  assert.throws(() => new Idpass(adapter, {returnTo: 'http://localhost:5173/', outages: {}}), TypeError)
})
