import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass, IdentityConfigPanel} from '@atonota/idpass'
import {ProviderOutages} from '@atonota/idpass/outages'
import {claims} from './provider.mjs'

const returnTo = 'http://localhost:5173/'

test('IP-B49 panelde kapanan yöntem eski kısa adıyla da açılamaz', async t => {
  const list = ['google', 'github', 'microsoft'].map(alias => ({alias, enabled: true}))
  const panel = new IdentityConfigPanel(
    {authorize() {}, subscribe() {}, ticket: () => 1, isCurrent: ticket => ticket === 1},
    {
      updateRealm() {},
      history: () => [],
      updateProvider(alias, patch) {
        Object.assign(list.find(item => item.alias === alias), patch)
        return {entry: {alias}}
      },
    },
  )
  const calls = []
  const adapter = {...claims('member'), authenticated: false, init: async () => false,
    login: async ({idpHint}) => {
      calls.push(idpHint)
      if (idpHint === 'github') {
        if (calls.length === 1) throw {error: 'access_denied'}
        throw new Error('upstream unavailable')
      }
      adapter.tokenParsed.identity_provider = idpHint
      adapter.authenticated = true
    }}
  const auth = new Idpass(adapter, {
    returnTo, providers: ['google', 'github', 'microsoft'],
    identityProviders: async () => list, outages: new ProviderOutages({threshold: 1}),
  })
  t.after(() => auth.close())
  await auth.start()
  assert.equal((await auth.identityProviders()).length, 3)
  await panel.updateProvider('google', {enabled: false})
  for (const target of ['google', 'idp:google']) {
    await assert.rejects(auth.loginWith(target), /Sağlayıcı kullanılamıyor/)
  }
  assert.deepEqual(calls, [])
  await assert.rejects(auth.loginWith('github'), /Giriş iptal edildi/)
  await assert.rejects(auth.loginWith('github'))
  assert.deepEqual((await auth.identityProviders()).map(p => p.action), ['idp:microsoft'])
  assert.equal((await auth.loginWith('microsoft')).authenticated, true)
  assert.deepEqual(calls, ['github', 'github', 'microsoft'])
})

test('IP-B49 yönlendirme sırasında kapatılan sağlayıcı oturum açamaz', async () => {
  const storage = new Map()
  const options = {returnTo, providers: ['google'],
    storage: {getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value),
      removeItem: key => storage.delete(key)},
    identityProviders: async () => [{alias: 'google', enabled: true}]}
  const before = new Idpass({...claims('member'), init: async () => false, login: async () => {}}, options)
  await before.loginWith('google')
  before.close()
  const client = {...claims('member'), authenticated: true, init: async () => true,
    clearToken() { client.authenticated = false }}
  client.tokenParsed.identity_provider = 'google'
  const after = new Idpass(client, {...options, location: {href: returnTo + '#code=x&state=y'},
    identityProviders: async () => [{alias: 'google', enabled: false}]})
  await assert.rejects(after.start(), /Kimlik hizmeti başlatılamadı/)
  assert.equal(after.state.authenticated, false)
  assert.equal(client.authenticated, false)
  after.close()
})


test('IP-B49 eski oturum kapanan sağlayıcıya yeniden yönlendirilmez', async t => {
  const calls = []
  const client = {...claims('member'), authenticated: true, init: async () => true,
    updateToken: async () => false, token: 'present', login: async options => calls.push(options.idpHint)}
  client.tokenParsed.identity_provider = 'google'
  client.tokenParsed.auth_time = Math.floor(Date.now() / 1000) - 500
  const auth = new Idpass(client, {returnTo, maxAge: 30, providers: ['google'],
    identityProviders: async () => [{alias: 'google', enabled: false}]})
  t.after(() => auth.close())
  assert.equal((await auth.start()).status, 'expired')
  await assert.rejects(auth.verifyIdentity(), /Sağlayıcı kullanılamıyor/)
  assert.deepEqual(calls, [])
})

test('IP-B49 izinli yöntem kısa ve tam adıyla çalışır', async () => {
  for (const [target, dynamic] of [['google', true], ['idp:google', true], ['google', false]]) {
    const client = {...claims('member'), authenticated: false, init: async () => false,
      login: async options => {
        assert.equal(options.idpHint, 'google')
        client.tokenParsed.identity_provider = 'google'
        client.authenticated = true
      }}
    const auth = new Idpass(client, {returnTo, providers: ['google'],
      identityProviders: dynamic ? async () => [{alias: 'google', enabled: true}] : undefined})
    await auth.start()
    assert.equal((await auth.loginWith(target)).authenticated, true)
    auth.close()
  }
})
