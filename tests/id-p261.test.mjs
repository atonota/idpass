import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '@atonota/idpass'
import {ProviderOutages} from '@atonota/idpass/outages'
import {claims} from './provider.mjs'

// IP-B49: the organization's panel closes one sign-in method.
// Each example builds its own panel state, provider stand-in and adapter. No real account is used.
function sandbox({providers = []} = {}) {
  // Local stand-in for the panel choice that the realm's provider list reflects.
  const panel = {google: true, github: true, microsoft: true}
  const names = {google: 'Google', github: 'GitHub', microsoft: 'Microsoft'}
  const identityProviders = async () =>
    Object.entries(panel).map(([alias, enabled]) => ({alias, displayName: names[alias], enabled}))
  const behaviour = {}
  const calls = []
  const adapter = {...claims('person-p261'), authenticated: false, tokenParsed: undefined, init: async () => false,
    login: async options => {
      calls.push(options.idpHint)
      const mode = behaviour[options.idpHint]
      if (mode === 'cancel') throw {error: 'access_denied'}
      if (mode === 'down') throw new Error('broker: upstream 502')
      adapter.tokenParsed = {...claims('person-p261').tokenParsed, identity_provider: options.idpHint}
      adapter.authenticated = true
    },
    clearToken: () => { adapter.authenticated = false; adapter.tokenParsed = undefined }}
  const outages = new ProviderOutages({threshold: 2, pause: 60000})
  const auth = new Idpass(adapter, {returnTo: 'http://localhost:5173/', identityProviders, outages, providers})
  return {auth, calls, panel, behaviour, outages}
}

test('ID-P261-A kapalı yöntem, iptal ve kesintiden sonra izinli yöntemle giriş', async () => {
  const {auth, calls, panel, behaviour, outages} = sandbox()
  await auth.start()
  panel.google = false
  assert.deepEqual((await auth.identityProviders()).map(o => o.action), ['idp:github', 'idp:microsoft'])

  behaviour.github = 'cancel'
  await assert.rejects(auth.loginWith('idp:github'), {message: 'Giriş iptal edildi'})
  assert.equal(auth.state.status, 'cancelled')
  assert.equal(outages.status('github'), 'up')

  behaviour.github = 'down'
  await assert.rejects(auth.loginWith('idp:github'))
  await assert.rejects(auth.loginWith('idp:github'))
  assert.equal(outages.status('github'), 'paused')
  assert.deepEqual(await auth.identityProviders(), [{label: 'Microsoft', action: 'idp:microsoft'}])

  const state = await auth.loginWith('idp:microsoft')
  assert.equal(state.authenticated, true)
  assert.equal(auth.identity.subject, 'person-p261')
  assert.deepEqual(calls, ['github', 'github', 'github', 'microsoft'])
  auth.close()
})

test('ID-P261-B kapatılan yöntem doğrudan çağrıyla da kullanılamaz', async () => {
  // The app also lists the aliases it accepts. The panel choice still wins.
  const {auth, calls, panel} = sandbox({providers: ['google', 'github', 'microsoft']})
  await auth.start()
  panel.google = false
  for (const target of ['idp:google', 'google']) {
    await assert.rejects(auth.loginWith(target), {message: 'Sağlayıcı kullanılamıyor'}, target)
  }
  assert.deepEqual(calls, [])
  assert.equal(auth.state.authenticated, false)
  // The panel opens the method again. The same call works.
  panel.google = true
  assert.equal((await auth.loginWith('google')).authenticated, true)
  assert.deepEqual(calls, ['google'])
  auth.close()
})
