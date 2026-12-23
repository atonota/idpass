import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'
import {claims} from './provider.mjs'

// Her örnek kendi sağlayıcı listesini ve kendi Keycloak bağdaştırıcısını kurar.
function sandbox(list) {
  const calls = []
  const adapter = {...claims('user-55'), authenticated: false, init: async () => false,
    login: async options => { calls.push(options) }}
  const auth = new Idpass(adapter, {returnTo: 'http://localhost:5173/', identityProviders: async () => list})
  return {auth, calls}
}

test('ID-55-A iki etkin sağlayıcı iki giriş seçeneği döndürür', async () => {
  const {auth, calls} = sandbox([
    {alias: 'google', displayName: 'Google', enabled: true, clientSecret: 'gizli'},
    {alias: 'kurum-saml', displayName: 'Kurum', enabled: true, config: {signingCertificate: 'x'}},
    {alias: 'gizli-idp', displayName: 'Gizli', enabled: true, hideOnLogin: true},
  ])
  const options = await auth.identityProviders()
  assert.deepEqual(options, [{label: 'Google', action: 'idp:google'}, {label: 'Kurum', action: 'idp:kurum-saml'}])
  assert.ok(Object.isFrozen(options) && Object.isFrozen(options[0]))
  await auth.loginWith('idp:kurum-saml')
  assert.deepEqual(calls, [{redirectUri: 'http://localhost:5173/', idpHint: 'kurum-saml'}])
  assert.equal(auth.state.status, 'guest')
})

test('ID-55-B kapalı sağlayıcı seçeneği başlatılamaz', async () => {
  const {auth, calls} = sandbox([
    {alias: 'google', displayName: 'Google', enabled: true},
    {alias: 'github', displayName: 'GitHub', enabled: false},
  ])
  assert.deepEqual(await auth.identityProviders(), [{label: 'Google', action: 'idp:google'}])
  await assert.rejects(auth.loginWith('idp:github'), {message: 'Sağlayıcı kullanılamıyor'})
  await assert.rejects(auth.loginWith('idp:yok'), {message: 'Sağlayıcı kullanılamıyor'})
  await assert.rejects(auth.loginWith('google'), {message: 'Sağlayıcı kullanılamıyor'})
  assert.deepEqual(calls, [])
  assert.notEqual(auth.state.status, 'login')
})
