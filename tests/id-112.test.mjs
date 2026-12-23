import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass, DomainLogin} from '@atonota/idpass'
import {claims} from './provider.mjs'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const returnTo = 'http://localhost:5173/'

// Local provider response. It stands in for the app server, which reads Keycloak's
// identity provider records and adds the domains of the organization each one is linked to.
// No real social account and no live Keycloak is used.
function localProviderRecords(source = realm) {
  const linked = new Map()
  for (const organization of source.organizations ?? []) {
    for (const provider of organization.identityProviders ?? []) linked.set(provider.alias, organization.domains)
  }
  return source.identityProviders.map(provider => ({
    ...structuredClone(provider),
    ...(linked.has(provider.alias) ? {domains: structuredClone(linked.get(provider.alias))} : {}),
  }))
}

// Each example builds its own provider list, adapter and client. Nothing is shared.
function sandbox(records) {
  const calls = []
  const adapter = {...claims('kc-112'), authenticated: false, init: async () => false,
    login: async options => { calls.push(options) }}
  const auth = new Idpass(adapter, {returnTo, providers: ['microsoft'], organizations: {microsoft: ['atonota-tenant']},
    identityProviders: async () => records})
  return {auth, calls}
}

test('keycloak.json kurumun doğrulanmış alan adını Microsoft sağlayıcısına bağlar', () => {
  assert.equal(realm.organizationsEnabled, true)
  const organization = realm.organizations.find(item => item.alias === 'atonota-deneme')
  assert.deepEqual(organization.domains, [{name: 'atonota.example', verified: true}])
  assert.deepEqual(organization.identityProviders, [{alias: 'microsoft'}])
  const microsoft = realm.identityProviders.find(item => item.alias === 'microsoft')
  assert.equal(microsoft.config['kc.org.domain'], 'atonota.example')
  // Keycloak must not send the user on by itself. The app shows the suggestion and the user chooses.
  assert.equal(microsoft.config['kc.org.broker.redirect.mode.email-matches'], 'false')
})

test('ID-112-A tanınmış kurum adresi için uygun giriş seçeneği önerilir', async () => {
  const {auth, calls} = sandbox(localProviderRecords())
  const suggestion = await auth.loginSuggestion('  Ayse.Yilmaz@ATONOTA.example ')
  assert.deepEqual(suggestion, {label: 'Microsoft', action: 'idp:microsoft'})
  assert.ok(Object.isFrozen(suggestion))
  // The suggestion is not proof of identity. Nothing starts and no organization is known yet.
  assert.deepEqual(calls, [])
  assert.equal(auth.identity, null)
  assert.notEqual(auth.state.status, 'authenticated')
  // The user chooses the suggestion. Keycloak receives only the provider hint, never the address.
  await auth.loginWith(suggestion.action)
  assert.deepEqual(calls, [{redirectUri: returnTo, idpHint: 'microsoft'}])
  assert.equal(JSON.stringify(calls).includes('atonota.example'), false)
  assert.equal(auth.identity, null)
  auth.close()
})

test('ID-112-B benzer yazılmış alan adında kuruma otomatik erişim verilmez', async () => {
  const records = localProviderRecords()
  // A provider that claims the look-alike domain without verification is ignored too.
  records.push({alias: 'taklit', displayName: 'Taklit Kurum', enabled: true,
    domains: [{name: 'atonata.example', verified: false}], config: {'kc.org.domain': 'atonata.example'}})
  const {auth, calls} = sandbox(records)
  const similar = [
    'ayse@atonata.example',
    'ayse@atonota-example.com',
    'ayse@atonota.exampie',
    'ayse@atonota.example.evil.test',
    'ayse@mail.atonota.example',
    'ayse@аtonota.example',
    'ayse@xn--tonota-4ve.example',
    'ayse@atonota.example@evil.test',
    'atonota.example',
  ]
  for (const email of similar) assert.equal(await auth.loginSuggestion(email), null, email)
  assert.deepEqual(calls, [])
  assert.equal(auth.identity, null)
  assert.notEqual(auth.state.status, 'authenticated')
  auth.close()
})

test('doğrulanmamış veya iki sağlayıcının paylaştığı alan adı önerilmez', async () => {
  const unverified = localProviderRecords().map(record => record.alias === 'microsoft'
    ? {...record, domains: [{name: 'atonota.example', verified: false}]} : record)
  const first = sandbox(unverified)
  assert.equal(await first.auth.loginSuggestion('ayse@atonota.example'), null)
  first.auth.close()

  const shared = localProviderRecords()
  shared.push({alias: 'google-kurum', displayName: 'Google Kurum', enabled: true, domains: [{name: 'atonota.example', verified: true}]})
  const second = sandbox(shared)
  assert.equal(await second.auth.loginSuggestion('ayse@atonota.example'), null)
  second.auth.close()

  const hidden = localProviderRecords().map(record => record.alias === 'microsoft' ? {...record, enabled: false} : record)
  const third = sandbox(hidden)
  assert.equal(await third.auth.loginSuggestion('ayse@atonota.example'), null)
  third.auth.close()
})

test('giriş önerisi alan adındaki boşluğu ve benzer harfleri reddeder', () => {
  assert.equal(DomainLogin.domainOf('ayse@ atonota.example'), null)
  assert.equal(DomainLogin.domainOf('ayse@Kurum.example'), null)
  assert.equal(DomainLogin.domainOf(' ayse@KURUM.example '), 'kurum.example')
})
