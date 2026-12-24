import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {facebookProvider, facebookRecords, loginWithFacebook} from '../providers/facebook.mjs'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const returnTo = 'http://localhost:5173/'
const authServerUrl = 'http://localhost:8080'
const issuer = authServerUrl + '/realms/' + realm.realm
const registered = realm.clients.find(client => client.clientId === 'idpass-local').redirectUris

// KeycloakAdmin is the real production reader. Only its fetch is local.
// The answer is the Facebook record as Keycloak returns it.
function keycloakAdmin(record, calls) {
  return new KeycloakAdmin({
    url: authServerUrl, realm: realm.realm, token: async () => 'test-yonetici',
    fetch: async url => { calls.push(String(url)); return Response.json(record) },
  })
}

// Stands in for the Keycloak adapter after a Facebook answer.
// It signs in only for the Facebook hint and a return address registered in keycloak.json.
function keycloakAdapter(requests, provider = 'facebook', verified = true) {
  const client = {
    authServerUrl, realm: realm.realm, clientId: 'idpass-local', authenticated: false,
    init: async () => false,
    login: async options => {
      requests.push(options)
      if (options.idpHint !== 'facebook' || !registered.includes(options.redirectUri)) return
      const exp = Math.floor(Date.now() / 1000) + 300
      client.authenticated = true
      client.token = 'test-erisim'
      client.tokenParsed = {iss: issuer, sub: 'kc-facebook-1', azp: 'idpass-local', exp, email_verified: verified, identity_provider: provider}
      client.idTokenParsed = {iss: issuer, sub: 'kc-facebook-1', aud: 'idpass-local', exp, email_verified: verified, identity_provider: provider}
    },
    clearToken() { client.authenticated = false; client.token = client.tokenParsed = client.idTokenParsed = undefined },
  }
  return client
}

test('Facebook kaydı gizli anahtarı kasada tutar ve e-postaya güvenmez', () => {
  const record = facebookProvider()
  assert.equal(record.providerId, 'facebook')
  assert.equal(record.enabled, true)
  assert.equal(record.trustEmail, false)
  assert.match(record.config.clientSecret, /^\$\{vault\.[a-z_]+\}$/)
  const flow = realm.authenticationFlows.find(item => item.alias === record.firstBrokerLoginFlowAlias)
  assert.ok(flow, 'the first broker login flow is in keycloak.json')
  assert.ok(!flow.authenticationExecutions.some(step => step.authenticator === 'idp-auto-link'))
  assert.equal(facebookProvider({enabled: false}).enabled, false)
  assert.throws(() => facebookProvider({enabled: 'evet'}), /Geçersiz sağlayıcı durumu/)
})

test('ID-203-A etkin Facebook kaydı ve kayıtlı dönüşle doğrulanmış özne oturum açar', async () => {
  assert.ok(registered.includes(returnTo))
  const calls = [], requests = []
  const admin = keycloakAdmin(facebookProvider({clientId: 'deneme-facebook'}), calls)
  const auth = new Idpass(keycloakAdapter(requests), {returnTo, identityProviders: () => facebookRecords(admin)})
  assert.deepEqual(await auth.identityProviders(), [{label: 'Facebook', action: 'idp:facebook'}])
  const state = await loginWithFacebook(auth)
  assert.equal(state.status, 'authenticated')
  assert.deepEqual(auth.identity, {issuer, subject: 'kc-facebook-1', provider: 'facebook'})
  assert.equal(requests.length, 1)
  assert.equal(requests[0].idpHint, 'facebook')
  assert.equal(requests[0].redirectUri, returnTo)
  assert.ok(calls.length > 0 && calls.every(url => url === issuer.replace('/realms/', '/admin/realms/') + '/identity-provider/instances/facebook'))
  auth.close()
})

test('ID-203-A dönüşte başka sağlayıcı adı gelirse oturum açılmaz', async () => {
  const admin = keycloakAdmin(facebookProvider({clientId: 'deneme-facebook'}), [])
  const client = keycloakAdapter([], 'google')
  const auth = new Idpass(client, {returnTo, identityProviders: () => facebookRecords(admin)})
  const state = await loginWithFacebook(auth)
  assert.equal(state.authenticated, false)
  assert.equal(auth.identity, null)
  assert.equal(client.token, undefined)
})

test('ID-203-B Facebook kaydı devre dışıysa listeden çıkar ve elle seçim giriş başlatmaz', async () => {
  const requests = []
  const admin = keycloakAdmin(facebookProvider({enabled: false, clientId: 'deneme-facebook'}), [])
  const auth = new Idpass(keycloakAdapter(requests), {returnTo, identityProviders: () => facebookRecords(admin)})
  assert.deepEqual(await auth.identityProviders(), [])
  await assert.rejects(loginWithFacebook(auth), /Sağlayıcı kullanılamıyor/)
  await assert.rejects(auth.loginWith('idp:facebook'), /Sağlayıcı kullanılamıyor/)
  assert.deepEqual(requests, [])
  assert.equal(auth.identity, null)
})

test('Aynı adla başka türde kayıt Facebook seçeneği sayılmaz', async () => {
  const requests = []
  const admin = keycloakAdmin({...facebookProvider({clientId: 'deneme-facebook'}), providerId: 'oidc'}, [])
  const auth = new Idpass(keycloakAdapter(requests), {returnTo, identityProviders: () => facebookRecords(admin)})
  assert.deepEqual(await auth.identityProviders(), [])
  await assert.rejects(loginWithFacebook(auth), /Sağlayıcı kullanılamıyor/)
  assert.deepEqual(requests, [])
})

test('ID-203 doğrulanmamış e-posta için oturum açılmaz', async () => {
  const admin = keycloakAdmin(facebookProvider({clientId: 'deneme-facebook'}), [])
  const client = keycloakAdapter([], 'facebook', false)
  const auth = new Idpass(client, {returnTo, identityProviders: () => facebookRecords(admin)})
  const state = await loginWithFacebook(auth)
  assert.equal(state.status, 'unverified')
  assert.equal(state.authenticated, false)
  auth.close()
})

test('ID-203 yalnız hesap bağlayan sağlayıcı giriş başlatamaz', async () => {
  const requests = []
  const admin = keycloakAdmin({...facebookProvider({clientId: 'deneme-facebook'}), linkOnly: true}, [])
  const auth = new Idpass(keycloakAdapter(requests), {returnTo, identityProviders: () => facebookRecords(admin)})
  assert.deepEqual(await auth.identityProviders(), [])
  await assert.rejects(loginWithFacebook(auth), /Sağlayıcı kullanılamıyor/)
  assert.deepEqual(requests, [])
  auth.close()
})
