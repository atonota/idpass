import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {linkedinProvider, linkedinRecords, loginWithLinkedin} from '../providers/linkedin.mjs'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const returnTo = 'http://localhost:5173/'
const authServerUrl = 'http://localhost:8080'
const issuer = authServerUrl + '/realms/' + realm.realm
const registered = realm.clients.find(client => client.clientId === 'idpass-local').redirectUris

// KeycloakAdmin is the real production reader. Only its fetch is local.
// The answer is the LinkedIn record as Keycloak returns it.
function keycloakAdmin(record, calls) {
  return new KeycloakAdmin({
    url: authServerUrl, realm: realm.realm, token: async () => 'test-yonetici',
    fetch: async url => { calls.push(String(url)); return Response.json(record) },
  })
}

// Stands in for the Keycloak adapter after a LinkedIn answer.
// It signs in only for the LinkedIn hint and a return address registered in keycloak.json.
function keycloakAdapter(requests, provider = 'linkedin', verified = true) {
  const client = {
    authServerUrl, realm: realm.realm, clientId: 'idpass-local', authenticated: false,
    init: async () => false,
    login: async options => {
      requests.push(options)
      if (options.idpHint !== 'linkedin' || !registered.includes(options.redirectUri)) return
      const exp = Math.floor(Date.now() / 1000) + 300
      client.authenticated = true
      client.token = 'test-erisim'
      client.tokenParsed = {iss: issuer, sub: 'kc-linkedin-1', azp: 'idpass-local', exp, email_verified: verified, identity_provider: provider}
      client.idTokenParsed = {iss: issuer, sub: 'kc-linkedin-1', aud: 'idpass-local', exp, email_verified: verified, identity_provider: provider}
    },
    clearToken() { client.authenticated = false; client.token = client.tokenParsed = client.idTokenParsed = undefined },
  }
  return client
}

test('LinkedIn kaydı gizli anahtarı kasada tutar ve e-postaya güvenmez', () => {
  const record = linkedinProvider()
  assert.equal(record.providerId, 'linkedin-openid-connect')
  assert.equal(record.enabled, true)
  assert.equal(record.trustEmail, false)
  assert.match(record.config.clientSecret, /^\$\{vault\.[a-z_]+\}$/)
  const flow = realm.authenticationFlows.find(item => item.alias === record.firstBrokerLoginFlowAlias)
  assert.ok(flow, 'the first broker login flow is in keycloak.json')
  assert.ok(!flow.authenticationExecutions.some(step => step.authenticator === 'idp-auto-link'))
  assert.equal(linkedinProvider({enabled: false}).enabled, false)
  assert.throws(() => linkedinProvider({enabled: 'evet'}), /Geçersiz sağlayıcı durumu/)
})

test('ID-204-A etkin LinkedIn kaydı ve kayıtlı dönüşle doğrulanmış özne oturum açar', async () => {
  assert.ok(registered.includes(returnTo))
  const calls = [], requests = []
  const admin = keycloakAdmin(linkedinProvider({clientId: 'deneme-linkedin'}), calls)
  const auth = new Idpass(keycloakAdapter(requests), {returnTo, identityProviders: () => linkedinRecords(admin)})
  assert.deepEqual(await auth.identityProviders(), [{label: 'LinkedIn', action: 'idp:linkedin'}])
  const state = await loginWithLinkedin(auth)
  assert.equal(state.status, 'authenticated')
  assert.deepEqual(auth.identity, {issuer, subject: 'kc-linkedin-1', provider: 'linkedin'})
  assert.equal(requests.length, 1)
  assert.equal(requests[0].idpHint, 'linkedin')
  assert.equal(requests[0].redirectUri, returnTo)
  assert.ok(calls.length > 0 && calls.every(url => url === issuer.replace('/realms/', '/admin/realms/') + '/identity-provider/instances/linkedin'))
  auth.close()
})

test('ID-204-A dönüşte başka sağlayıcı adı gelirse oturum açılmaz', async () => {
  const admin = keycloakAdmin(linkedinProvider({clientId: 'deneme-linkedin'}), [])
  const client = keycloakAdapter([], 'google')
  const auth = new Idpass(client, {returnTo, identityProviders: () => linkedinRecords(admin)})
  const state = await loginWithLinkedin(auth)
  assert.equal(state.authenticated, false)
  assert.equal(auth.identity, null)
  assert.equal(client.token, undefined)
})

test('ID-204-B LinkedIn kaydı devre dışıysa listeden çıkar ve elle seçim giriş başlatmaz', async () => {
  const requests = []
  const admin = keycloakAdmin(linkedinProvider({enabled: false, clientId: 'deneme-linkedin'}), [])
  const auth = new Idpass(keycloakAdapter(requests), {returnTo, identityProviders: () => linkedinRecords(admin)})
  assert.deepEqual(await auth.identityProviders(), [])
  await assert.rejects(loginWithLinkedin(auth), /Sağlayıcı kullanılamıyor/)
  await assert.rejects(auth.loginWith('idp:linkedin'), /Sağlayıcı kullanılamıyor/)
  assert.deepEqual(requests, [])
  assert.equal(auth.identity, null)
})

test('Aynı adla başka türde kayıt LinkedIn seçeneği sayılmaz', async () => {
  const requests = []
  const admin = keycloakAdmin({...linkedinProvider({clientId: 'deneme-linkedin'}), providerId: 'oidc'}, [])
  const auth = new Idpass(keycloakAdapter(requests), {returnTo, identityProviders: () => linkedinRecords(admin)})
  assert.deepEqual(await auth.identityProviders(), [])
  await assert.rejects(loginWithLinkedin(auth), /Sağlayıcı kullanılamıyor/)
  assert.deepEqual(requests, [])
})

test('ID-204 doğrulanmamış e-posta için oturum açılmaz', async () => {
  const admin = keycloakAdmin(linkedinProvider({clientId: 'deneme-linkedin'}), [])
  const client = keycloakAdapter([], 'linkedin', false)
  const auth = new Idpass(client, {returnTo, identityProviders: () => linkedinRecords(admin)})
  const state = await loginWithLinkedin(auth)
  assert.equal(state.status, 'unverified')
  assert.equal(state.authenticated, false)
  auth.close()
})

test('ID-204 yalnız hesap bağlayan sağlayıcı giriş başlatamaz', async () => {
  const requests = []
  const admin = keycloakAdmin({...linkedinProvider({clientId: 'deneme-linkedin'}), linkOnly: true}, [])
  const auth = new Idpass(keycloakAdapter(requests), {returnTo, identityProviders: () => linkedinRecords(admin)})
  assert.deepEqual(await auth.identityProviders(), [])
  await assert.rejects(loginWithLinkedin(auth), /Sağlayıcı kullanılamıyor/)
  assert.deepEqual(requests, [])
  auth.close()
})
