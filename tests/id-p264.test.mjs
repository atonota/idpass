import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {linkedinProvider, linkedinRecords, loginWithLinkedin} from '../providers/linkedin.mjs'

// IP-B52: LinkedIn sign-in through the full redirect, repeated.
// Keycloak and LinkedIn are stand-ins here. Only test data is used. The live LinkedIn screen is not run.

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const returnTo = 'http://localhost:5173/'
const authServerUrl = 'http://localhost:8080'
const issuer = authServerUrl + '/realms/' + realm.realm

// The real KeycloakAdmin reader. Only its fetch answers locally with the enabled LinkedIn record.
const admin = () => new KeycloakAdmin({
  url: authServerUrl, realm: realm.realm, token: async () => 'test-yonetici',
  fetch: async () => Response.json(linkedinProvider({clientId: 'deneme-linkedin'})),
})

function memoryStorage() {
  const map = new Map()
  return {getItem: key => map.get(key) ?? null, setItem: (key, value) => map.set(key, String(value)), removeItem: key => map.delete(key)}
}

// Stands in for Keycloak's broker. A LinkedIn person id is linked once to a Keycloak user.
// The link stays, so the same LinkedIn person gets the same Keycloak subject on every return.
function broker() {
  const links = new Map()
  return {
    subjectFor(linkedinId) {
      if (!links.has(linkedinId)) links.set(linkedinId, 'kc-user-' + (links.size + 1))
      return links.get(linkedinId)
    },
    get size() { return links.size },
  }
}

// One browser visit: goes out to Keycloak with the LinkedIn hint, then comes back to returnTo.
// answer is {linkedinId} when the person allows, or {denied: true} when the person refuses.
async function visit(keycloak, storage, answer) {
  const requests = []
  const out = {authServerUrl, realm: realm.realm, clientId: 'idpass-local', authenticated: false,
    init: async () => false, login: async options => { requests.push(options) }}
  const leaving = new Idpass(out, {returnTo, storage, identityProviders: () => linkedinRecords(admin())})
  await leaving.start()
  await loginWithLinkedin(leaving)
  leaving.close()
  assert.equal(requests.length, 1)
  assert.equal(requests[0].idpHint, 'linkedin')
  assert.equal(requests[0].redirectUri, returnTo)

  const back = {authServerUrl, realm: realm.realm, clientId: 'idpass-local', authenticated: false,
    clearToken() { back.authenticated = false; back.token = back.tokenParsed = back.idTokenParsed = undefined }}
  let href
  if (answer.denied) {
    href = returnTo + '#error=access_denied&state=deneme'
    back.init = async () => { throw {error: 'access_denied'} }
  } else {
    href = returnTo + '#code=deneme&state=deneme'
    back.init = async () => {
      const sub = keycloak.subjectFor(answer.linkedinId)
      const exp = Math.floor(Date.now() / 1000) + 300
      back.authenticated = true
      back.token = 'test-erisim'
      back.tokenParsed = {iss: issuer, sub, azp: 'idpass-local', exp, email_verified: true, identity_provider: 'linkedin'}
      back.idTokenParsed = {iss: issuer, sub, aud: 'idpass-local', exp, email_verified: true, identity_provider: 'linkedin'}
      return true
    }
  }
  const auth = new Idpass(back, {returnTo, storage, location: {href}, identityProviders: () => linkedinRecords(admin())})
  let state
  try { state = await auth.start() } catch (error) { state = auth.state; state.error = error }
  const result = {state: auth.state, identity: auth.identity, token: back.token, authenticated: back.authenticated}
  auth.close()
  return result
}

test('ID-P264-A LinkedIn izni iki kez verilince aynı kişi aynı kimlikle tanınır', async () => {
  const keycloak = broker(), storage = memoryStorage()
  const first = await visit(keycloak, storage, {linkedinId: 'li-deneme-1'})
  assert.equal(first.state.status, 'authenticated')
  assert.deepEqual(first.identity, {issuer, subject: 'kc-user-1', provider: 'linkedin'})
  const second = await visit(keycloak, storage, {linkedinId: 'li-deneme-1'})
  assert.equal(second.state.status, 'authenticated')
  assert.deepEqual(second.identity, first.identity)
  assert.equal(keycloak.size, 1)
  // Another LinkedIn person is not taken for the first person.
  const other = await visit(keycloak, storage, {linkedinId: 'li-deneme-2'})
  assert.equal(other.state.status, 'authenticated')
  assert.notEqual(other.identity.subject, first.identity.subject)
})

test('ID-P264-B LinkedIn izni reddedilince oturum oluşmaz', async () => {
  const keycloak = broker(), storage = memoryStorage()
  const denied = await visit(keycloak, storage, {denied: true})
  assert.equal(denied.state.authenticated, false)
  assert.equal(denied.state.status, 'cancelled')
  assert.equal(denied.identity, null)
  assert.equal(denied.token, undefined)
  assert.equal(keycloak.size, 0)
  // After a refusal the same person can still allow and sign in.
  const allowed = await visit(keycloak, storage, {linkedinId: 'li-deneme-1'})
  assert.equal(allowed.state.status, 'authenticated')
  assert.equal(allowed.identity.subject, 'kc-user-1')
})
