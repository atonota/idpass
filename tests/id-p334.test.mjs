import assert from 'node:assert/strict'
import test from 'node:test'
import {EnterpriseRegistry, Idpass} from '@atonota/idpass'
import realm from '../keycloak.json' with {type: 'json'}

function trial(t) {
  const enterprises = EnterpriseRegistry.fromRealm(realm, {IDPASS_SAML_ORGANIZATION: 'deneme'})
  const client = {
    authServerUrl: 'http://localhost:8080', realm: realm.realm, clientId: realm.clients[0].clientId,
    authenticated: false,
    async init() { return false },
    async login({idpHint}) {
      this.authenticated = true
      this.tokenParsed = {
        iss: this.authServerUrl + '/realms/' + this.realm, azp: this.clientId,
        sub: 'employee-334', exp: Math.floor(Date.now() / 1000) + 300,
        identity_provider: idpHint, idp_tenant: 'deneme', email_verified: true,
      }
    },
    clearToken() { this.authenticated = false; this.tokenParsed = undefined },
  }
  const auth = new Idpass(client, {
    returnTo: 'http://localhost:5173/', enterprises,
    providers: ['microsoft'], organizations: {microsoft: ['deneme']},
  })
  t.after(() => auth.close())
  return auth
}

test('ID-P334-A çalışan kuruma atanmış SAML sağlayıcısıyla girer', async t => {
  const auth = trial(t)
  await auth.loginToOrganization('deneme')
  assert.equal(auth.state.authenticated, true)
  assert.equal(auth.identity.provider, 'kurum-saml')
  assert.equal(auth.identity.organization, 'deneme')
})

test('ID-P334-B başka sağlayıcı aynı kurum adına oturum açamaz', async t => {
  const auth = trial(t)
  const state = await auth.loginWith('microsoft', {organization: 'deneme'})
  assert.equal(state.status, 'rejected')
  assert.equal(auth.identity, null)
})
