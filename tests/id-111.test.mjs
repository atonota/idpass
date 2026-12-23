import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, EnterpriseRegistry} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const returnTo = 'http://localhost:5173/'
const authServerUrl = 'http://localhost:8080'
const issuer = `${authServerUrl}/realms/${realm.realm}`

// Each example gets its own realm copy, user store and local SAML answers. No real account is used.
// The realm holds the registered "kurum-saml" provider. A second organization is added the same way.
function sandbox() {
  const copy = structuredClone(realm)
  const registered = copy.identityProviders.find(item => item.alias === 'kurum-saml')
  assert.equal(registered.providerId, 'saml')
  assert.equal(registered.trustEmail, true)
  assert.equal(registered.config.validateSignature, 'true')
  assert.equal(registered.config.wantAssertionsSigned, 'true')
  assert.equal(registered.config.nameIDPolicyFormat, 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent')
  const other = structuredClone(registered)
  other.alias = 'kurum-b-saml'
  other.config.idpEntityId = 'https://kurum-b.invalid/saml'
  copy.identityProviders.push(other)
  const mapper = copy.identityProviderMappers.find(item => item.identityProviderAlias === 'kurum-saml')
  copy.identityProviderMappers.push({...structuredClone(mapper), identityProviderAlias: 'kurum-b-saml',
    config: {...mapper.config, 'attribute.value': 'kurum-b'}})

  const env = {}
  const placeholder = value => value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::([^}]*))?\}/g, (_, name, fallback) => env[name] ?? fallback ?? '')
  const users = []
  const answers = []
  const calls = []
  let session = null
  // Set only by example 5. It acts like a realm mapper that copies the organization from the answer.
  const misconfigured = {tenant: undefined}

  // Stands in for the Keycloak SAML broker. It follows the settings of the realm copy.
  function broker(alias, answer) {
    const provider = copy.identityProviders.find(item => item.alias === alias && item.enabled && item.providerId === 'saml')
    if (!provider) throw new Error('Sağlayıcı yok')
    if (answer.signed !== true) throw new Error('İmza geçersiz')
    // Keycloak compares the answer's Issuer with the registered idpEntityId.
    if (answer.issuer !== placeholder(provider.config.idpEntityId)) throw new Error('Yanıt başka sağlayıcıdan')
    if (answer.nameIdFormat !== provider.config.nameIDPolicyFormat) throw new Error('Kalıcı kullanıcı numarası yok')
    let user = users.find(item => item.links.get(alias) === answer.nameId)
    if (!user) {
      const flow = copy.authenticationFlows.find(item => item.alias === provider.firstBrokerLoginFlowAlias)
      for (const step of flow.authenticationExecutions.filter(item => item.requirement !== 'DISABLED')) {
        assert.equal(step.authenticator, 'idp-create-user-if-unique')
        if (!copy.duplicateEmailsAllowed && users.some(item => item.email === answer.email)) throw new Error('Hesap zaten var')
        user = {id: 'kc-' + (users.length + 1), email: answer.email, attributes: {}, links: new Map()}
        users.push(user)
      }
      user.links.set(alias, answer.nameId)
    }
    // Attributes in the answer are ignored. Only the fixed mapper of this provider writes idp_tenant.
    for (const item of copy.identityProviderMappers.filter(item => item.identityProviderAlias === alias)) {
      if (item.identityProviderMapper !== 'hardcoded-attribute-idp-mapper') continue
      user.attributes[item.config.attribute] = placeholder(item.config['attribute.value'])
    }
    return user
  }

  const client = {
    authServerUrl, realm: copy.realm, clientId: copy.clients[0].clientId,
    authenticated: false,
    init: async () => false,
    async login(options) {
      calls.push(options.idpHint)
      // A live Keycloak session answers again without asking the provider.
      const user = session && answers.length === 0 ? session.user : broker(options.idpHint, answers.shift())
      const provider = session && answers.length === 0 ? session.provider : options.idpHint
      session = {user, provider}
      client.authenticated = true
      client.tokenParsed = {
        iss: issuer, sub: user.id, azp: client.clientId, exp: Math.floor(Date.now() / 1000) + 300,
        identity_provider: provider, idp_tenant: misconfigured.tenant ?? user.attributes.idp_tenant, email: user.email, email_verified: true,
      }
    },
    async logout() { client.authenticated = false; session = null },
    clearToken() { client.authenticated = false; client.tokenParsed = undefined },
  }
  const registry = EnterpriseRegistry.fromRealm(copy, env)
  const auth = new Idpass(client, {returnTo, enterprises: registry})
  return {auth, client, users, answers, calls, registry, misconfigured}
}

const answer = (organization, nameId, email, extra = {}) => ({
  signed: true, issuer: `https://${organization}.invalid/saml`, nameId,
  nameIdFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent', email, ...extra,
})

test('ID-111-A kayıtlı kurumsal sağlayıcı: ilgili kuruluşun oturumu açılır', async () => {
  const {auth, users, answers, calls, registry} = sandbox()
  assert.equal(registry.providerFor('kurum-a'), 'kurum-saml')
  answers.push(answer('kurum-a', 'a-77', 'ayse@kurum-a.example'))

  const state = await auth.loginToOrganization('kurum-a')
  assert.equal(state.status, 'authenticated')
  assert.deepEqual(auth.identity, {issuer, subject: 'kc-1', provider: 'kurum-saml', organization: 'kurum-a'})
  assert.deepEqual(calls, ['kurum-saml'])
  await auth.logout()

  // The same persistent number reaches the same account. No second account is created.
  answers.push(answer('kurum-a', 'a-77', 'ayse@kurum-a.example'))
  await auth.loginToOrganization('kurum-a')
  assert.deepEqual(auth.identity, {issuer, subject: 'kc-1', provider: 'kurum-saml', organization: 'kurum-a'})
  assert.equal(users.length, 1)
  auth.close()
})

test('ID-111-B başka kuruluş adına yanıt: kuruluşlar arasında kimlik taşınmaz', async () => {
  const {auth, client, users, answers, calls, misconfigured} = sandbox()

  // 1. Kurum A's provider claims kurum-b in its attributes. The fixed record keeps kurum-a.
  answers.push(answer('kurum-a', 'a-77', 'ayse@kurum-a.example', {attributes: {idp_tenant: 'kurum-b'}}))
  await auth.loginToOrganization('kurum-a')
  assert.equal(auth.identity.organization, 'kurum-a')
  assert.equal(users[0].attributes.idp_tenant, 'kurum-a')

  // 2. Signing in for kurum-b while the kurum-a session lives: the kurum-a token is refused.
  await assert.rejects(auth.loginToOrganization('kurum-b'))
  assert.equal(auth.identity, null)
  assert.equal(auth.state.authenticated, false)
  await client.logout()

  // 3. An answer for kurum-b that comes through kurum-a's provider fails at Keycloak.
  answers.push(answer('kurum-b', 'b-1', 'ali@kurum-b.example'))
  await assert.rejects(auth.loginToOrganization('kurum-a'))
  assert.equal(auth.identity, null)

  // 4. The same e-mail in kurum-b does not reach kurum-a's account.
  answers.length = 0
  answers.push(answer('kurum-b', 'b-77', 'ayse@kurum-a.example'))
  await assert.rejects(auth.loginToOrganization('kurum-b'))
  assert.equal(auth.identity, null)
  assert.equal(users.length, 1)
  assert.equal(users[0].links.has('kurum-b-saml'), false)

  // 5. A token of kurum-a's provider that names kurum-b is refused, even on the plain provider path.
  answers.length = 0
  misconfigured.tenant = 'kurum-b'
  answers.push(answer('kurum-a', 'a-77', 'ayse@kurum-a.example'))
  const state = await auth.loginWith('kurum-saml')
  assert.equal(state.status, 'rejected')
  assert.equal(auth.identity, null)
  assert.equal(client.authenticated, false)

  // 6. An organization outside the fixed record sends no request.
  const before = calls.length
  await assert.rejects(auth.loginToOrganization('kurum-c'), {message: 'Kuruluş kayıtlı değil'})
  assert.equal(calls.length, before)
  auth.close()
})

test('Kurum kaydı bir sağlayıcıyı iki kuruma bağlamaz', () => {
  assert.throws(() => new EnterpriseRegistry({'kurum-a': 'ortak', 'kurum-b': 'ortak'}), {message: 'Sağlayıcı birden çok kuruma kayıtlı'})
  const broken = structuredClone(realm)
  broken.identityProviderMappers = broken.identityProviderMappers.filter(item => item.identityProviderAlias !== 'kurum-saml')
  assert.throws(() => EnterpriseRegistry.fromRealm(broken), /sabit kuruluşu yok/)
  assert.equal(EnterpriseRegistry.fromRealm(realm, {IDPASS_SAML_ORGANIZATION: 'acme'}).providerFor('acme'), 'kurum-saml')
})

test('aynı SAML sağlayıcısı iki ayrı adla iki kuruma bağlanamaz', () => {
  const data = structuredClone(realm)
  const provider = data.identityProviders.find(item => item.alias === 'kurum-saml')
  const mapper = data.identityProviderMappers.find(item => item.identityProviderAlias === provider.alias)
  data.identityProviders.push({...provider, alias: 'other', config: {...provider.config, idpEntityId: 'urn:test'}})
  data.identityProviderMappers.push({...mapper, identityProviderAlias: 'other',
    config: {...mapper.config, 'attribute.value': 'kurum-b'}})
  assert.throws(() => EnterpriseRegistry.fromRealm(data, {IDPASS_SAML_IDP_ENTITY_ID: 'urn:test'}), /sağlayıcı kimliği/)
})

test('kurumu eksik veya imza kontrolü kapalı SAML ayarları reddedilir', () => {
  for (const key of ['validateSignature', 'wantAssertionsSigned', 'idpEntityId']) {
    const data = structuredClone(realm)
    const provider = data.identityProviders.find(item => item.alias === 'kurum-saml')
    provider.config[key] = key === 'idpEntityId' ? ' ' : 'false'
    assert.throws(() => EnterpriseRegistry.fromRealm(data), /SAML/)
  }
  const data = structuredClone(realm)
  delete data.identityProviderMappers.find(item => item.identityProviderAlias === 'kurum-saml').config['attribute.value']
  assert.throws(() => EnterpriseRegistry.fromRealm(data), /kurum kaydı/)
})
