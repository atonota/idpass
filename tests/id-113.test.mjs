import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {EnterpriseRegistry} from '@atonota/idpass'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {OrganizationConnections, organizationConnectionsHandler, ORG_ADMIN_ROLE, ORG_ADMIN_UNTIL} from '@atonota/idpass/org-admin'

const origin = 'http://localhost:8080'
const realmConfig = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const realm = realmConfig.realm

// Each example gets its own realm copy and its own local Keycloak. No real account or provider is used.
// The realm holds "kurum-saml" for kurum-a. A second organization, kurum-b, is added the same way.
function sandbox() {
  const copy = structuredClone(realmConfig)
  const first = copy.identityProviders.find(item => item.alias === 'kurum-saml')
  const second = structuredClone(first)
  second.alias = 'kurum-b-saml'
  second.displayName = 'Kurum B girişi'
  second.config.idpEntityId = 'https://kurum-b.invalid/saml'
  second.config.singleSignOnServiceUrl = 'https://kurum-b.invalid/saml/sso'
  copy.identityProviders.push(second)
  const mapper = copy.identityProviderMappers.find(item => item.identityProviderAlias === 'kurum-saml')
  copy.identityProviderMappers.push({...structuredClone(mapper), identityProviderAlias: 'kurum-b-saml',
    config: {...mapper.config, 'attribute.value': 'kurum-b'}})
  const registry = EnterpriseRegistry.fromRealm(copy)

  // The admin right of these examples ends one hour after the test starts.
  const until = [new Date(Date.now() + 3600_000).toISOString()]
  const keycloak = new LocalKeycloak({
    providers: copy.identityProviders,
    users: [
      {id: 'yonetici-a', attributes: {idp_tenant: ['kurum-a'], [ORG_ADMIN_UNTIL]: until}, roles: [ORG_ADMIN_ROLE, 'idpass-org-admin:kurum-a']},
      {id: 'yonetici-b', attributes: {idp_tenant: ['kurum-b'], [ORG_ADMIN_UNTIL]: until}, roles: [ORG_ADMIN_ROLE, 'idpass-org-admin:kurum-b']},
      {id: 'calisan-a', attributes: {idp_tenant: ['kurum-a']}, roles: []},
      {id: 'yonetici-bilinmeyen', attributes: {idp_tenant: ['kurum-z'], [ORG_ADMIN_UNTIL]: until}, roles: [ORG_ADMIN_ROLE]},
    ],
  })
  keycloak.providers.get('kurum-saml').config.idpEntityId = 'https://kurum-a.invalid/saml'
  keycloak.mappers = copy.identityProviderMappers.filter(item => item.config?.attribute === 'idp_tenant')
  keycloak.mappers[0].config['attribute.value'] = 'kurum-a'
  const admin = new KeycloakAdmin({url: origin, realm, token: async () => 'service-token', fetch: keycloak.fetch})
  const handler = organizationConnectionsHandler(new OrganizationConnections({keycloak: admin, registry}))
  return {keycloak, handler}
}

// Stands in for Keycloak 26: userinfo, users, realm role mappings and identity provider instances.
class LocalKeycloak {
  writes = []
  #tokens = new Map()

  constructor({providers, users}) {
    this.providers = new Map(providers.map(item => [item.alias, structuredClone(item)]))
    this.users = new Map(users.map(user => [user.id, user]))
  }

  signIn(subject) {
    const token = 'at-' + subject + '-' + this.#tokens.size
    this.#tokens.set(token, subject)
    return token
  }

  fetch = async (input, init = {}) => {
    const url = new URL(input)
    const auth = (init.headers?.authorization ?? '').replace(/^Bearer /, '')
    if (url.pathname === `/realms/${realm}/protocol/openid-connect/userinfo`) {
      const subject = this.#tokens.get(auth)
      return subject ? Response.json({sub: subject}) : new Response(null, {status: 401})
    }
    if (!url.pathname.startsWith(`/admin/realms/${realm}/`)) return new Response(null, {status: 404})
    if (auth !== 'service-token') return new Response(null, {status: 403})
    const rest = url.pathname.slice(`/admin/realms/${realm}`.length)
    const roles = /^\/users\/([^/]+)\/role-mappings\/realm\/composite$/.exec(rest)
    if (roles) {
      const user = this.users.get(decodeURIComponent(roles[1]))
      return user ? Response.json(user.roles.map(name => ({name}))) : new Response(null, {status: 404})
    }
    const one = /^\/users\/([^/]+)$/.exec(rest)
    if (one) {
      const user = this.users.get(decodeURIComponent(one[1]))
      return user ? Response.json({id: user.id, attributes: user.attributes}) : new Response(null, {status: 404})
    }
    if (rest.endsWith('/mappers')) {
      return Response.json(this.mappers.filter(item => rest === '/identity-providers/instances/' + item.identityProviderAlias + '/mappers'))
    }
    const provider = /^\/identity-providers\/instances\/([^/]+)$/.exec(rest)
    if (provider) {
      const alias = decodeURIComponent(provider[1])
      if (!this.providers.has(alias)) return new Response(null, {status: 404})
      if ((init.method ?? 'GET') === 'PUT') {
        const body = JSON.parse(init.body)
        this.writes.push(alias)
        this.providers.set(alias, body)
        return new Response(null, {status: 204})
      }
      return Response.json(this.providers.get(alias))
    }
    return new Response(null, {status: 404})
  }
}

const call = (handler, token, {method = 'GET', path = '', body} = {}) => handler(new Request(
  'http://localhost:3000/organization/connections' + path, {
    method,
    headers: {...(token ? {authorization: 'Bearer ' + token} : {}), ...(body ? {'content-type': 'application/json'} : {})},
    body: body === undefined ? undefined : JSON.stringify(body),
  }))

test('ID-113-A yetkili kurum yöneticisi: kendi bağlantılarını yönetir', async () => {
  const {keycloak, handler} = sandbox()
  const token = keycloak.signIn('yonetici-a')

  // Only kurum-a's connection is shown. Social providers and kurum-b stay hidden.
  const listed = await call(handler, token)
  assert.equal(listed.status, 200)
  assert.equal(listed.headers.get('cache-control'), 'no-store')
  const body = await listed.json()
  assert.equal(body.organization, 'kurum-a')
  assert.deepEqual(body.connections, [{
    alias: 'kurum-saml', organization: 'kurum-a', providerId: 'saml', displayName: 'Kurumsal giriş',
    enabled: true, hideOnLogin: true,
  }])
  // No secret or certificate leaves the server.
  const text = JSON.stringify(body)
  for (const word of ['vault', 'signingCertificate', 'clientSecret', 'idpEntityId']) assert.equal(text.includes(word), false)

  // The admin changes the name and the sign-in address of their own connection.
  const changed = await call(handler, token, {method: 'PUT', path: '/kurum-saml', body: {
    displayName: 'Kurum A girişi', hideOnLogin: false, singleSignOnServiceUrl: 'https://kurum-a.invalid/saml/yeni',
  }})
  assert.equal(changed.status, 200)
  assert.deepEqual((await changed.json()).connection, {
    alias: 'kurum-saml', organization: 'kurum-a', providerId: 'saml', displayName: 'Kurum A girişi',
    enabled: true, hideOnLogin: false, singleSignOnServiceUrl: 'https://kurum-a.invalid/saml/yeni',
  })
  const stored = keycloak.providers.get('kurum-saml')
  assert.equal(stored.displayName, 'Kurum A girişi')
  assert.equal(stored.config.singleSignOnServiceUrl, 'https://kurum-a.invalid/saml/yeni')
  // Trust settings stay as the realm owner set them.
  assert.equal(stored.config.validateSignature, 'true')
  assert.equal(stored.config.wantAssertionsSigned, 'true')
  assert.equal(stored.config.idpEntityId, 'https://kurum-a.invalid/saml')
  assert.deepEqual(keycloak.writes, ['kurum-saml'])

  // Trust settings cannot be changed through this path.
  for (const extra of [{validateSignature: 'false'}, {idpEntityId: 'https://kurum-b.invalid/saml'}, {alias: 'kurum-b-saml'}, {singleSignOnServiceUrl: 'http://kurum-a.invalid/sso'}]) {
    const refused = await call(handler, token, {method: 'PUT', path: '/kurum-saml', body: extra})
    assert.equal(refused.status, 400)
  }
  assert.deepEqual(keycloak.writes, ['kurum-saml'])

  // The role and the realm setup exist.
  assert.ok(realmConfig.roles.realm.some(role => role.name === ORG_ADMIN_ROLE))
  const service = realmConfig.users.find(user => user.serviceAccountClientId === 'idpass-org-admin')
  assert.ok(service.clientRoles['realm-management'].includes('manage-identity-providers'))
})

test('ID-113-B diğer kurum kimliğiyle istek: diğer sağlayıcı ayarı değişmez', async () => {
  const {keycloak, handler} = sandbox()
  const before = structuredClone(keycloak.providers.get('kurum-b-saml'))
  const tokenA = keycloak.signIn('yonetici-a')

  // 1. kurum-a's admin tries to change kurum-b's connection.
  const crossed = await call(handler, tokenA, {method: 'PUT', path: '/kurum-b-saml', body: {enabled: false}})
  assert.equal(crossed.status, 403)

  // 2. The request names kurum-b as its organization. The admin record says kurum-a.
  const named = await call(handler, tokenA, {method: 'PUT', path: '/kurum-b-saml', body: {organization: 'kurum-b', enabled: false}})
  assert.equal(named.status, 403)
  const ownNamed = await call(handler, tokenA, {method: 'PUT', path: '/kurum-saml', body: {organization: 'kurum-b', enabled: false}})
  assert.equal(ownNamed.status, 403)

  // 3. A realm-wide social provider is not an organization connection.
  const social = await call(handler, tokenA, {method: 'PUT', path: '/google', body: {enabled: false}})
  assert.equal(social.status, 403)

  // 4. A member without the admin role and an admin of an unregistered organization manage nothing.
  for (const id of ['calisan-a', 'yonetici-bilinmeyen']) {
    const token = keycloak.signIn(id)
    assert.equal((await call(handler, token)).status, 403)
    assert.equal((await call(handler, token, {method: 'PUT', path: '/kurum-b-saml', body: {enabled: false}})).status, 403)
  }

  // 5. Without a valid sign-in nothing happens.
  assert.equal((await call(handler, undefined, {method: 'PUT', path: '/kurum-b-saml', body: {enabled: false}})).status, 401)
  assert.equal((await call(handler, 'sahte', {method: 'PUT', path: '/kurum-b-saml', body: {enabled: false}})).status, 401)

  // kurum-b's provider is exactly as before, and no write reached Keycloak.
  assert.deepEqual(keycloak.writes, [])
  assert.deepEqual(keycloak.providers.get('kurum-b-saml'), before)
  assert.equal(keycloak.providers.get('google').enabled, true)

  // kurum-b's own admin sees only kurum-b's connection.
  const listed = await (await call(handler, keycloak.signIn('yonetici-b'))).json()
  assert.equal(listed.organization, 'kurum-b')
  assert.deepEqual(listed.connections.map(item => item.alias), ['kurum-b-saml'])
})

test('girişte değişen kurum alanı yöneticilik yetkisi vermez', async () => {
  const {keycloak, handler} = sandbox()
  const token = keycloak.signIn('yonetici-a')
  keycloak.users.get('yonetici-a').attributes.idp_tenant = ['kurum-b']
  assert.equal((await call(handler, token)).status, 403)
  assert.equal((await call(handler, token, {method: 'PUT', path: '/kurum-b-saml',
    body: {displayName: 'Yeni'}})).status, 403)
  assert.deepEqual(keycloak.writes, [])
})

test('aynı adla başka kuruma bağlanan sağlayıcıya erişilemez', async () => {
  for (const change of ['mapper', 'type', 'issuer']) {
    const {keycloak, handler} = sandbox()
    const token = keycloak.signIn('yonetici-a')
    const provider = keycloak.providers.get('kurum-saml')
    if (change === 'mapper') keycloak.mappers[0].config['attribute.value'] = 'kurum-b'
    if (change === 'type') provider.providerId = 'oidc'
    if (change === 'issuer') provider.config.idpEntityId = 'urn:other'
    assert.deepEqual((await (await call(handler, token)).json()).connections, [])
    assert.equal((await call(handler, token, {method: 'PUT', path: '/kurum-saml',
      body: {enabled: false}})).status, 403)
    assert.deepEqual(keycloak.writes, [])
  }
})
