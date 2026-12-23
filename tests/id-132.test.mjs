import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {EnterpriseRegistry} from '@atonota/idpass'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {OrganizationConnections, organizationConnectionsHandler, ORG_ADMIN_ROLE, ORG_ADMIN_UNTIL} from '@atonota/idpass/org-admin'

const origin = 'http://localhost:8080'
const realmConfig = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const realm = realmConfig.realm
const NONE = Symbol('alan yok')
const START = Date.parse('2026-12-23T09:00:00.000Z')
const UNTIL = '2026-12-23T10:00:00.000Z'

// Each example gets its own realm copy, its own clock and its own local Keycloak.
// No real account, provider or production setting is used.
function sandbox({until = [UNTIL]} = {}) {
  const copy = structuredClone(realmConfig)
  const registry = EnterpriseRegistry.fromRealm(copy)
  const clock = {now: START}
  const keycloak = new LocalKeycloak({
    providers: imported(copy.identityProviders),
    mappers: imported(copy.identityProviderMappers.filter(item => item.config?.attribute === 'idp_tenant')),
    users: [{
      id: 'yonetici-a',
      attributes: {idp_tenant: ['kurum-a'], ...(until === NONE ? {} : {[ORG_ADMIN_UNTIL]: until})},
      roles: [ORG_ADMIN_ROLE, ORG_ADMIN_ROLE + ':kurum-a'],
    }],
  })
  // The realm file names the organization of kurum-saml through its fixed mapper.
  const organization = keycloak.mappers[0].config['attribute.value']
  keycloak.users.get('yonetici-a').attributes.idp_tenant = [organization]
  keycloak.users.get('yonetici-a').roles[1] = ORG_ADMIN_ROLE + ':' + organization
  const admin = new KeycloakAdmin({url: origin, realm, token: async () => 'service-token', fetch: keycloak.fetch})
  const handler = organizationConnectionsHandler(new OrganizationConnections({keycloak: admin, registry, now: () => clock.now}))
  return {keycloak, handler, clock, organization}
}

// Keycloak fills ${NAME:default} from the environment when it imports the realm. The trial uses the default.
const imported = value => JSON.parse(JSON.stringify(value).replace(/\$\{[A-Z0-9_]+:([^}]*)\}/g, '$1'))

// Stands in for Keycloak 26: userinfo, the user record, realm roles and identity providers.
// An access token stays valid here even after the admin right ends. Only the stored end stops it.
class LocalKeycloak {
  writes = []
  userReads = 0
  #tokens = new Map()

  constructor({providers, mappers, users}) {
    this.providers = new Map(providers.map(item => [item.alias, structuredClone(item)]))
    this.mappers = structuredClone(mappers)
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
      this.userReads++
      const user = this.users.get(decodeURIComponent(one[1]))
      return user ? Response.json({id: user.id, attributes: structuredClone(user.attributes)}) : new Response(null, {status: 404})
    }
    if (rest.endsWith('/mappers')) {
      return Response.json(this.mappers.filter(item => rest === '/identity-providers/instances/' + item.identityProviderAlias + '/mappers'))
    }
    const provider = /^\/identity-providers\/instances\/([^/]+)$/.exec(rest)
    if (provider) {
      const alias = decodeURIComponent(provider[1])
      if (!this.providers.has(alias)) return new Response(null, {status: 404})
      if ((init.method ?? 'GET') === 'PUT') {
        this.writes.push(alias)
        this.providers.set(alias, JSON.parse(init.body))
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
    headers: {authorization: 'Bearer ' + token, ...(body ? {'content-type': 'application/json'} : {})},
    body: body === undefined ? undefined : JSON.stringify(body),
  }))

test('ID-132-A süresi devam eden yetki: izinli yönetim işlemi açılır', async () => {
  const {keycloak, handler, clock, organization} = sandbox()
  const token = keycloak.signIn('yonetici-a')

  // The end of the right is kept on the server, in Keycloak's user record.
  assert.deepEqual(keycloak.users.get('yonetici-a').attributes[ORG_ADMIN_UNTIL], [UNTIL])

  const listed = await call(handler, token)
  assert.equal(listed.status, 200)
  const body = await listed.json()
  assert.equal(body.organization, organization)
  assert.deepEqual(body.connections.map(item => item.alias), ['kurum-saml'])
  // The end of the right is not shown to the browser.
  assert.equal(JSON.stringify(body).includes(ORG_ADMIN_UNTIL), false)

  // One second before the end the admin still changes their own connection.
  clock.now = Date.parse(UNTIL) - 1000
  const changed = await call(handler, token, {method: 'PUT', path: '/kurum-saml', body: {displayName: 'Kurum A girişi'}})
  assert.equal(changed.status, 200)
  assert.equal((await changed.json()).connection.displayName, 'Kurum A girişi')
  assert.equal(keycloak.providers.get('kurum-saml').displayName, 'Kurum A girişi')
  assert.deepEqual(keycloak.writes, ['kurum-saml'])
  // Each management call read the user record again.
  assert.equal(keycloak.userReads, 2)

  // The realm declares the field and only an administrator may see or change it.
  const profile = JSON.parse(realmConfig.components['org.keycloak.userprofile.UserProfileProvider'][0].config['kc.user.profile.config'][0])
  const field = profile.attributes.find(item => item.name === ORG_ADMIN_UNTIL)
  assert.deepEqual(field.permissions, {view: ['admin'], edit: ['admin']})
})

test('ID-132-B süre dolduktan sonra aynı işlem: eski oturumla yönetim yapılamaz', async () => {
  const {keycloak, handler, clock} = sandbox()
  // The admin signs in while the right is still valid.
  const token = keycloak.signIn('yonetici-a')
  assert.equal((await call(handler, token)).status, 200)
  const before = structuredClone(keycloak.providers.get('kurum-saml'))

  // The same session tries the same work at the end and after it.
  for (const now of [Date.parse(UNTIL), Date.parse(UNTIL) + 60_000]) {
    clock.now = now
    const listed = await call(handler, token)
    assert.equal(listed.status, 403)
    assert.deepEqual(await listed.json(), {error: 'Yönetici yetkisinin süresi doldu'})
    const changed = await call(handler, token, {method: 'PUT', path: '/kurum-saml', body: {displayName: 'Kurum A girişi'}})
    assert.equal(changed.status, 403)
  }
  assert.deepEqual(keycloak.writes, [])
  assert.deepEqual(keycloak.providers.get('kurum-saml'), before)

  // The roles alone are not enough. A missing or unclear end gives no right.
  for (const until of [NONE, null, [], ['2026-12-23T10:00:00'], ['2026-02-30T10:00:00.000Z'], [UNTIL, UNTIL], ['yarın']]) {
    const other = sandbox({until})
    const status = (await call(other.handler, other.keycloak.signIn('yonetici-a'), {method: 'PUT', path: '/kurum-saml',
      body: {enabled: false}})).status
    assert.equal(status, 403)
    assert.deepEqual(other.keycloak.writes, [])
  }
})
