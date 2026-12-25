// ID-P339: examples/security-report downloads the admin report over real HTTP.
// Keycloak and the stores are isolated trial objects. No live service is used.
import test from 'node:test'
import assert from 'node:assert/strict'
import {EnterpriseRegistry, MemoryConfigChangeLog} from '@atonota/idpass'
import {OrganizationConnections, ORG_ADMIN_ROLE, ORG_ADMIN_UNTIL} from '@atonota/idpass/org-admin'
import {OrganizationSecurityReport} from '@atonota/idpass/cloud/report'
import {securityReportDownload, serveSecurityReport} from '../examples/security-report/download.mjs'

const from = '2026-12-01T00:00:00Z'
const to = '2026-12-02T00:00:00Z'
const SECRET = 'gizli-deneme-degeri'

async function trial() {
  const audit = new MemoryConfigChangeLog()
  const providers = ['ada', 'bora'].map(alias => ({
    alias, enabled: true, providerId: 'saml',
    config: {idpEntityId: 'https://' + alias + '.invalid', validateSignature: 'true', wantAssertionsSigned: 'true', clientSecret: SECRET},
  }))
  const mappers = providers.map(({alias}) => ({
    identityProviderAlias: alias, identityProviderMapper: 'hardcoded-attribute-idp-mapper',
    config: {attribute: 'idp_tenant', 'attribute.value': alias, syncMode: 'FORCE'},
  }))
  const registry = EnterpriseRegistry.fromRealm({identityProviders: providers, identityProviderMappers: mappers})
  const tenant = id => id.startsWith('bora') ? 'bora' : 'ada'
  const keycloak = {
    issuer: 'https://login.invalid/realms/trial',
    accountOf: token => token,
    realmRoles: id => id === 'ada-user' ? [] : [ORG_ADMIN_ROLE, ORG_ADMIN_ROLE + ':' + tenant(id)],
    user: id => ({id, attributes: {idp_tenant: [tenant(id)], [ORG_ADMIN_UNTIL]: ['2027-01-01T00:00:00Z']}}),
    identityProvider: alias => providers.find(item => item.alias === alias),
    identityProviderMappers: alias => mappers.filter(item => item.identityProviderAlias === alias),
    updateIdentityProvider: (alias, next) => { providers[providers.findIndex(item => item.alias === alias)] = next },
    events: () => [],
  }
  let time = Date.parse(from)
  const now = () => time
  const connections = new OrganizationConnections({keycloak, registry, audit, now})
  const change = async (id, patch) => assert.equal((await connections.update(id, tenant(id), patch)).status, 200)
  // Two admins of "ada" change settings. One admin of "bora" changes a setting at the same time.
  await change('ada-first', {displayName: SECRET})
  time += 1000
  await change('bora-admin', {enabled: false})
  time += 1000
  await change('ada-second', {hideOnLogin: true})
  time = Date.parse(to)

  // The token is the user id here. Only "panel" may ask for the report.
  const tokens = {check: token => token.startsWith('app-') ? {subject: 'ada-first', application: 'other-app'} : {subject: token, application: 'panel'}}
  const report = new OrganizationSecurityReport({keycloak, audit, tokens, now, applications: ['panel'], organizationAt: () => null})
  const server = await serveSecurityReport(securityReportDownload(report), {port: 0})
  const origin = 'http://127.0.0.1:' + server.address().port
  const get = (token, query = '') => fetch(`${origin}/organization/security-report/download?from=${from}&to=${to}${query}`, {
    headers: token ? {authorization: 'Bearer ' + token} : {},
  })
  return {server, get}
}

test('ID-P339-C yönetici raporu ek dosya olarak indirir ve kayıtlar eşleşir', async t => {
  const {server, get} = await trial()
  t.after(() => server.close())
  const response = await get('ada-first')
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('content-disposition'), 'attachment; filename="guvenlik-raporu-ada-2026-12-01.json"')
  assert.equal(response.headers.get('cache-control'), 'no-store')
  assert.match(response.headers.get('content-type'), /^application\/json/)
  const report = JSON.parse(await response.text())
  assert.equal(report.organization, 'ada')
  assert.equal(report.from, '2026-12-01T00:00:00.000Z')
  assert.deepEqual(report.audit, [
    {time: '2026-12-01T00:00:02.000Z', actor: 'ada-second', provider: 'ada', settings: ['hideOnLogin']},
    {time: '2026-12-01T00:00:00.000Z', actor: 'ada-first', provider: 'ada', settings: ['displayName']},
  ])
})

test('ID-P339-D yetkisiz indirme reddedilir, diğer kurum ve gizli değer gelmez', async t => {
  const {server, get} = await trial()
  t.after(() => server.close())
  const cases = [
    [null, '', 401],
    ['ada-user', '', 403],
    ['app-token', '', 403],
    ['ada-first', '&organization=bora', 403],
  ]
  for (const [token, query, status] of cases) {
    const response = await get(token, query)
    assert.equal(response.status, status, `${token} ${query}`)
    assert.equal(response.headers.get('content-disposition'), null)
    assert.doesNotMatch(await response.text(), /gizli|bora|ada-first|ada-second|displayName/)
  }
  const own = await (await get('ada-first')).text()
  assert.doesNotMatch(own, new RegExp(SECRET + '|bora|clientSecret|true'))
  const other = JSON.parse(await (await get('bora-admin')).text())
  assert.equal(other.organization, 'bora')
  assert.deepEqual(other.audit.map(row => row.actor), ['bora-admin'])
})
