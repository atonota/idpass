import test from 'node:test'
import assert from 'node:assert/strict'
import {EnterpriseRegistry, MemoryConfigChangeLog} from '@atonota/idpass'
import {OrganizationConnections, ORG_ADMIN_ROLE, ORG_ADMIN_UNTIL} from '@atonota/idpass/org-admin'
import {OrganizationSecurityReport, securityReportHandler} from '../cloud/report.mjs'

const from = '2026-12-01T00:00:00Z'
const to = '2026-12-02T00:00:00Z'

async function download(corrupt) {
  const audit = new MemoryConfigChangeLog()
  const providers = ['ada', 'bora'].map(alias => ({
    alias, enabled: true, providerId: 'saml',
    config: {idpEntityId: 'https://' + alias + '.invalid', validateSignature: 'true', wantAssertionsSigned: 'true'},
  }))
  const mappers = providers.map(({alias}) => ({
    identityProviderAlias: alias, identityProviderMapper: 'hardcoded-attribute-idp-mapper',
    config: {attribute: 'idp_tenant', 'attribute.value': alias, syncMode: 'FORCE'},
  }))
  const registry = EnterpriseRegistry.fromRealm({identityProviders: providers, identityProviderMappers: mappers})
  const tenant = id => id === 'other' ? 'bora' : 'ada'
  const keycloak = {
    issuer: 'https://login.invalid/realms/trial',
    accountOf: token => token,
    realmRoles: id => [ORG_ADMIN_ROLE, ORG_ADMIN_ROLE + ':' + tenant(id)],
    user: id => ({id, attributes: {idp_tenant: [tenant(id)], [ORG_ADMIN_UNTIL]: ['2027-01-01T00:00:00Z']}}),
    identityProvider: alias => providers.find(item => item.alias === alias),
    identityProviderMappers: alias => mappers.filter(item => item.identityProviderAlias === alias),
    updateIdentityProvider: (alias, next) => { providers[providers.findIndex(item => item.alias === alias)] = next },
    events: () => [],
  }
  let time = Date.parse(from)
  const now = () => time
  const connections = new OrganizationConnections({keycloak, registry, audit, now})
  async function change(id, patch) {
    assert.equal((await connections.update(id, tenant(id), patch)).status, 200)
  }
  await change('first', {displayName: 'gizli-deneme'})
  time += 1000
  await change('other', {enabled: false})
  time += 1000
  await change('second', {hideOnLogin: true})
  time = Date.parse(to)
  await change('outside', {enabled: false})

  if (corrupt) {
    const read = audit.providerChanges.bind(audit)
    audit.providerChanges = args => {
      const rows = structuredClone(read(args))
      corrupt(rows[0])
      return rows
    }
  }
  const report = new OrganizationSecurityReport({
    keycloak, audit, now, applications: ['panel'], organizationAt: () => null,
    tokens: {check: () => ({subject: 'first', application: 'panel'})},
  })
  const response = await securityReportHandler(report)(new Request(
    `https://panel.invalid/organization/security-report?from=${from}&to=${to}`,
    {headers: {authorization: 'Bearer trial'}},
  ))
  if (corrupt) return response
  assert.equal(response.status, 200)
  return response.json()
}

test('ID-P339-A rapor iki yöneticinin ayarlarını kurum ve zamanla eşleştirir', async () => {
  const report = await download()
  assert.equal(report.organization, 'ada')
  assert.deepEqual(report.audit, [
    {time: '2026-12-01T00:00:02.000Z', actor: 'second', provider: 'ada', settings: ['hideOnLogin']},
    {time: '2026-12-01T00:00:00.000Z', actor: 'first', provider: 'ada', settings: ['displayName']},
  ])
})

test('ID-P339-B rapor ayar değerini, diğer kurumu ve dönem dışı işlemi göstermez', async () => {
  const report = await download()
  assert.equal(report.audit?.length, 2)
  assert.doesNotMatch(JSON.stringify(report), /gizli-deneme|bora|other|outside|previous|next/)
})

test('IP-E06 rapor hatalı kaydın içeriğini dışarı vermez', async () => {
  for (const corrupt of [
    row => { row.actor.subject = {value: 'gizli-deneme'} },
    row => { row.target.alias = '  ' },
    row => { row.changes[0].setting = {value: 'gizli-deneme'} },
    row => { row.changes = [] },
  ]) {
    const response = await download(corrupt)
    assert.equal(response.status, 502)
    assert.doesNotMatch(await response.text(), /gizli-deneme/)
  }
})
