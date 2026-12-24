import assert from 'node:assert/strict'
import test from 'node:test'
import {CustomDomains} from '../cloud/domains.mjs'

// IP-P28: renewing the certificate of a custom sign-in domain in an isolated customer space.
// Only trial data is used. The issuer stands in for the real certificate authority.
const NOW = Date.parse('2026-12-24T10:00:00.000Z')
const DOMAIN = 'giris.acme.example'
const NAME = `_idpass-challenge.${DOMAIN}`

function trial() {
  const records = new Map()
  const store = {
    read: async domain => records.has(domain) ? structuredClone(records.get(domain)) : null,
    write: async (domain, next, version) => {
      if ((records.get(domain)?.version ?? null) !== version) return false
      records.set(domain, structuredClone(next))
      return true
    },
  }
  const dns = new Map()
  const managers = new Map([['ayse', 'acme'], ['bora', 'beta']])
  const issued = []
  let counter = 0
  const domains = new CustomDomains({
    store,
    authorize: async ({token, organization}) => managers.get(token) === organization,
    brandingActive: async () => true,
    resolveTxt: async name => {
      if (!dns.has(name)) throw Object.assign(new Error('no data'), {code: 'ENODATA'})
      return dns.get(name)
    },
    newToken: () => `t${++counter}`.padEnd(43, 'x'),
    issueCertificate: async domain => {
      issued.push(domain)
      return {serial: `s${issued.length}`}
    },
    now: () => NOW,
  })
  async function bind(token, organization) {
    const opened = await domains.start({token, organization, domain: DOMAIN})
    dns.set(NAME, [[opened.record.value]])
    assert.equal((await domains.verify({token, organization, domain: DOMAIN})).status, 'verified')
  }
  return {domains, issued, bind}
}

test('ID-P323: an unchanged owner gets a new certificate and keeps serving sign-in', async () => {
  const {domains, issued, bind} = trial()
  await bind('ayse', 'acme')

  assert.deepEqual(await domains.renewCertificate({domain: DOMAIN, organization: 'acme'}),
    {status: 'renewed', domain: DOMAIN, organization: 'acme', certificate: {serial: 's1'}})
  assert.deepEqual(issued, [DOMAIN])
  assert.equal(await domains.owner(DOMAIN), 'acme')
})

test('ID-P323: a lost ownership gets no new certificate', async () => {
  const {domains, issued, bind} = trial()
  await bind('ayse', 'acme')
  // Beta proves control of the domain. Acme loses it.
  await bind('bora', 'beta')

  assert.deepEqual(await domains.renewCertificate({domain: DOMAIN, organization: 'acme'}),
    {status: 'refused', domain: DOMAIN, reason: 'owner-changed'})
  assert.deepEqual(await domains.renewCertificate({domain: 'yok.acme.example', organization: 'acme'}),
    {status: 'refused', domain: 'yok.acme.example', reason: 'owner-changed'})
  assert.deepEqual(issued, [])
})
