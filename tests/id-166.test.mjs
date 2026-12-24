import assert from 'node:assert/strict'
import test from 'node:test'
import {CustomDomains} from '../cloud/domains.mjs'

const NOW = Date.parse('2026-12-24T10:00:00.000Z')
const DOMAIN = 'giris.acme.example'
const OTHER = 'giris.beta.example'
const NAME = `_idpass-challenge.${DOMAIN}`

// Stands in for the server's atomic domain store, its DNS resolver and its account checks.
function trial({now = () => NOW, active = new Set(['acme', 'beta'])} = {}) {
  const records = new Map()
  const writes = []
  const store = {
    read: async domain => records.has(domain) ? structuredClone(records.get(domain)) : null,
    write: async (domain, next, version) => {
      const current = records.get(domain)?.version ?? null
      if (current !== version) return false
      records.set(domain, structuredClone(next))
      writes.push([domain, structuredClone(next)])
      return true
    },
  }
  const dns = new Map()
  const lookups = []
  const resolveTxt = async name => {
    lookups.push(name)
    if (!dns.has(name)) throw Object.assign(new Error('no data'), {code: 'ENODATA'})
    return dns.get(name)
  }
  // Ayşe manages acme. Bora manages beta.
  const managers = new Map([['ayse', 'acme'], ['bora', 'beta']])
  const authorize = async ({token, organization}) => managers.get(token) === organization
  let counter = 0
  const domains = new CustomDomains({
    store,
    authorize,
    brandingActive: async organization => active.has(organization),
    resolveTxt,
    newToken: () => `t${++counter}`.padEnd(43, 'x'),
    now,
  })
  return {domains, records, writes, dns, lookups, active}
}

test('ID-166 A: a correct TXT record and an active brand package bind the domain to one customer', async () => {
  const {domains, records, dns, lookups} = trial()

  const opened = await domains.start({token: 'ayse', organization: 'acme', domain: 'Giris.Acme.Example.'})
  assert.deepEqual(opened.record, {type: 'TXT', name: NAME, value: `idpass-domain-verification=${'t1'.padEnd(43, 'x')}`})
  assert.equal(opened.status, 'pending')
  assert.equal(await domains.owner(DOMAIN), null)

  dns.set(NAME, [['v=spf1 -all'], ['idpass-domain-verification=', 't1'.padEnd(43, 'x')]])
  assert.deepEqual(await domains.verify({token: 'ayse', organization: 'acme', domain: DOMAIN}),
    {status: 'verified', domain: DOMAIN, organization: 'acme'})

  assert.deepEqual(lookups, [NAME])
  assert.equal(records.get(DOMAIN).owner, 'acme')
  // The value is used up. It cannot prove anything a second time.
  assert.equal(records.get(DOMAIN).challenge, null)
  assert.equal(await domains.owner(DOMAIN), 'acme')
})

test('ID-166 B: the proof value of another domain leaves the domain pending', async () => {
  const {domains, records, dns} = trial()
  await domains.start({token: 'ayse', organization: 'acme', domain: DOMAIN})
  const other = await domains.start({token: 'ayse', organization: 'acme', domain: OTHER})

  // The value made for the other domain is put on this domain.
  dns.set(NAME, [[other.record.value]])
  assert.deepEqual(await domains.verify({token: 'ayse', organization: 'acme', domain: DOMAIN}),
    {status: 'pending', domain: DOMAIN, reason: 'record-mismatch'})

  assert.equal(records.get(DOMAIN).owner, null)
  assert.equal(await domains.owner(DOMAIN), null)
})

test('ID-166: an old record of the previous owner does not count for the new owner', async () => {
  const {domains, records, dns} = trial()
  const first = await domains.start({token: 'ayse', organization: 'acme', domain: DOMAIN})
  dns.set(NAME, [[first.record.value]])
  await domains.verify({token: 'ayse', organization: 'acme', domain: DOMAIN})

  // Beta now runs the domain. The old acme value is still in DNS.
  const second = await domains.start({token: 'bora', organization: 'beta', domain: DOMAIN})
  assert.deepEqual(await domains.verify({token: 'bora', organization: 'beta', domain: DOMAIN}),
    {status: 'pending', domain: DOMAIN, reason: 'record-mismatch'})
  assert.equal(records.get(DOMAIN).owner, 'acme')

  dns.set(NAME, [[second.record.value]])
  assert.equal((await domains.verify({token: 'bora', organization: 'beta', domain: DOMAIN})).status, 'verified')
  assert.equal(await domains.owner(DOMAIN), 'beta')

  // The old value is used up. Acme cannot take the domain back with it.
  dns.set(NAME, [[first.record.value]])
  assert.deepEqual(await domains.verify({token: 'ayse', organization: 'acme', domain: DOMAIN}),
    {status: 'pending', domain: DOMAIN, reason: 'no-challenge'})
  assert.equal(records.get(DOMAIN).owner, 'beta')
})

test('ID-166: without an active brand package or in time the domain stays pending', async () => {
  const {domains, records, dns, active} = trial()
  const opened = await domains.start({token: 'ayse', organization: 'acme', domain: DOMAIN})
  dns.set(NAME, [[opened.record.value]])

  active.delete('acme')
  assert.equal((await domains.verify({token: 'ayse', organization: 'acme', domain: DOMAIN})).reason, 'branding-inactive')
  assert.equal(records.get(DOMAIN).owner, null)
  await assert.rejects(domains.start({token: 'ayse', organization: 'acme', domain: OTHER}), /Marka paketi etkin değil/)

  const late = trial({now: () => NOW + 7 * 86_400_000})
  late.records.set(DOMAIN, structuredClone(records.get(DOMAIN)))
  late.dns.set(NAME, [[opened.record.value]])
  assert.equal((await late.domains.verify({token: 'ayse', organization: 'acme', domain: DOMAIN})).reason, 'expired')
  assert.equal(late.records.get(DOMAIN).owner, null)
})

test('ID-166: a stranger, a broken name or a failing DNS binds nothing', async () => {
  const {domains, writes, dns, records} = trial()
  await assert.rejects(domains.start({token: 'bora', organization: 'acme', domain: DOMAIN}), /Bu kurum için yetkiniz yok/)
  await assert.rejects(domains.start({token: 'ayse', organization: 'acme', domain: 'acme'}), /Geçersiz alan adı/)
  await assert.rejects(domains.start({token: 'ayse', organization: 'acme', domain: '_x.acme.example'}), /Geçersiz alan adı/)
  assert.deepEqual(writes, [])

  const opened = await domains.start({token: 'ayse', organization: 'acme', domain: DOMAIN})
  assert.equal((await domains.verify({token: 'ayse', organization: 'acme', domain: DOMAIN})).reason, 'record-missing')

  const failing = new CustomDomains({
    store: {read: async domain => structuredClone(records.get(domain) ?? null), write: async () => true},
    authorize: async () => true,
    brandingActive: async () => true,
    resolveTxt: async () => { throw Object.assign(new Error('timeout'), {code: 'ETIMEOUT'}) },
    now: () => NOW,
  })
  dns.set(NAME, [[opened.record.value]])
  await assert.rejects(failing.verify({token: 'ayse', organization: 'acme', domain: DOMAIN}), /DNS yanıt vermedi/)
  assert.equal(records.get(DOMAIN).owner, null)
})

test('ID-166: a proof that expires during DNS lookup cannot transfer ownership', async () => {
  let clock = NOW
  const {domains, dns, records, writes} = trial({now: () => clock})
  const request = {token: 'ayse', organization: 'acme', domain: DOMAIN}
  const opened = await domains.start(request)
  // The resolver adopts this delayed response only once it is queried.
  dns.set(NAME, {
    then(resolve) {
      clock = Date.parse(opened.expiresAt)
      resolve([[opened.record.value]])
    },
  })
  assert.deepEqual(await domains.verify(request), {status: 'pending', domain: DOMAIN, reason: 'expired'})
  assert.equal(records.get(DOMAIN).owner, null)
  assert.equal(writes.length, 1)
})

test('ID-166 bir kurum diğerinin alan adı doğrulamasını silemez', async () => {
  const {domains, dns} = trial()
  const a = {token: 'ayse', organization: 'acme', domain: DOMAIN}
  const b = {token: 'bora', organization: 'beta', domain: DOMAIN}
  const first = await domains.start(a)
  const other = await domains.start(b)
  dns.set(NAME, [[first.record.value]])
  assert.equal((await domains.verify(b)).status, 'pending')
  assert.equal((await domains.verify(a)).status, 'verified')
  dns.set(NAME, [[other.record.value]])
  assert.equal((await domains.verify(b)).reason, 'no-challenge')
})
