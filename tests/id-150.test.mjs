import assert from 'node:assert/strict'
import test from 'node:test'
import {MONTHLY_USERS_TABLE_SQL, MonthlyUniqueUsers, SqlMonthlyUsers} from '../cloud/unique.mjs'

const AYSE = '11111111-1501-4111-8111-000000000001'
const BORA = '22222222-1501-4222-8222-000000000002'
const NOW = Date.parse('2026-12-23T10:00:00.000Z')
// The server's own client to customer table. A login never names its customer.
const CLIENTS = new Map([['acme-web', 'acme'], ['acme-mobile', 'acme'], ['beta-web', 'beta']])

// Stands in for the database. The unique key check and the insert happen in one step,
// as a primary key does in one INSERT statement.
function memoryStore() {
  const rows = new Set()
  const calls = []
  return {
    rows,
    calls,
    async insertOnce({customer, month, subject}) {
      calls.push(['insert', customer, month, subject])
      const key = `${customer}\n${month}\n${subject}`
      const added = !rows.has(key)
      rows.add(key)
      await new Promise(resolve => setImmediate(resolve))
      return added
    },
    async total({customer, month}) {
      calls.push(['total', customer, month])
      return [...rows].filter(key => key.startsWith(`${customer}\n${month}\n`)).length
    },
  }
}

function trial(store = memoryStore(), now = NOW) {
  const users = new MonthlyUniqueUsers({customerOf: clientId => CLIENTS.get(clientId) ?? null, store, now: () => now})
  return {users, store}
}

const login = (clientId, more = {}) => ({clientId, userId: AYSE, time: Date.parse('2026-12-20T08:00:00.000Z'), ...more})

test('ID-150 A: web and mobile sign-ins of one person at one customer raise the month by one', async () => {
  const {users} = trial()

  // Both sign-ins arrive at the same moment.
  const results = await Promise.all([users.record(login('acme-web')), users.record(login('acme-mobile'))])

  assert.deepEqual(results.map(result => result.status).sort(), ['already-counted', 'counted'])
  assert.ok(results.every(result => result.customer === 'acme' && result.month === '2026-12' && result.subject === AYSE))
  assert.equal(await users.total({customer: 'acme', month: '2026-12'}), 1)
})

test('ID-150 B: the same account at another customer gets its own count', async () => {
  const {users} = trial()
  await users.record(login('acme-web'))

  assert.deepEqual(await users.record(login('beta-web')), {status: 'counted', customer: 'beta', month: '2026-12', subject: AYSE})

  assert.equal(await users.total({customer: 'acme', month: '2026-12'}), 1)
  assert.equal(await users.total({customer: 'beta', month: '2026-12'}), 1)
})

test('ID-150: the UTC month decides, and a new month counts again', async () => {
  const {users} = trial(memoryStore(), Date.parse('2027-01-01T00:00:01.000Z'))
  await users.record(login('acme-web', {time: Date.parse('2026-12-31T23:30:00.000Z')}))
  // 02:30 on 1 January in Istanbul, still December in UTC.
  assert.equal((await users.record(login('acme-web', {time: Date.parse('2026-12-31T23:59:59.999Z')}))).status, 'already-counted')
  const january = await users.record(login('acme-mobile', {time: Date.parse('2027-01-01T00:00:00.000Z')}))
  assert.deepEqual(january, {status: 'counted', customer: 'acme', month: '2027-01', subject: AYSE})
})

test('ID-150: accounts are never merged by e-mail, and the login cannot name its customer', async () => {
  const {users} = trial()
  await users.record(login('acme-web', {email: 'ortak@example.com'}))
  await users.record(login('acme-web', {userId: BORA, email: 'ortak@example.com', customer: 'beta'}))

  assert.equal(await users.total({customer: 'acme', month: '2026-12'}), 2)
  assert.equal(await users.total({customer: 'beta', month: '2026-12'}), 0)
})

test('ID-150: broken input or an unconfirmed write is rejected, never counted', async () => {
  const {users, store} = trial()
  await assert.rejects(users.record(login('unknown-app')), /Bilinmeyen müşteri uygulaması/)
  await assert.rejects(users.record(login('acme-web', {userId: '../x'})), /Geçersiz giriş kaydı/)
  await assert.rejects(users.record(login('acme-web', {time: '2026-12-20 08:00'})), /Geçersiz giriş zamanı/)
  await assert.rejects(users.record(login('acme-web', {time: NOW + 3_600_000})), /Geçersiz giriş zamanı/)
  await assert.rejects(users.record(null), /Geçersiz giriş kaydı/)
  await assert.rejects(users.total({customer: 'acme', month: '2026-13'}), /Geçersiz ay/)
  assert.deepEqual(store.calls, [])

  const vague = trial({insertOnce: async () => 1, total: async () => 0})
  await assert.rejects(vague.users.record(login('acme-web')), /Kullanım kaydı doğrulanamadı/)
  const down = trial({insertOnce: async () => { throw new Error('connection reset') }, total: async () => 0})
  await assert.rejects(down.users.record(login('acme-web')), /Kullanım deposu yanıt vermedi/)
  const odd = trial({insertOnce: async () => true, total: async () => -1})
  await assert.rejects(odd.users.total({customer: 'acme', month: '2026-12'}), /Kullanım kaydı doğrulanamadı/)
})

test('ID-150: the SQL store inserts with one statement and lets the primary key decide', async () => {
  const keys = new Set()
  const statements = []
  // Stands in for a PostgreSQL client such as pg Pool.query(text, values).
  const query = async (text, values) => {
    statements.push([text, values])
    if (text.startsWith('INSERT')) {
      const key = values.join('\n')
      if (keys.has(key)) return {rowCount: 0, rows: []}
      keys.add(key)
      return {rowCount: 1, rows: []}
    }
    const [customer, month] = values
    return {rowCount: 1, rows: [{total: String([...keys].filter(key => key.startsWith(`${customer}\n${month}\n`)).length)}]}
  }
  const {users} = trial(new SqlMonthlyUsers({query}))

  await Promise.all([users.record(login('acme-web')), users.record(login('acme-mobile'))])
  assert.equal(await users.total({customer: 'acme', month: '2026-12'}), 1)

  const [insert, values] = statements[0]
  assert.match(insert, /^INSERT INTO idpass_monthly_users \(customer, month, subject\) VALUES \(\$1, \$2, \$3\) ON CONFLICT DO NOTHING$/)
  assert.deepEqual(values, ['acme', '2026-12', AYSE])
  assert.match(MONTHLY_USERS_TABLE_SQL, /PRIMARY KEY \(customer, month, subject\)/)

  const broken = new SqlMonthlyUsers({query: async () => ({rowCount: 2})})
  await assert.rejects(broken.insertOnce({customer: 'acme', month: '2026-12', subject: AYSE}), /Kullanım kaydı doğrulanamadı/)
})
