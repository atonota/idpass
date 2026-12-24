import test, {after} from 'node:test'
import {chmodSync, mkdtempSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {DatabaseSync} from 'node:sqlite'
import assert from 'node:assert/strict'
import {createTwilioTrial, issueTwilioApproval} from '../sdk/sms/twilio-trial.mjs'

const identity = {issuer: 'https://auth.example.org/realms/trial', subject: 'one'}
const other = {...identity, subject: 'two'}
const phone = '+12025550123'
const request = {identity, phone}
const config = {
  approvedPhone: phone, approvedIdentity: identity, from: '+12025550124',
  accountSid: 'AC' + 'a'.repeat(32), keySid: 'SK' + 'b'.repeat(32), keySecret: 'mock-secret',
}
const receipt = {account_sid: config.accountSid, sid: 'SM' + 'c'.repeat(32), status: 'queued', to: phone}

const folder = mkdtempSync(join(tmpdir(), 'idpass-approval-'))
after(() => rmSync(folder, {recursive: true}))
const approvalDatabase = join(folder, 'trial.sqlite')
function issueApproval() {
  return issueTwilioApproval({approvalDatabase, approvedIdentity: identity, approvedPhone: phone})
}

function fixture(options = {}) {
  const sent = [], writes = []
  const trial = createTwilioTrial({
    ...config, approvalDatabase, approvalId: options.approvalId ?? issueApproval(),
    directory: {setVerifiedPhone: async (...args) => { writes.push(args) }},
    ...options,
    fetch: async (url, init) => {
      sent.push({url, init})
      return options.fetch ? options.fetch(url, init) : Response.json(receipt, {status: 201})
    },
  })
  function code() { return sent[0].init.body.get('Body').match(/\b[0-9]{6}\b/)[0] }
  return {trial, sent, writes, code}
}

test('IP-P05: bind one server request to the approved number and identity, reject replay', async () => {
  const {trial, sent, writes, code} = fixture()
  await assert.rejects(trial.request({...request, phone: config.from}))
  await assert.rejects(trial.request({...request, identity: other}))
  assert.equal(sent.length, 0)
  const [one, two] = await Promise.allSettled([trial.request(request), trial.request(request)])
  assert.equal(one.status, 'fulfilled')
  assert.equal(two.status, 'rejected')
  assert.equal(sent.length, 1)
  const {url, init} = sent[0]
  assert.equal(url, 'https://api.twilio.com/2010-04-01/Accounts/' + config.accountSid + '/Messages.json')
  assert.equal(init.method, 'POST')
  assert.equal(init.redirect, 'error')
  assert.equal(init.headers.authorization, 'Basic ' + Buffer.from(config.keySid + ':' + config.keySecret).toString('base64'))
  assert.equal(init.body.get('To'), phone)
  assert.equal(init.body.get('From'), config.from)
  assert.deepEqual(Object.keys(one.value), ['expiresAt'])
  const confirm = {...request, code: code()}
  assert.equal((await trial.confirm({...confirm, identity: other})).verified, false)
  assert.equal((await trial.confirm({...confirm, phone: config.from})).verified, false)
  const results = await Promise.all([trial.confirm(confirm), trial.confirm(confirm)])
  assert.equal(results.filter(x => x.verified).length, 1)
  assert.equal((await trial.confirm(confirm)).verified, false)
  assert.deepEqual(writes, [[identity, phone]])
})

test('IP-P05: reject expired codes without a directory write', async () => {
  let time = 100
  const {trial, code, writes} = fixture({now: () => time})
  time = (await trial.request(request)).expiresAt
  assert.equal((await trial.confirm({...request, code: code()})).verified, false)
  assert.equal(writes.length, 0)
})

test('IP-P05: a timeout or rejected response cannot trigger a second send or leak data', async () => {
  for (const fetch of [
    async () => { throw new Error(config.keySecret + phone) },
    async () => Response.redirect('https://other.example.org', 307),
    async () => new Response(config.keySecret + phone, {status: 429}),
    async () => Response.json({...receipt, status: 'failed'}, {status: 201}),
    async () => Response.json({...receipt, to: config.from}, {status: 201}),
    async () => Response.json({...receipt, account_sid: 'other'}, {status: 201}),
    async (_, {signal}) => new Promise((resolve, reject) => {
      const handle = setTimeout(() => resolve(Response.json(receipt, {status: 201})), 500)
      signal.addEventListener('abort', () => { clearTimeout(handle); reject(signal.reason) }, {once: true})
    }),
  ]) {
    const {trial, sent, writes, code} = fixture({fetch, timeoutMs: 30})
    await assert.rejects(trial.request(request), {message: 'Doğrulama kodu gönderilemedi'})
    await assert.rejects(trial.request(request))
    assert.equal(sent.length, 1)
    assert.equal((await trial.confirm({...request, code: code()})).verified, false)
    assert.deepEqual(writes, [])
  }
})

test('IP-P05: fail before transmission on missing approval, invalid account or malformed number', () => {
  for (const change of [{approvedIdentity: undefined}, {approvedPhone: undefined}, {approvedPhone: [phone]},
    {approvedPhone: 'whatsapp:' + phone}, {accountSid: '../other'}, {keySecret: ''}, {timeoutMs: Infinity}]) {
    assert.throws(() => fixture(change))
  }
})

test('IP-P05: hide directory failures and consume the code even if recording fails', async () => {
  const {trial, code} = fixture({directory: {
    async setVerifiedPhone() { throw new Error(phone + config.keySecret) },
  }})
  await trial.request(request)
  const confirmation = {...request, code: code()}
  await assert.rejects(trial.confirm(confirmation), {message: 'Doğrulama sonucu kaydedilemedi'})
  assert.deepEqual(await trial.confirm(confirmation), {verified: false})
})

test('IP-P05: the same persisted approval authorizes only one sender across instances', async () => {
  const approvalId = issueApproval()
  const a = fixture({approvalId}), b = fixture({approvalId})
  await assert.rejects(a.trial.request({...request, identity: other}))
  const results = await Promise.allSettled([a.trial.request(request), b.trial.request(request)])
  assert.equal(results.filter(x => x.status === 'fulfilled').length, 1)
  assert.equal(a.sent.length + b.sent.length, 1)
  const restarted = fixture({approvalId})
  await assert.rejects(restarted.trial.request(request))
  assert.equal(restarted.sent.length, 0)
})

test('IP-P05: uncertain delivery burns the approval even after restart', async () => {
  const approvalId = issueApproval()
  const first = fixture({approvalId, fetch: async () => { throw new Error('timeout') }})
  await assert.rejects(first.trial.request(request))
  assert.equal(first.sent.length, 1)
  const restarted = fixture({approvalId})
  await assert.rejects(restarted.trial.request(request))
  assert.equal(restarted.sent.length, 0)
})

test('IP-P05: refuse missing, unknown or unavailable grants before any network call', async () => {
  for (const opts of [{approvalId: undefined}, {approvalId: ''}, {approvalDatabase: ':memory:'}]) {
    assert.throws(() => fixture(opts))
  }
  for (const opts of [{approvalId: 'a'.repeat(64)}, {approvalDatabase: join(folder, 'missing.sqlite')}]) {
    const {trial, sent} = fixture(opts)
    await assert.rejects(trial.request(request), {message: 'SMS denemesine izin verilmedi'})
    assert.equal(sent.length, 0)
  }
})

test('IP-P05: wrong server configuration cannot spend the real recipient’s grant', async () => {
  const approvalId = issueApproval()
  for (const [approvedIdentity, approvedPhone] of [
    [other, phone], [{...identity, issuer: identity.issuer + '-other'}, phone],
    [{...identity, subject: identity.subject.toUpperCase()}, phone], [identity, '+12025550125'],
  ]) {
    const {trial, sent} = fixture({approvalId, approvedIdentity, approvedPhone})
    await assert.rejects(trial.request({identity: approvedIdentity, phone: approvedPhone}), {message: 'SMS denemesine izin verilmedi'})
    assert.equal(sent.length, 0)
  }
  const correct = fixture({approvalId})
  await correct.trial.request(request)
  assert.equal(correct.sent.length, 1)
})

test('IP-P05: canonical phone binding, private storage and no plaintext records', async () => {
  const approvalId = issueTwilioApproval({approvalDatabase, approvedIdentity: identity, approvedPhone: '+1 (202) 555-0123'})
  const db = new DatabaseSync(approvalDatabase)
  try {
    for (const row of db.prepare('SELECT * FROM sms_bound_approvals').all()) {
      assert.deepEqual(Object.keys(row), ['binding', 'used'])
      assert.match(row.binding, /^[a-f0-9]{64}$/)
      assert.notEqual(row.binding, approvalId)
    }
  } finally { db.close() }
  const {trial, sent} = fixture({approvalId})
  chmodSync(approvalDatabase, 0o644)
  try {
    await assert.rejects(trial.request(request))
    assert.equal(sent.length, 0)
  } finally { chmodSync(approvalDatabase, 0o600) }
  await trial.request(request)
  assert.equal(sent.length, 1)
})
