import test, {after} from 'node:test'
import {mkdtempSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import assert from 'node:assert/strict'
import {createTwilioTrial, issueTwilioApproval} from '../sdk/sms/twilio-trial.mjs'

// Isolated fixture data only. The fake fetch never reaches the network.
const identity = {issuer: 'https://auth.example.org/realms/trial', subject: 'p300'}
const phone = '+12025550123'
const from = '+12025550124'
const request = {identity, phone}
const config = {
  approvedPhone: phone, approvedIdentity: identity, from,
  accountSid: 'AC' + 'a'.repeat(32), keySid: 'SK' + 'b'.repeat(32), keySecret: 'mock-secret',
}
const receipt = {account_sid: config.accountSid, sid: 'SM' + 'c'.repeat(32), status: 'queued', to: phone, from}

const folder = mkdtempSync(join(tmpdir(), 'idpass-p300-'))
after(() => rmSync(folder, {recursive: true}))
const approvalDatabase = join(folder, 'trial.sqlite')

function fixture(answer) {
  const sent = [], writes = []
  const trial = createTwilioTrial({
    ...config, approvalDatabase,
    approvalId: issueTwilioApproval({approvalDatabase, approvedIdentity: identity, approvedPhone: phone}),
    directory: {setVerifiedPhone: async (...args) => { writes.push(args) }},
    fetch: async (url, init) => { sent.push({url, init}); return Response.json(answer, {status: 201}) },
  })
  const code = () => sent[0].init.body.get('Body').match(/\b[0-9]{6}\b/)[0]
  return {trial, sent, writes, code}
}

test('ID-P300 IP-P05: the fixed sender confirmed by the provider verifies only the approved number', async () => {
  const {trial, sent, writes, code} = fixture(receipt)
  await trial.request(request)
  assert.equal(sent.length, 1)
  assert.equal(sent[0].init.body.get('From'), from)
  assert.equal((await trial.confirm({...request, phone: '+12025550125', code: code()})).verified, false)
  assert.deepEqual(await trial.confirm({...request, code: code()}), {verified: true})
  assert.deepEqual(writes, [[identity, phone]])
})

test('ID-P300 IP-P05: a provider response with a different sender is rejected without a second send', async () => {
  for (const wrong of ['+12025550125', 'whatsapp:' + from, ' ' + from, null, 12025550124]) {
    const {trial, sent, writes, code} = fixture({...receipt, from: wrong})
    await assert.rejects(trial.request(request), {message: 'Doğrulama kodu gönderilemedi'})
    await assert.rejects(trial.request(request), {message: 'SMS denemesine izin verilmedi'})
    assert.equal(sent.length, 1)
    assert.deepEqual(await trial.confirm({...request, code: code()}), {verified: false})
    assert.deepEqual(writes, [])
  }
})
