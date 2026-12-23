import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'
import {claims} from './provider.mjs'
import {LogoutRelay} from '../logout.mjs'
import {KeycloakAccount} from '../account.mjs'
import {KeycloakConsents} from '../consent.mjs'
import {SmtpMailer} from '../alerts.mjs'
import {EmailChangeNotifier, KeycloakEventSource} from '../notices.mjs'

test('Account calls reject unsafe destinations before sending a token', async () => {
  let requests = 0
  for (const url of ['http://id.example.test', 'https://a:b@id.example.test', 'https://id.example.test/?a', 'https://id.example.test/#x']) {
    const client = {authServerUrl: url, realm: 'r', token: 'test'}
    const opts = {fetch: async () => { requests++ }}
    await assert.rejects(new KeycloakAccount(client, opts).methods())
    await assert.rejects(new KeycloakConsents(client, opts).list())
  }
  assert.equal(requests, 0)
})

test('Remote SMTP requires TLS', () => {
  assert.throws(() => new SmtpMailer({host: 'smtp.example.test', from: 'a@example.test'}))
})

test('Only verified addresses from a consistent session are shared', async () => {
  for (const mismatch of [true, false]) {
    const client = {...claims('user'), authenticated: true, init: async () => true}
    client.tokenParsed.email = 'one@example.test'
    if (mismatch) client.idTokenParsed = {...client.tokenParsed, aud: client.clientId, email: 'other@example.test'}
    const app = new Idpass(client, {returnTo:'http://localhost/', scopes: {email: {required: false}}})
    await app.start()
    client.tokenParsed.email = 'mutated@example.test'
    assert.equal(app.sharedData().email, mismatch ? undefined : 'one@example.test')
  }
})

test('Retry logout only for failed recipients', async () => {
  const issuer = 'https://id.example.test/realms/test'
  const payload = {iss: issuer, events: {'http://schemas.openid.net/event/backchannel-logout': {}},
    aud: ['a','b'], jti: 'notice', sid: 'session'}
  const relay = new LogoutRelay({issuer, verify: async () => ({payload})})
  let a = 0, b = 0
  relay.register('a', () => { if (++a === 1) throw new Error('offline') })
  relay.register('b', async () => { b++ })
  await assert.rejects(relay.receive('test'))
  await Promise.all([relay.receive('test'), relay.receive('test')])
  assert.deepEqual([a,b], [2,1])
})

test('A failed notification never advances the cursor past unsent events', async () => {
  const events = Array.from({length:101}, (_,i) => ({id: String(i), time:i+1, type:'UPDATE_EMAIL',
    userId:'user', realmId:'r', details:{previous_email:'old@example.test', updated_email:'new@example.test'}}))
  const source = new KeycloakEventSource({url:'https://id.example.test', realm:'r', since:0, token:async () => 'test',
    fetch: async url => {
      const start = Number(new URL(url).searchParams.get('first'))
      return {ok:true, json:async () => events.slice(start,start+100)}
    }})
  let attempts = 0
  const notifier = new EmailChangeNotifier({send: async () => { if (++attempts === 1) throw new Error('offline') }})
  await assert.rejects(notifier.drain(source))
  assert.equal(await notifier.drain(source), 101)
})

test('Device and account requests keep credentials on a trusted origin', async () => {
  const {KeycloakUsers, AccountSessions} = await import('../headless.mjs')
  let calls = 0
  const request = async () => { calls++; throw new Error('network') }
  for (const url of ['http://id.example.test', 'https://name@id.example.test', 'https://id.example.test/?q']) {
    const client = {authServerUrl: url, realm: 'r', token: 't'}
    await assert.rejects(new KeycloakUsers(client, request).disable('subject'))
    await assert.rejects(new AccountSessions(client, request).devices())
  }
  assert.equal(calls, 0)
  const client = {authServerUrl: 'https://id.example.test', realm: 'r', token: 't'}
  const seen = []
  const users = new KeycloakUsers(client, async (url, init) => {
    seen.push(init)
    return {ok: true, status: 200, json: async () => ({id: 's', enabled: seen.length === 1, email: 'a@example.test'})}
  })
  await users.disable('s')
  assert.deepEqual(JSON.parse(seen[1].body), {enabled: false})
  for (const init of seen) assert.equal(init.redirect, 'error')
})

test('Switching accounts while reading a user prevents the write', async () => {
  const {KeycloakUsers} = await import('../headless.mjs')
  const client = {authServerUrl: 'https://id.example.test', token: 'first', realm: 'r'}
  const requests = []
  const users = new KeycloakUsers(client, async (_, init) => {
    requests.push(init.method)
    client.token = 'second'
    return {ok: true, status: 200, json: async () => ({id: 's', enabled: true})}
  })
  await assert.rejects(users.disable('s'))
  assert.deepEqual(requests, ['GET'])
})

test('Reject non-string session identifiers before making any request', async () => {
  const {RemoteSessions} = await import('../headless.mjs')
  const {KeycloakDevices} = await import('../devices.mjs')
  const client = {authServerUrl: 'https://id.example.test', realm: 'r', token: 'test'}
  let sent = 0
  const fetch = async () => { sent++; throw new Error('network') }
  const sessions = new RemoteSessions(client, fetch)
  const devices = new KeycloakDevices(client, {fetch})
  for (const id of [[], ['..'], {}, '..', '.', '']) {
    await assert.rejects(async () => sessions.end(id))
    await assert.rejects(async () => devices.endSession(id))
  }
  assert.equal(sent, 0)
})
