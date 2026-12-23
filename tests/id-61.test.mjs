import {claims} from './provider.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass, ProtectedPage} from '../headless.mjs'

const returnTo = 'http://localhost:5173/'
const providers = ['microsoft']
const organizations = {microsoft: ['kurum-a', 'kurum-b']}

// Each example gets its own channel prefix, so the two examples never hear each other.
let area = 0
function sandbox() {
  const prefix = 'id-61-' + (++area) + ':'
  const opened = []
  const sent = []
  const tabs = name => {
    const channel = new BroadcastChannel(prefix + name)
    const post = channel.postMessage.bind(channel)
    channel.postMessage = message => { sent.push(message); post(message) }
    opened.push(channel)
    return channel
  }
  return {tabs, sent, opened}
}

// In-memory Keycloak adapter. The person signed in through the organization's own provider.
function tab(sub, organization, tabs) {
  const adapter = {
    authenticated: false,
    async init() {
      const base = claims(sub)
      Object.assign(base.tokenParsed, {identity_provider: 'microsoft', idp_tenant: organization})
      Object.assign(adapter, base, {token: 'token-' + sub, authenticated: true})
      return true
    },
    async updateToken() { return true },
    login() {},
    logout() {},
    clearToken() {
      const was = adapter.authenticated
      adapter.token = undefined
      adapter.authenticated = false
      if (was) adapter.onAuthLogout?.()
    },
  }
  const auth = new Idpass(adapter, {returnTo, tabs, providers, organizations})
  const page = new ProtectedPage(auth, async () => 'Özet ' + organization)
  const seen = []
  auth.subscribe(state => seen.push(state.status))
  return {adapter, auth, page, seen}
}

const delivered = () => new Promise(resolve => setTimeout(resolve, 30))

test('ID-61-A Aynı cihazda iki kurum: her alıcı kendi olayını görür', async t => {
  const {tabs, sent} = sandbox()
  const a1 = tab('user-a', 'kurum-a', tabs)
  const a2 = tab('user-a', 'kurum-a', tabs)
  const b1 = tab('user-b', 'kurum-b', tabs)
  const b2 = tab('user-b', 'kurum-b', tabs)
  t.after(() => { for (const item of [a1, a2, b1, b2]) item.auth.close() })
  for (const item of [a1, a2, b1, b2]) await item.page.open()

  await a1.auth.logout()
  await delivered()
  // Kurum A's other tab hears its own sign-out.
  assert.equal(a2.auth.state.status, 'guest')
  assert.equal(a2.adapter.authenticated, false)
  assert.equal(a2.page.content, null)
  // Kurum B on the same device keeps its session.
  for (const item of [b1, b2]) {
    assert.equal(item.auth.state.status, 'authenticated')
    assert.equal(item.adapter.authenticated, true)
    assert.equal(item.page.content, 'Özet kurum-b')
    assert.ok(!item.seen.includes('guest'))
  }

  await b1.auth.logout()
  await delivered()
  assert.equal(b2.auth.state.status, 'guest')
  assert.equal(b2.adapter.authenticated, false)

  // The event carries only the state and the organization. No token or subject leaves the tab.
  assert.deepEqual(sent, [
    {type: 'idpass:state', status: 'guest', organization: 'kurum-a'},
    {type: 'idpass:state', status: 'guest', organization: 'kurum-b'},
  ])
  assert.doesNotMatch(JSON.stringify(sent), /token|user-a|user-b|localhost/)
})

test('ID-61-B Farklı kuruma ait bildirim: başka kurumun durumu değişmez', async t => {
  const {tabs, opened} = sandbox()
  const a = tab('user-a', 'kurum-a', tabs)
  assert.equal(await a.page.open(), 'Özet kurum-a')
  const intruder = new BroadcastChannel(opened[0].name)
  t.after(() => { a.auth.close(); intruder.close() })
  for (const message of [
    {type: 'idpass:state', status: 'guest', organization: 'kurum-b'},
    {type: 'idpass:state', status: 'guest', organization: 'kurum-c'},
    // An event without an organization belongs to no organization. It does not reach kurum A.
    {type: 'idpass:state', status: 'guest'},
    {type: 'idpass:state', status: 'guest', organization: ''},
    {type: 'idpass:state', status: 'guest', organization: ['kurum-a']},
    {type: 'idpass:state', status: 'guest', organization: 'kurum-a', token: 'x'},
  ]) intruder.postMessage(message)
  await delivered()

  assert.equal(a.auth.state.status, 'authenticated')
  assert.equal(a.adapter.authenticated, true)
  assert.equal(a.page.content, 'Özet kurum-a')
  assert.deepEqual(a.seen.filter(status => status === 'guest'), [])

  // The organization's own event still ends the session.
  intruder.postMessage({type: 'idpass:state', status: 'guest', organization: 'kurum-a'})
  await delivered()
  assert.equal(a.auth.state.status, 'guest')
  assert.equal(a.adapter.authenticated, false)
})
