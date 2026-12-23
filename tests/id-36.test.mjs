// ID-36: a session closed on one Keycloak node stays closed on the other node.
// CI has no Docker, so two small objects stand in for two Keycloak 26 nodes behind one address.
// They share one cluster session store. Node B can also keep a stale local copy, as a node does
// before the cluster removes the session everywhere. The product path is the real one:
// Idpass in the browser, LogoutRelay on the application server and keycloak-js-like refresh calls.
import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '@atonota/idpass'
import {LogoutRelay} from '@atonota/idpass/logout'

const authServerUrl = 'http://localhost:8080'
const realm = 'idpass-local'
const clientId = 'idpass-local'
const issuer = `${authServerUrl}/realms/${realm}`
const returnTo = 'http://localhost:5173/'
const LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout'

// One store for the whole cluster. Keycloak keeps it in the shared Infinispan caches.
class ClusterStore {
  sessions = new Map()
  #seq = 0
  next(prefix) { return `${prefix}-${++this.#seq}` }
}

class KeycloakNode {
  requests = []
  #stale = new Map()

  constructor(name, store, relay) {
    this.name = name
    this.store = store
    this.relay = relay
  }

  // A stale node still answers from its own copy of a session the cluster already removed.
  keepStaleCopy(sid) { this.#stale.set(sid, {...this.store.sessions.get(sid)}) }

  #tokens(sid, sub) {
    const exp = Math.floor(Date.now() / 1000) + 300
    const refreshToken = this.store.next('rt')
    const session = this.store.sessions.get(sid) ?? this.#stale.get(sid)
    session.refreshTokens.add(refreshToken)
    return {
      token: this.store.next('at'),
      refreshToken,
      tokenParsed: {iss: issuer, sub, azp: clientId, sid, exp, email_verified: true},
      idTokenParsed: {iss: issuer, sub, aud: clientId, azp: clientId, sid, exp},
      refreshTokenParsed: {iss: issuer, sub, azp: clientId, sid, exp},
    }
  }

  signIn(sub) {
    const sid = this.store.next('sid')
    this.store.sessions.set(sid, {sub, refreshTokens: new Set()})
    return this.#tokens(sid, sub)
  }

  refresh(refreshToken, sid) {
    this.requests.push('refresh')
    const session = this.store.sessions.get(sid) ?? this.#stale.get(sid)
    if (!session || !session.refreshTokens.has(refreshToken)) {
      return {status: 400, body: {error: 'invalid_grant', error_description: 'Session not active'}}
    }
    return {status: 200, body: this.#tokens(sid, session.sub)}
  }

  // End-session endpoint. The cluster drops the session, then Keycloak sends the back-channel notice.
  async logout(sid) {
    this.requests.push('logout')
    const session = this.store.sessions.get(sid)
    this.store.sessions.delete(sid)
    this.#stale.delete(sid)
    if (session) {
      await this.relay.receive(JSON.stringify({
        iss: issuer, aud: clientId, sub: session.sub, sid, jti: this.store.next('jti'),
        events: {[LOGOUT_EVENT]: {}},
      }))
    }
  }
}

// The address in front of the cluster. Each request goes to the node chosen for it.
class Balancer {
  constructor(nodes) { this.nodes = nodes; this.target = nodes[0] }
  to(name) { this.target = this.nodes.find(node => node.name === name) }
}

// Behaves like keycloak-js 26 for the calls Idpass makes.
function adapter(balancer, tokens) {
  return {
    authServerUrl, realm, clientId, authenticated: false, logins: [],
    async init() { Object.assign(this, tokens, {authenticated: true}); return true },
    async updateToken() {
      const sid = this.refreshTokenParsed?.sid
      const answer = balancer.target.refresh(this.refreshToken, sid)
      if (answer.status !== 200) {
        // keycloak-js clears tokens on 400 and reports the refresh error before it rejects.
        this.clearToken()
        this.onAuthRefreshError?.()
        throw true
      }
      Object.assign(this, answer.body, {authenticated: true})
      return true
    },
    async logout() { await balancer.target.logout(this.tokenParsed?.sid) },
    async login(options) { this.logins.push(options) },
    clearToken() {
      const had = Boolean(this.token)
      for (const key of ['token', 'refreshToken', 'tokenParsed', 'idTokenParsed', 'refreshTokenParsed']) this[key] = undefined
      this.authenticated = false
      if (had) this.onAuthLogout?.()
    },
  }
}

// Each browser connection of the application gets the relay's events. This stands in for that push.
function trial() {
  const browsers = new Set()
  const relay = new LogoutRelay({
    issuer,
    // The provider library checks signature, issuer and audience. Here the token is plain JSON.
    verify: async (token, options) => {
      const payload = JSON.parse(token)
      if (payload.iss !== options.issuer || !options.audience.includes(payload.aud)) throw new Error('bad token')
      return {payload}
    },
  })
  const delivered = []
  relay.register(clientId, event => {
    delivered.push(event)
    for (const view of browsers) view.receive(event)
  })
  const store = new ClusterStore()
  const nodes = [new KeycloakNode('kc-a', store, relay), new KeycloakNode('kc-b', store, relay)]
  const balancer = new Balancer(nodes)
  const open = async (tokens) => {
    const kc = adapter(balancer, tokens)
    const view = new Idpass(kc, {returnTo})
    assert.equal((await view.start()).status, 'authenticated')
    browsers.add(view)
    return {kc, view}
  }
  return {store, nodes, balancer, delivered, open, close: () => { for (const view of browsers) view.close() }}
}

test('ID-36-A: a session closed on node A is not refreshed on node B and a new login is asked', async () => {
  const cluster = trial()
  const [nodeA, nodeB] = cluster.nodes
  try {
    // Two browser tabs share one Keycloak session. Tab one signs out through node A.
    const tokens = nodeA.signIn('user-36-a')
    const first = await cluster.open(tokens)
    const second = await cluster.open({...tokens})
    const sid = tokens.tokenParsed.sid
    // Node B has not dropped its own copy yet.
    nodeB.keepStaleCopy(sid)

    cluster.balancer.to('kc-a')
    await first.view.logout()
    assert.equal(cluster.store.sessions.has(sid), false)
    assert.deepEqual(cluster.delivered.map(event => event.session), [sid])

    // The next request of the same session reaches node B.
    cluster.balancer.to('kc-b')
    await assert.rejects(second.view.refresh(), /Giriş gerekli/)
    await assert.rejects(second.view.authorize(), /Giriş gerekli/)
    assert.deepEqual(nodeB.requests, [], 'the closed session never reaches node B')
    assert.equal(second.kc.authenticated, false)
    assert.equal(second.kc.refreshToken, undefined)
    assert.equal(second.view.identity, null)
    assert.equal(second.view.state.status, 'guest')
    assert.equal(second.view.state.relogin, true)

    // Only a new Keycloak login continues. Keycloak asks for credentials again.
    await second.view.login()
    assert.equal(second.kc.logins.at(-1).prompt, 'login')

    // Without the notice, node B itself refuses the closed session from the shared store.
    const late = nodeA.signIn('user-36-a')
    const tab = await cluster.open(late)
    cluster.store.sessions.delete(late.tokenParsed.sid)
    await assert.rejects(tab.view.refresh(), /Yeniden giriş gerekli/)
    assert.equal(tab.view.state.status, 'expired')
    assert.equal(tab.view.state.relogin, true)
    assert.equal(tab.kc.authenticated, false)
  } finally {
    cluster.close()
  }
})

test('ID-36-A: a refresh answer that arrives after the logout cannot restore the session', async () => {
  const cluster = trial()
  const [nodeA, nodeB] = cluster.nodes
  try {
    const tokens = nodeA.signIn('user-36-race')
    const tab = await cluster.open(tokens)
    const sid = tokens.tokenParsed.sid
    nodeB.keepStaleCopy(sid)
    cluster.balancer.to('kc-b')

    // Node B answers from its stale copy. The logout notice arrives before that answer.
    const original = tab.kc.updateToken
    let release
    tab.kc.updateToken = async function (...args) {
      await new Promise(resolve => { release = resolve })
      return original.apply(this, args)
    }
    const refreshing = tab.view.refresh()
    await new Promise(resolve => setImmediate(resolve))
    await nodeA.logout(sid)
    release()

    await assert.rejects(refreshing, /Yeniden giriş gerekli/)
    assert.equal(tab.kc.authenticated, false)
    assert.equal(tab.kc.token, undefined)
    assert.equal(tab.view.state.authenticated, false)
    assert.equal(tab.view.state.relogin, true)
  } finally {
    cluster.close()
  }
})

test('ID-36-B: another active session refreshes on the same node and stays open', async () => {
  const cluster = trial()
  const [nodeA, nodeB] = cluster.nodes
  try {
    // Two sessions of the same person and one of another person.
    const closing = await cluster.open(nodeA.signIn('user-36-b'))
    const otherDevice = await cluster.open(nodeB.signIn('user-36-b'))
    const otherPerson = await cluster.open(nodeB.signIn('user-36-c'))
    const states = []
    otherDevice.view.subscribe(state => states.push(state.status))

    cluster.balancer.to('kc-a')
    await closing.view.logout()
    assert.equal(cluster.delivered.length, 1)

    // The notice named only the closed session. The other sessions refresh on node B.
    cluster.balancer.to('kc-b')
    for (const open of [otherDevice, otherPerson]) {
      const before = open.kc.refreshToken
      assert.equal((await open.view.refresh()).status, 'authenticated')
      assert.equal(open.kc.authenticated, true)
      assert.notEqual(open.kc.refreshToken, before)
      assert.equal(open.view.state.authenticated, true)
      assert.notEqual(open.view.identity, null)
    }
    assert.deepEqual(nodeB.requests, ['refresh', 'refresh'])
    assert.ok(states.every(status => status === 'authenticated'), 'the other session never left the signed-in state')

    // A notice for another session, another realm or a malformed one changes nothing.
    const sid = otherDevice.kc.tokenParsed.sid
    for (const event of [
      {type: 'session-ended', issuer, subject: 'user-36-b', session: 'sid-unknown'},
      {type: 'session-ended', issuer: `${authServerUrl}/realms/other`, subject: 'user-36-b', session: sid},
      {type: 'session-ended', issuer, subject: 'user-36-c', session: sid},
      {type: 'session-ended', issuer},
    ]) {
      assert.equal(otherDevice.view.receive(event), false)
    }
    assert.equal(otherDevice.view.state.status, 'authenticated')
    assert.equal((await otherDevice.view.authorize()).status, 'authenticated')
    assert.ok(states.every(status => status === 'authenticated'))
  } finally {
    cluster.close()
  }
})
