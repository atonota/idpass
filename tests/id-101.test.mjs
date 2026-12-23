import assert from 'node:assert/strict'
import test from 'node:test'
import {Idpass, SESSION_EVENT_VERSIONS, decodeSessionEvent} from '@atonota/idpass'
import {claims} from './provider.mjs'

// Each example gets its own signed-in client, so the two cases never share state.
async function signedIn() {
  const provider = {
    ...claims('user-101'),
    authenticated: false,
    cleared: 0,
    async init() { this.authenticated = true; return true },
    clearToken() { this.cleared++; this.authenticated = false },
  }
  const view = new Idpass(provider, {returnTo: 'https://app.example.test/'})
  assert.equal((await view.start()).status, 'authenticated')
  return {provider, view}
}

test('supported session event versions are declared', () => {
  assert.deepEqual(SESSION_EVENT_VERSIONS, [1, 2])
  assert.ok(Object.isFrozen(SESSION_EVENT_VERSIONS))
  assert.deepEqual(decodeSessionEvent({version: 1, type: 'logout'}), {version: 1, kind: 'ended'})
  assert.deepEqual(decodeSessionEvent({version: 2, type: 'session', state: 'expired'}), {version: 2, kind: 'expired'})
})

test('ID-101-A: current client recognizes a session event from an older version', async () => {
  const {provider, view} = await signedIn()
  const seen = []
  view.subscribe(state => seen.push(state.status))

  assert.equal(view.receive({version: 1, type: 'logout'}), true)
  assert.deepEqual(view.state, {status: 'guest', authenticated: false})
  assert.equal(view.identity, null)
  assert.equal(provider.cleared, 1)
  assert.deepEqual(seen, ['authenticated', 'guest'])
  view.close()

  const other = await signedIn()
  assert.equal(other.view.receive({version: 1, type: 'expired'}), true)
  assert.equal(other.view.state.status, 'expired')
  await assert.rejects(other.view.refresh(), /Yeniden giriş gerekli/)
  other.view.close()
})

test('ID-101-B: unknown version causes no state transition', async () => {
  const {provider, view} = await signedIn()
  const identity = view.identity
  const seen = []
  view.subscribe(state => seen.push(state.status))

  for (const event of [
    {version: 99, type: 'logout'},
    {version: 3, type: 'session', state: 'ended'},
    {version: '1', type: 'logout'},
    {type: 'logout'},
    {version: 1, type: 'unknown'},
    {version: 2, type: 'session', state: 'deleted'},
    null,
    'logout',
  ]) {
    assert.equal(view.receive(event), false)
    assert.equal(decodeSessionEvent(event), null)
  }

  assert.deepEqual(view.state, {status: 'authenticated', authenticated: true})
  assert.equal(view.identity, identity)
  assert.equal(provider.cleared, 0)
  assert.deepEqual(seen, ['authenticated'])
  view.close()
})
