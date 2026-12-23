import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'

// Each example builds its own provider and client, so the two cases share no state.
function sandbox() {
  const calls = []
  let redirect
  const provider = {
    authenticated: false,
    init() { return Promise.resolve(false) },
    // Like keycloak-js: the browser leaves for Keycloak, so the promise stays open.
    login(options) {
      calls.push(options)
      return new Promise(resolve => { redirect = resolve })
    },
  }
  const app = new Idpass(provider, {returnTo: 'https://app.example/'})
  return {app, provider, calls, finish: () => redirect?.()}
}

test('ID-43-A tek giriş tıklaması bağlı sağlayıcıyı bir kez çağırır', async () => {
  const {app, calls} = sandbox()
  const states = []
  app.subscribe(state => states.push(state.status))
  app.login()
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(calls.length, 1)
  assert.deepEqual(calls[0], {redirectUri: 'https://app.example/'})
  assert.equal('password' in calls[0], false)
  assert.equal(app.state.status, 'login')
  assert.deepEqual(states, ['idle', 'guest', 'login'])
})

test('ID-43-B hızlı çift tıklamada ikinci işlem başlamaz', async () => {
  const {app, calls, finish} = sandbox()
  const first = app.login()
  const second = app.login()
  assert.equal(second, first)
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(calls.length, 1)
  finish()
  await first
  assert.equal(calls.length, 1)
  assert.equal(app.state.status, 'guest')
})
