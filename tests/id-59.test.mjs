import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'
import {claims} from './provider.mjs'

// Each example gets its own isolated test space: fresh adapter, fresh accounts, fresh client.
function space(accounts) {
  const calls = []
  let issued = 0
  const adapter = {
    init: async () => false,
    login: async options => {
      calls.push(options)
      const choice = adapter.choose(options)
      if (choice === undefined) return
      Object.assign(adapter, claims(choice))
      adapter.authenticated = true
      adapter.token = 'token-' + (++issued)
    },
    choose: () => accounts[0],
  }
  const app = new Idpass(adapter, {returnTo: 'http://localhost:5173/'})
  return {adapter, app, calls}
}

test('ID-59-A iki açık deneme hesabı: seçilen kimlikle devam edilir', async () => {
  const {adapter, app, calls} = space(['deneme-a', 'deneme-b'])
  await app.login()
  assert.equal(app.identity.subject, 'deneme-a')
  const before = app.ticket()

  adapter.choose = options => options.prompt === 'select_account' ? 'deneme-b' : undefined
  const state = await app.switchAccount()

  assert.equal(state.authenticated, true)
  assert.equal(app.identity.subject, 'deneme-b')
  assert.equal(app.identity.issuer, 'http://localhost:8080/realms/idpass-local')
  assert.notEqual(app.ticket(), before)
  assert.deepEqual(calls.at(-1), {redirectUri: 'http://localhost:5173/', prompt: 'select_account'})
  for (const options of calls) assert.ok(!('password' in options) && !('username' in options))
})

test('ID-59-B seçim iptali: eski kimlik yeni seçim sayılmaz', async () => {
  const {adapter, app} = space(['eski-hesap'])
  await app.login()
  const old = app.identity
  const before = app.ticket()

  adapter.choose = () => undefined
  await assert.rejects(app.switchAccount(), {message: 'Hesap seçilmedi'})
  assert.equal(app.identity.subject, old.subject)
  assert.notEqual(app.ticket(), before)

  adapter.login = async () => { throw new Error('access_denied private') }
  await assert.rejects(app.switchAccount(), {message: 'Hesap seçilmedi'})
  assert.equal(app.identity.subject, 'eski-hesap')
  assert.equal(app.state.status, 'authenticated')
})

test('Hesap değiştirme girişten ayrı yönetilir', async () => {
  const {adapter, app} = space(['deneme-a'])
  let release
  adapter.login = options => new Promise(resolve => { release = resolve })
  const switching = app.switchAccount()
  while (!release) await new Promise(resolve => setImmediate(resolve))
  assert.equal(app.state.status, 'switchAccount')
  await assert.rejects(app.login(), {message: 'Başka işlem sürüyor'})
  release()
  await assert.rejects(switching, {message: 'Hesap seçilmedi'})
  assert.equal(app.state.status, 'guest')
})
