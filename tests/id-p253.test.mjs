import assert from 'node:assert/strict'
import test from 'node:test'
import {FreeStart} from '../cloud/free.mjs'
import {freeStartHandler} from '../cloud/free-start.mjs'

const BINDING = 'd89646bc-ecc3-43d3-a822-ed1bea288458'
const URL_BASE = 'https://cloud.idpass.example.test/free/start'
const tick = () => new Promise(resolve => setImmediate(resolve))

// Isolated stand-ins only. No real Keycloak, database or trial environment is used.
function trial() {
  const projects = new Map()
  const calls = []
  const store = {
    // Same contract as SqlProjects: the first insert wins, a repeat reads the saved row.
    async createOnce(row) {
      calls.push(['store', row.project, row.owner])
      const created = !projects.has(row.project)
      if (created) projects.set(row.project, {...row})
      await tick()
      const saved = projects.get(row.project)
      return {created, owner: saved.owner, plan: saved.plan, binding: BINDING}
    },
  }
  const access = {async enableLogin({project}) { calls.push(['login', project]); return {project, enabled: true, required: true} }}
  const sandbox = {async open({project}) { calls.push(['sandbox', project]); return {project, url: `https://${project}.sandbox.example.test/`} }}
  const tokens = new Map([['token-u1', 'u-1'], ['token-u2', 'u-2']])
  const session = {async check(token) { calls.push(['session']); return tokens.has(token) ? {subject: tokens.get(token), application: 'portal'} : null }}
  const handle = freeStartHandler({start: new FreeStart({store, access, sandbox}), session})
  return {handle, projects, calls}
}

function post(body, {token = 'token-u1', headers = {}, url = URL_BASE, method = 'POST'} = {}) {
  const all = {'content-type': 'application/json', ...headers}
  if (token) all.authorization = `Bearer ${token}`
  return new Request(url, {method, headers: all, body: method === 'POST' ? (typeof body === 'string' ? body : JSON.stringify(body)) : undefined})
}

test('ID-P253 A: a signed-in user starts a free project over HTTP, and a repeated request resumes it', async () => {
  const {handle, projects, calls} = trial()

  const first = await handle(post({project: 'demo'}))
  assert.equal(first.status, 201)
  assert.equal(first.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await first.json(), {
    status: 'started',
    project: 'demo',
    plan: 'free',
    login: true,
    secondFactor: true,
    sandbox: {url: 'https://demo.sandbox.example.test/'},
    features: ['login', 'second-factor', 'sandbox'],
    declined: [],
  })
  // The owner is the verified session subject. A header that names another user is ignored.
  assert.deepEqual(projects.get('demo'), {project: 'demo', owner: 'u-1', plan: 'free'})

  const again = await handle(post({project: 'demo'}, {headers: {'x-user-id': 'u-2'}}))
  assert.equal(again.status, 200)
  assert.equal((await again.json()).status, 'resumed')

  // Two identical requests at the same time still leave one project with one owner.
  const both = await Promise.all([handle(post({project: 'twin'})), handle(post({project: 'twin'}))])
  assert.deepEqual(both.map(response => response.status).sort(), [200, 201])
  assert.equal(projects.get('twin').owner, 'u-1')
  assert.equal([...projects.keys()].length, 2)
  assert.ok(calls.every(([step, , owner]) => step !== 'store' || owner === 'u-1'))
})

test('ID-P253 B: no session, a refused session and another owner are rejected and nothing is opened', async () => {
  const {handle, projects, calls} = trial()

  for (const token of [null, 'forged']) {
    const response = await handle(post({project: 'demo'}, {token}))
    assert.equal(response.status, 401)
    assert.deepEqual(await response.json(), {error: 'Giriş gerekli'})
  }
  const basic = await handle(post({project: 'demo'}, {token: null, headers: {authorization: 'Basic dTE6cA=='}}))
  assert.equal(basic.status, 401)
  assert.equal(projects.size, 0)
  assert.ok(calls.every(([step]) => step === 'session'))

  // The body can never name the owner or carry card data.
  const owner = await handle(post({project: 'demo', owner: 'u-2'}))
  assert.equal(owner.status, 400)
  const card = await handle(post({project: 'demo', cardNumber: '4242424242424242'}))
  assert.equal(card.status, 400)
  assert.deepEqual(await card.json(), {error: 'Kart bilgisi alınmaz'})
  assert.equal(projects.size, 0)

  // The first owner keeps the project. Another signed-in user gets a conflict.
  assert.equal((await handle(post({project: 'demo'}))).status, 201)
  calls.length = 0
  const taken = await handle(post({project: 'demo'}, {token: 'token-u2'}))
  assert.equal(taken.status, 409)
  assert.deepEqual(await taken.json(), {error: 'Proje adı kullanımda'})
  assert.deepEqual(calls.map(([step]) => step), ['session', 'store'])
  assert.equal(projects.get('demo').owner, 'u-1')

  // Broken transport input never reaches the project store.
  calls.length = 0
  assert.equal((await handle(post('{', {}))).status, 400)
  assert.equal((await handle(post({project: 'demo'}, {headers: {'content-type': 'text/plain'}}))).status, 415)
  assert.equal((await handle(post('x'.repeat(5000)))).status, 413)
  assert.equal((await handle(post(null, {method: 'GET'}))).status, 405)
  assert.equal((await handle(post({project: 'demo'}, {url: 'https://cloud.idpass.example.test/other'}))).status, 404)
  assert.ok(calls.every(([step]) => step !== 'store'))
})

test('ID-P253: a failing session service or trial step answers 503, never started', async () => {
  const store = {async createOnce(row) { return {created: true, owner: row.owner, plan: 'free', binding: BINDING} }}
  const access = {async enableLogin({project}) { return {project, enabled: true, required: true} }}
  const sandbox = {async open() { throw new Error('down') }}
  const start = new FreeStart({store, access, sandbox})

  const down = freeStartHandler({start, session: {async check() { throw new Error('timeout') }}})
  const noSession = await down(post({project: 'demo'}))
  assert.equal(noSession.status, 503)

  const noTrial = freeStartHandler({start, session: {async check() { return {subject: 'u-1'} }}})
  const failed = await noTrial(post({project: 'demo'}))
  assert.equal(failed.status, 503)
  assert.deepEqual(await failed.json(), {error: 'Deneme ortamı yanıt vermedi'})

  assert.throws(() => freeStartHandler({start: {}, session: {check() {}}}), /Geçersiz başlangıç/)
  assert.throws(() => freeStartHandler({start, session: {}}), /Geçersiz oturum doğrulayıcı/)
})

test('ID-P253 beklenmeyen hata ayrıntıları yanıta girmez', async () => {
  const start = new FreeStart({
    store: {async createOnce() {}},
    access: {async enableLogin() {}},
    sandbox: {async open() {}},
  })
  start.start = async () => { throw {message: 42} }
  const handle = freeStartHandler({start, session: {async check() { return {subject: 'u-1'} }}})
  const response = await handle(post({project: 'demo'}))
  assert.equal(response.status, 503)
  assert.deepEqual(await response.json(), {error: 'Ücretsiz başlangıç şu anda açılamıyor'})
})
