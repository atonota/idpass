import assert from 'node:assert/strict'
import test from 'node:test'
import {FREE_FEATURES, FreeStart, KeycloakProjectAccess, PROJECTS_TABLE_SQL, SqlProjects} from '../cloud/free.mjs'

const BINDING = 'd89646bc-ecc3-43d3-a822-ed1bea288458'
const tick = () => new Promise(resolve => setImmediate(resolve))

function trial({access, sandbox} = {}) {
  const projects = new Map()
  const calls = []
  const store = {
    async createOnce(row) {
      calls.push(['store', row])
      const created = !projects.has(row.project)
      if (created) projects.set(row.project, {...row})
      await tick()
      const saved = projects.get(row.project)
      return {created, owner: saved.owner, plan: saved.plan, binding: BINDING}
    },
  }
  access ??= {
    async enableLogin({project, binding}) {
      assert.equal(binding, BINDING)
      calls.push(['login', project])
      return {project, enabled: true, required: true}
    },
  }
  sandbox ??= {async open({project}) { calls.push(['sandbox', project]); return {project, url: `https://${project}.sandbox.example.test/`} }}
  return {start: new FreeStart({store, access, sandbox}), projects, calls}
}

test('ID-157 A: a new project without card data gets login, a second factor and a trial environment', async () => {
  const {start, projects, calls} = trial()
  const result = await start.start({ownerId: 'u-1', request: {project: 'demo'}})

  assert.deepEqual(result, {
    status: 'started',
    project: 'demo',
    plan: 'free',
    login: true,
    secondFactor: true,
    sandbox: {url: 'https://demo.sandbox.example.test/'},
    features: ['login', 'second-factor', 'sandbox'],
    declined: [],
  })
  assert.deepEqual(projects.get('demo'), {project: 'demo', owner: 'u-1', plan: 'free'})
  assert.deepEqual(calls.map(([step]) => step), ['store', 'login', 'sandbox'])
  assert.deepEqual(FREE_FEATURES, ['login', 'second-factor', 'sandbox'])

  // The same owner may run the start again. It finishes the same free project.
  assert.equal((await start.start({ownerId: 'u-1', request: {project: 'demo'}})).status, 'resumed')
})

test('ID-157 A: card data is never taken, and nothing is created', async () => {
  const {start, calls} = trial()
  await assert.rejects(start.start({ownerId: 'u-1', request: {project: 'demo', cardNumber: '4242424242424242'}}), /Kart bilgisi alınmaz/)
  await assert.rejects(start.start({ownerId: 'u-1', request: {project: 'demo', card: {cvc: '123'}}}), /Kart bilgisi alınmaz/)
  assert.deepEqual(calls, [])
})

test('ID-157 B: a paid feature chosen by the client is not opened without an administrator approval', async () => {
  const {start, projects} = trial()
  const result = await start.start({ownerId: 'u-1', request: {project: 'demo', features: ['sandbox', 'priority-support']}})

  assert.equal(result.plan, 'free')
  assert.deepEqual(result.features, ['login', 'second-factor', 'sandbox'])
  assert.deepEqual(result.declined, ['priority-support'])
  assert.equal(projects.get('demo').plan, 'free')

  const {start: other, calls} = trial()
  await assert.rejects(other.start({ownerId: 'u-1', request: {project: 'demo', plan: 'pro'}}), /Plan istemciden seçilemez/)
  await assert.rejects(other.start({ownerId: 'u-1', request: {project: 'demo', owner: 'u-2'}}), /Beklenmeyen alan/)
  await assert.rejects(other.start({ownerId: 'u-1', request: {project: 'demo', binding: BINDING}}), /Beklenmeyen alan/)
  assert.deepEqual(calls, [])
})

test('ID-157: another owner, broken input and failed steps are rejected, never reported as started', async () => {
  const {start, calls} = trial()
  await start.start({ownerId: 'u-1', request: {project: 'demo'}})
  calls.length = 0
  await assert.rejects(start.start({ownerId: 'u-2', request: {project: 'demo'}}), /Proje adı kullanımda/)
  assert.deepEqual(calls.map(([step]) => step), ['store'])

  await assert.rejects(start.start({ownerId: 'u-1', request: {project: 'A'}}), /Geçersiz proje adı/)
  await assert.rejects(start.start({ownerId: '', request: {project: 'demo'}}), /Geçersiz kullanıcı/)
  await assert.rejects(start.start({ownerId: 'u-1', request: {project: 'demo', features: 'all'}}), /Geçersiz özellik listesi/)

  const noLogin = trial({access: {enableLogin: async () => ({enabled: true})}})
  await assert.rejects(noLogin.start.start({ownerId: 'u-1', request: {project: 'demo'}}), /Giriş açılamadı/)
  const noFactor = trial({access: {enableLogin: async ({project}) => ({project, enabled: true, required: false})}})
  await assert.rejects(noFactor.start.start({ownerId: 'u-1', request: {project: 'demo'}}), /İkinci doğrulama açılamadı/)
  const down = trial({access: {enableLogin: async () => { throw new Error('reset') }}})
  await assert.rejects(down.start.start({ownerId: 'u-1', request: {project: 'demo'}}), /Kimlik sağlayıcı yanıt vermedi/)
  const plain = trial({sandbox: {open: async ({project}) => ({project, url: 'http://demo.example.test/'})}})
  await assert.rejects(plain.start.start({ownerId: 'u-1', request: {project: 'demo'}}), /Deneme ortamı açılamadı/)
})

test('ID-157: the Keycloak adapter creates the realm, requires OTP setup and reads both back', async () => {
  const requests = []
  const realm = {realm: 'idpass-demo', enabled: false, attributes: {idpassProjectBinding: BINDING}}
  const answers = [
    {status: 201},
    {status: 200, body: realm},
    {status: 204},
    {status: 200, body: {alias: 'CONFIGURE_TOTP', providerId: 'CONFIGURE_TOTP', enabled: true, defaultAction: true}},
    {status: 200, body: realm},
    {status: 204},
    {status: 200, body: {...realm, enabled: true}},
  ]
  const fetch = async (url, options) => {
    requests.push([String(url), options.method, options.body ? JSON.parse(options.body) : undefined, options.headers.authorization])
    const answer = answers.shift()
    return {status: answer.status, json: async () => answer.body}
  }
  const access = new KeycloakProjectAccess({baseUrl: 'https://id.example.test', token: async () => 'admin-token', fetch})

  assert.deepEqual(await access.enableLogin({project: 'demo', binding: BINDING}), {project: 'demo', enabled: true, required: true})
  assert.deepEqual(requests.map(([url, method]) => [url, method]), [
    ['https://id.example.test/admin/realms', 'POST'],
    ['https://id.example.test/admin/realms/idpass-demo', 'GET'],
    ['https://id.example.test/admin/realms/idpass-demo/authentication/required-actions/CONFIGURE_TOTP', 'PUT'],
    ['https://id.example.test/admin/realms/idpass-demo/authentication/required-actions/CONFIGURE_TOTP', 'GET'],
    ['https://id.example.test/admin/realms/idpass-demo', 'GET'],
    ['https://id.example.test/admin/realms/idpass-demo', 'PUT'],
    ['https://id.example.test/admin/realms/idpass-demo', 'GET'],
  ])
  assert.deepEqual(requests[0][2], realm)
  assert.deepEqual(requests[5][2], {enabled: true})
  assert.equal(requests[0][3], 'Bearer admin-token')

  assert.throws(() => new KeycloakProjectAccess({baseUrl: 'http://id.example.test', token: async () => 't', fetch}), /Geçersiz kimlik sağlayıcı adresi/)
  const refused = new KeycloakProjectAccess({baseUrl: 'https://id.example.test', token: async () => 't', fetch: async () => ({status: 403, json: async () => ({})})})
  await assert.rejects(refused.enableLogin({project: 'demo', binding: BINDING}), /Giriş açılamadı/)
})

test('ID-157: the SQL store creates the project once and always as free', async () => {
  const rows = new Map()
  const statements = []
  const query = async (text, values) => {
    statements.push([text, values])
    if (text.startsWith('INSERT')) {
      if (rows.has(values[0])) return {rowCount: 0, rows: []}
      rows.set(values[0], {owner: values[1], plan: values[2], realm_binding: values[3]})
      return {rowCount: 1, rows: []}
    }
    return {rowCount: 1, rows: [rows.get(values[0])]}
  }
  const store = new SqlProjects({query})
  const first = await store.createOnce({project: 'demo', owner: 'u-1', plan: 'free'})
  assert.match(first.binding, /^[0-9a-f-]{36}$/)
  assert.deepEqual(first, {created: true, owner: 'u-1', plan: 'free', binding: rows.get('demo').realm_binding})
  assert.deepEqual(await store.createOnce({project: 'demo', owner: 'u-2', plan: 'free'}), {...first, created: false})
  await assert.rejects(store.createOnce({project: 'demo', owner: 'u-1', plan: 'pro'}), /Geçersiz plan/)
  assert.match(statements[0][0], /^INSERT INTO idpass_projects \(project, owner, plan, realm_binding\) VALUES \(\$1, \$2, \$3, \$4\) ON CONFLICT DO NOTHING$/)
  assert.match(PROJECTS_TABLE_SQL, /project text PRIMARY KEY/)
})

test('ID-157: never modify a pre-existing realm with a missing or foreign binding', async () => {
  for (const attributes of [{}, {idpassProjectBinding: '16823b65-d8aa-4dbf-a221-abbd87f4d591'}]) {
    const methods = []
    const fetch = async (_, {method}) => {
      methods.push(method)
      if (method === 'POST') return {status: 409}
      return {status: 200, json: async () => ({realm: 'idpass-demo', enabled: true, attributes})}
    }
    const access = new KeycloakProjectAccess({baseUrl: 'https://id.example.test', token: async () => 't', fetch})
    await assert.rejects(access.enableLogin({project: 'demo', binding: BINDING}), /Giriş açılamadı/)
    assert.deepEqual(methods, ['POST', 'GET'])
  }
})

test('ID-157: OTP failure leaves the bound realm disabled and the same project can resume', async () => {
  let realm
  let otpConfirmed = false
  const fetch = async (url, {method, body}) => {
    if (method === 'POST') {
      if (realm) return {status: 409}
      realm = JSON.parse(body)
      return {status: 201}
    }
    if (url.endsWith('CONFIGURE_TOTP')) {
      if (method === 'PUT') return {status: 204}
      return {status: 200, json: async () => ({alias: 'CONFIGURE_TOTP', providerId: 'CONFIGURE_TOTP', enabled: true, defaultAction: otpConfirmed})}
    }
    if (method === 'PUT') {
      Object.assign(realm, JSON.parse(body))
      return {status: 204}
    }
    return {status: 200, json: async () => realm}
  }
  const access = new KeycloakProjectAccess({baseUrl: 'https://id.example.test', token: async () => 't', fetch})
  const {start, calls} = trial({access})
  const request = {ownerId: 'u-1', request: {project: 'demo'}}
  await assert.rejects(start.start(request), /İkinci doğrulama açılamadı/)
  assert.equal(realm.enabled, false)
  assert.deepEqual(calls.map(([step]) => step), ['store'])
  otpConfirmed = true
  assert.equal((await start.start(request)).status, 'resumed')
  assert.equal(realm.enabled, true)
})
