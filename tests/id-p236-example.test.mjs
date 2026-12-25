import assert from 'node:assert/strict'
import {execFile} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import {fileURLToPath} from 'node:url'
import {promisify} from 'node:util'
import test from 'node:test'
import {exampleApps, pairwiseClients, redacted} from '../examples/pairwise-clients/clients.mjs'

// ID-P236: the example builds Keycloak clients for two independent applications.
// Only made-up hosts and fresh random salts are used. Nothing connects to Keycloak.
const run = promisify(execFile)
const script = fileURLToPath(new URL('../examples/pairwise-clients/clients.mjs', import.meta.url))
const mapper = 'oidc-sha256-pairwise-sub-mapper'
const newSalt = () => randomBytes(32).toString('base64url')
const saltsFor = apps => Object.fromEntries(apps.map(app => [app.clientId, newSalt()]))
const mapperOf = client => client.protocolMappers.filter(item => item.protocolMapper === mapper)

test('id-p236-example.test.mjs#olumlu: iki uygulama ayrı sektör alır, aynı uygulamanın kimliği sabit kalır', () => {
  const salts = saltsFor(exampleApps)
  const [ada, bora] = pairwiseClients(exampleApps, app => salts[app.clientId])
  assert.deepEqual([ada.clientId, bora.clientId], exampleApps.map(app => app.clientId))
  for (const [client, app] of [[ada, exampleApps[0]], [bora, exampleApps[1]]]) {
    assert.equal(mapperOf(client).length, 1)
    assert.equal(mapperOf(client)[0].config.pairwiseSubAlgorithmSalt, salts[app.clientId])
    assert.equal(mapperOf(client)[0].config.sectorIdentifierUri, undefined)
    assert.ok(client.redirectUris.every(uri => new URL(uri).hostname === app.host))
  }
  assert.notEqual(new URL(ada.redirectUris[0]).hostname, new URL(bora.redirectUris[0]).hostname)

  // Building again with the stored salt gives the same client. Applying it to the saved client changes nothing.
  assert.deepEqual(pairwiseClients(exampleApps, app => salts[app.clientId]), [ada, bora])
  assert.deepEqual(pairwiseClients([{...exampleApps[0], existing: ada}], app => salts[app.clientId]), [ada])
})

test('ID-P236 yeni ve kayıtlı uygulamalar ortak kişisel bilgileri istemez', () => {
  const salt = newSalt()
  const [client] = pairwiseClients([exampleApps[0]], () => salt)
  const existing = {...client, defaultClientScopes: ['profile', 'email'], optionalClientScopes: ['address', 'phone'],
    attributes: {'pkce.code.challenge.method': 'S256'}}
  const [updated] = pairwiseClients([{...exampleApps[0], existing}], () => salt)
  for (const entry of [client, updated]) {
    assert.deepEqual(entry.defaultClientScopes, [])
    assert.deepEqual(entry.optionalClientScopes, [])
    assert.equal(entry.attributes['exclude.session.state.from.auth.response'], 'true')
  }
  assert.equal(updated.attributes['pkce.code.challenge.method'], 'S256')
  assert.deepEqual(existing.defaultClientScopes, ['profile', 'email'])
  const custom = {...existing, protocolMappers: [...client.protocolMappers, {protocolMapper: 'oidc-usermodel-property-mapper'}]}
  assert.throws(() => pairwiseClients([{...exampleApps[0], existing: custom}], () => salt), /eşleme/)
})

test('ID-P236 yeni istemci S256 ister ve kayıtlı istemci ayarını korur', () => {
  const salt = newSalt()
  const [client] = pairwiseClients([exampleApps[0]], () => salt)
  assert.equal(client.publicClient, true)
  assert.equal(client.attributes['pkce.code.challenge.method'], 'S256')
  const existing = {...client, publicClient: false, attributes: {custom: 'preserved'}}
  const [saved] = pairwiseClients([{...exampleApps[0], existing}], () => salt)
  assert.equal(saved.publicClient, false)
  assert.equal(saved.attributes.custom, 'preserved')
  assert.equal(saved.attributes['pkce.code.challenge.method'], undefined)
})

test('ID-P236 uygulama özetinde yalnız izin verilen alanlar görünür', () => {
  const [client] = pairwiseClients([exampleApps[0]], newSalt)
  const marker = 'private-test-value'
  const saved = {...client, secret: marker, attributes: {key: marker}, other: marker,
    redirectUris: ['https://ada.example/cb?secret=' + marker],
    protocolMappers: [
      {...mapperOf(client)[0], name: marker, config: {pairwiseSubAlgorithmSalt: marker, secret: marker}},
      {protocolMapper: 'other', config: {value: marker}},
    ]}
  const summary = redacted([saved])
  assert.ok(!JSON.stringify(summary).includes(marker))
  assert.deepEqual(summary, [{clientId: client.clientId, protocolMappers: [
    {protocolMapper: mapper, config: {pairwiseSubAlgorithmSalt: '[gizli]'}},
  ]}])
  assert.equal(saved.secret, marker)
  assert.equal(saved.protocolMappers[0].config.pairwiseSubAlgorithmSalt, marker)
})

test('id-p236-example.test.mjs#olumsuz: ortak sektör, ortak tuz ve tuz değişimi reddedilir', () => {
  const [first, second] = exampleApps
  const salts = saltsFor(exampleApps)
  assert.throws(() => pairwiseClients([first, {...second, host: first.host}], app => salts[app.clientId]), /sektör/)
  assert.throws(() => pairwiseClients([first, {...second, clientId: first.clientId}], () => newSalt()), /uygulama kimliği/)
  const shared = newSalt()
  assert.throws(() => pairwiseClients(exampleApps, () => shared), /tuz/)
  const [saved] = pairwiseClients([first], () => salts[first.clientId])
  assert.throws(() => pairwiseClients([{...first, existing: saved}], () => newSalt()), /değiştirilemez/)
})

test('id-p236-example.test.mjs#cikti: komut tuzu çıktıya yazmaz', async () => {
  const salts = {IDPASS_P236_ADA_SALT: newSalt(), IDPASS_P236_BORA_SALT: newSalt()}
  const {stdout, stderr} = await run(process.execPath, [script], {env: {PATH: process.env.PATH, ...salts}})
  for (const salt of Object.values(salts)) assert.ok(!stdout.includes(salt) && !stderr.includes(salt))
  const clients = JSON.parse(stdout)
  assert.equal(clients.length, 2)
  assert.deepEqual(clients, redacted(pairwiseClients(exampleApps, app => salts[app.saltEnv])))
  assert.ok(clients.every(client => mapperOf(client)[0].config.pairwiseSubAlgorithmSalt === '[gizli]'))

  // Without salts the command stops and prints only the variable names.
  await assert.rejects(run(process.execPath, [script], {env: {PATH: process.env.PATH, IDPASS_P236_ADA_SALT: salts.IDPASS_P236_ADA_SALT}}),
    error => error.code === 1 && error.stdout === '' && error.stderr.includes('IDPASS_P236_BORA_SALT') &&
      !error.stderr.includes(salts.IDPASS_P236_ADA_SALT))
})

// Optional check against a local trial Keycloak. Set IDPASS_P236_KEYCLOAK to a loopback address,
// with IDPASS_P236_ADMIN_USER and IDPASS_P236_ADMIN_PASSWORD for that trial server only.
// Password login is enabled only inside the temporary realm, because a browser is not used here.
const live = process.env.IDPASS_P236_KEYCLOAK
const loopback = live && ['127.0.0.1', 'localhost', '[::1]'].includes(new URL(live).hostname)
test('id-p236-example.test.mjs#canli: örnek istemciler yerel Keycloak’ta ayrı ve sabit kimlik verir',
  {skip: loopback ? false : 'IDPASS_P236_KEYCLOAK yerel deneme adresi verilmedi'}, async () => {
    const base = live.replace(/\/+$/, '')
    const form = values => new URLSearchParams(values)
    const ok = async response => { if (!response.ok) throw new Error(`Keycloak ${response.status}`); return response }
    const {access_token: admin} = await (await ok(await fetch(`${base}/realms/master/protocol/openid-connect/token`, {method: 'POST', redirect: 'error',
      body: form({grant_type: 'password', client_id: 'admin-cli', username: process.env.IDPASS_P236_ADMIN_USER, password: process.env.IDPASS_P236_ADMIN_PASSWORD})}))).json()
    const api = (path, method = 'GET', body) => fetch(`${base}/admin/realms${path}`, {method, redirect: 'error',
      headers: {authorization: `Bearer ${admin}`, 'content-type': 'application/json'}, body: body && JSON.stringify(body)})
    const realm = `p236-ornek-${randomBytes(4).toString('hex')}`
    await ok(await api('', 'POST', {realm, enabled: true}))
    try {
      const password = randomBytes(18).toString('base64url')
      const created = await ok(await api(`/${realm}/users`, 'POST', {username: 'deneme-kisi', email: 'deneme-kisi@deneme.test',
        emailVerified: true, firstName: 'Deneme', lastName: 'Kisi', enabled: true, credentials: [{type: 'password', value: password, temporary: false}]}))
      const userId = created.headers.get('location').split('/').pop()
      const salts = saltsFor(exampleApps), secret = randomBytes(18).toString('base64url')
      for (const client of pairwiseClients(exampleApps, app => salts[app.clientId])) {
        await ok(await api(`/${realm}/clients`, 'POST', {...client, publicClient: false, secret, directAccessGrantsEnabled: true}))
      }
      const login = async clientId => {
        const body = await (await ok(await fetch(`${base}/realms/${realm}/protocol/openid-connect/token`, {method: 'POST', redirect: 'error',
          body: form({grant_type: 'password', client_id: clientId, client_secret: secret, username: 'deneme-kisi', password, scope: 'openid'})}))).json()
        const [access, id] = [body.access_token, body.id_token].map(jwt => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url')))
        const info = await (await ok(await fetch(`${base}/realms/${realm}/protocol/openid-connect/userinfo`, {
          redirect: 'error',
          headers: {authorization: `Bearer ${body.access_token}`},
        }))).json()
        assert.ok(access.sub)
        assert.equal(access.sub, id.sub)
        assert.equal(info.sub, id.sub)
        for (const claims of [id, access, info]) {
          for (const field of ['email', 'name', 'given_name', 'family_name', 'preferred_username', 'phone_number', 'address']) {
            assert.equal(Object.hasOwn(claims, field), false, field)
          }
        }
        return access.sub
      }
      const [ada, bora] = exampleApps.map(app => app.clientId)
      const first = await login(ada), again = await login(ada), other = await login(bora)
      assert.equal(again, first)
      assert.notEqual(other, first)
      assert.ok(![first, other].includes(userId))
    } finally {
      await api(`/${realm}`, 'DELETE')
    }
  })
