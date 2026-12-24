// ID-P329 (IP-S06): persistent control-outage settings across server restarts and multi-process races.
// Related work: ID-172, tests/id-p329.test.mjs.
// Local HTTP servers stand in for the Frappe panel API and Keycloak 26 token introspection.
// No real Frappe site, real Keycloak server or customer data is used.
import test from 'node:test'
import assert from 'node:assert/strict'
import {execFile} from 'node:child_process'
import {randomUUID} from 'node:crypto'
import {chmodSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync} from 'node:fs'
import {createServer} from 'node:http'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {promisify} from 'node:util'
import {ControlOutageLogin, HttpControlPanel, KeycloakIntrospection} from '@atonota/idpass/cloud/control-outage'
import {PersistentSettingsStore} from '@atonota/idpass/cloud/control-outage-store'

const execFileAsync = promisify(execFile)
const start = Date.UTC(2026, 11, 24, 18, 0, 0)
const realm = 'idpass-deneme-p329-kalici'
const audience = 'idpass-gateway-p329-kalici'

async function listen(server, port = 0) {
  await new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, '127.0.0.1', () => { server.off('error', reject); resolve() })
  })
  return server.address().port
}

async function shut(server) {
  if (!server?.listening) return
  const closed = new Promise(resolve => server.close(resolve))
  server.closeAllConnections()
  await closed
}

function frappePanel(panelToken) {
  const apps = new Map()
  let calls = 0
  let refused = null
  let server, port
  const make = () => createServer((req, res) => {
    calls++
    res.shouldKeepAlive = false
    if (refused) { res.writeHead(refused).end(); return }
    const match = new URL(req.url, 'http://127.0.0.1').pathname.match(/^\/api\/organizations\/([^/]+)\/applications\/([^/]+)$/)
    if (req.method !== 'GET' || !match || req.headers.authorization !== 'Bearer ' + panelToken) {
      res.writeHead(match ? 401 : 404).end()
      return
    }
    const app = apps.get(decodeURIComponent(match[1]) + '/' + decodeURIComponent(match[2]))
    if (!app) { res.writeHead(404).end(); return }
    res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(app))
  })
  return {
    apps,
    get calls() { return calls },
    set refused(code) { refused = code },
    set(organization, clientId, value) {
      apps.set(organization + '/' + clientId, {organization, clientId, ...value})
    },
    get url() { return `http://127.0.0.1:${port}` },
    async start() { server = make(); port = await listen(server, port) },
    async stop() { await shut(server) },
  }
}

function keycloakServer(clientAuth, clock) {
  const tokens = new Map()
  let calls = 0
  let gate = null
  let onInspect = null
  let server, port
  return {
    get calls() { return calls },
    set gate(promise) { gate = promise },
    set onInspect(fn) { onInspect = fn },
    get url() { return `http://127.0.0.1:${port}` },
    issue(claims) {
      const token = 'at-p329-' + randomUUID()
      tokens.set(token, {
        active: true,
        typ: 'Bearer',
        aud: audience,
        exp: Math.floor(clock.now / 1000) + 600,
        ...claims,
      })
      return token
    },
    async start() {
      server = createServer(async (req, res) => {
        calls++
        res.shouldKeepAlive = false
        let text = ''
        for await (const chunk of req) text += chunk
        onInspect?.()
        if (gate) await gate
        const path = `/realms/${realm}/protocol/openid-connect/token/introspect`
        if (req.method !== 'POST' || req.url !== path) { res.writeHead(404).end(); return }
        if (req.headers.authorization !== clientAuth) { res.writeHead(401).end(); return }
        const claims = tokens.get(new URLSearchParams(text).get('token'))
        const active = Boolean(claims?.active && claims.exp * 1000 > clock.now)
        const body = active ? {iss: `${this.url}/realms/${realm}`, client_id: claims.azp, ...claims} : {active: false}
        res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(body))
      })
      port = await listen(server)
    },
    async stop() { await shut(server) },
  }
}

async function trial(t) {
  const clock = {now: start}
  const dir = mkdtempSync(join(tmpdir(), 'idpass-p329-'))
  chmodSync(dir, 0o700)
  const dbPath = join(dir, 'outage-settings.sqlite')
  const panelToken = 'panel-gizli-' + randomUUID()
  const clientSecret = 'kc-gizli-' + randomUUID()
  const clientAuth = 'Basic ' + Buffer.from('idpass-gateway-p329:' + clientSecret).toString('base64')
  const panel = frappePanel(panelToken)
  const keycloak = keycloakServer(clientAuth, clock)
  const openHandles = []

  await panel.start()
  await keycloak.start()
  t.after(async () => {
    for (const handle of openHandles.splice(0)) handle.close?.()
    await panel.stop()
    await keycloak.stop()
    rmSync(dir, {recursive: true, force: true})
  })

  const startGateway = ({maxAge = 60_000, store, storePath = store ? undefined : dbPath} = {}) => {
    const gateway = new ControlOutageLogin({
      audience,
      store,
      storePath,
      now: () => clock.now,
      maxAge,
      panel: new HttpControlPanel({url: panel.url, token: async () => panelToken}),
      keycloak: new KeycloakIntrospection({url: keycloak.url, realm, clientAuth: async () => clientAuth}),
    })
    openHandles.push(gateway)
    return gateway
  }

  const openStore = (target = dbPath) => {
    const store = new PersistentSettingsStore(target)
    openHandles.push(store)
    return store
  }

  const token = (extra = {}) => keycloak.issue({
    sub: 'deneme-kisi-p329',
    azp: 'muhasebe-p329',
    organization: ['kurum-a-p329'],
    ...extra,
  })

  return {clock, dir, dbPath, panelToken, clientSecret, clientAuth, panel, keycloak, startGateway, openStore, token}
}

test('IP-S06 kalıcı olumlu: kesintide sunucu yeniden açılınca oturum sürer ve mevcut süre uzamaz', async t => {
  const {clock, dbPath, panel, keycloak, startGateway, openStore, token} = await trial(t)
  panel.set('kurum-a-p329', 'muhasebe-p329', {enabled: true, version: 1})

  // 1. First gateway process verifies the setting with the panel (60s maxAge).
  const first = startGateway({maxAge: 60_000})
  const initial = await first.login({
    organization: 'kurum-a-p329',
    clientId: 'muhasebe-p329',
    accessToken: token(),
  })
  assert.deepEqual(initial, {
    ok: true,
    subject: 'deneme-kisi-p329',
    organization: 'kurum-a-p329',
    clientId: 'muhasebe-p329',
    source: 'panel',
  })
  first.close()

  // 2. Both the Frappe panel and the first gateway stop. A new gateway starts with an explicit PersistentSettingsStore and larger maxAge (15m).
  await panel.stop()
  await assert.rejects(fetch(panel.url + '/api/organizations/kurum-a-p329/applications/muhasebe-p329'))

  clock.now = start + 25_000
  const secondStore = openStore(dbPath)
  const second = startGateway({store: secondStore, maxAge: 15 * 60_000})
  const kcBefore = keycloak.calls
  const during1 = await second.login({
    organization: 'kurum-a-p329',
    clientId: 'muhasebe-p329',
    accessToken: token(),
  })
  clock.now = start + 45_000
  const during2 = await second.login({
    organization: 'kurum-a-p329',
    clientId: 'muhasebe-p329',
    accessToken: token(),
  })
  assert.equal(during1.ok, true)
  assert.equal(during1.source, 'cache')
  assert.equal(during2.ok, true)
  assert.equal(during2.source, 'cache')
  assert.equal(keycloak.calls, kcBefore + 2, 'Keycloak yeniden açılış sonrasında da her girişi doğrulamalı')
  second.close()
  secondStore.close()

  // 3. Inspect persisted record: neither cache hits nor restarting with 15m maxAge extended expiresAt.
  const reader = openStore()
  const saved = await reader.get('kurum-a-p329\nmuhasebe-p329')
  assert.deepEqual(saved, {
    removed: false,
    version: 1,
    expiresAt: start + 60_000,
    revision: 1,
  })
  reader.close()

  // 4. Restart once more 1ms before original expiry, then check exact expiry boundary.
  const third = startGateway({maxAge: 15 * 60_000})
  clock.now = start + 60_000 - 1
  assert.equal((await third.login({
    organization: 'kurum-a-p329',
    clientId: 'muhasebe-p329',
    accessToken: token(),
  })).ok, true)

  clock.now = start + 60_000
  const kcAtExpiry = keycloak.calls
  assert.deepEqual(await third.login({
    organization: 'kurum-a-p329',
    clientId: 'muhasebe-p329',
    accessToken: token(),
  }), {ok: false, reason: 'control-unavailable'})
  assert.equal(keycloak.calls, kcAtExpiry, 'Süresi dolan kayıtta Keycloak çağrısı bile yapılmamalı')

  // 5. Panel returns: fresh verification succeeds and advances revision.
  await panel.start()
  const recovered = await third.login({
    organization: 'kurum-a-p329',
    clientId: 'muhasebe-p329',
    accessToken: token(),
  })
  assert.equal(recovered.ok, true)
  assert.equal(recovered.source, 'panel')
  third.close()
})

test('IP-S06 kalıcı red: yeniden açılışta yeni yetki verilmez, kurumlar ayrılır ve kaldırılan izin canlanmaz', async t => {
  const {clock, panel, startGateway, token} = await trial(t)
  panel.set('kurum-a-p329', 'muhasebe-p329', {enabled: true, version: 1})
  panel.set('kurum-a-p329', 'eski-p329', {enabled: true, version: 1})
  panel.set('kurum-b-p329', 'ortak-p329', {enabled: true, version: 1})
  panel.set('kurum-a-p329', 'ortak-p329', {enabled: true, version: 1})

  const first = startGateway({maxAge: 5 * 60_000})
  // Prime kurum-a/muhasebe, kurum-a/ortak, kurum-b/ortak, and remove kurum-a/eski at version 2.
  assert.equal((await first.login({organization: 'kurum-a-p329', clientId: 'muhasebe-p329', accessToken: token()})).ok, true)
  assert.equal((await first.login({
    organization: 'kurum-a-p329',
    clientId: 'ortak-p329',
    accessToken: token({azp: 'ortak-p329'}),
  })).ok, true)
  assert.equal((await first.login({
    organization: 'kurum-b-p329',
    clientId: 'ortak-p329',
    accessToken: token({azp: 'ortak-p329', organization: ['kurum-b-p329']}),
  })).ok, true)

  panel.set('kurum-a-p329', 'eski-p329', {enabled: false, version: 2})
  assert.deepEqual(await first.login({
    organization: 'kurum-a-p329',
    clientId: 'eski-p329',
    accessToken: token({azp: 'eski-p329'}),
  }), {ok: false, reason: 'application-removed'})

  // Remove only kurum-b/ortak before the outage; kurum-a/ortak must stay isolated and active.
  panel.set('kurum-b-p329', 'ortak-p329', {enabled: false, version: 2})
  assert.deepEqual(await first.login({
    organization: 'kurum-b-p329',
    clientId: 'ortak-p329',
    accessToken: token({azp: 'ortak-p329', organization: ['kurum-b-p329']}),
  }), {ok: false, reason: 'application-removed'})

  // Add unverified application and unverified organization right before panel drops.
  panel.set('kurum-a-p329', 'bordro-p329', {enabled: true, version: 1})
  panel.set('kurum-c-p329', 'muhasebe-p329', {enabled: true, version: 1})
  await panel.stop()
  first.close()

  // Restart gateway during the outage.
  clock.now = start + 30_000
  const second = startGateway({maxAge: 5 * 60_000})

  // Unverified application in the same organization gets no implicit grant.
  assert.deepEqual(await second.login({
    organization: 'kurum-a-p329',
    clientId: 'bordro-p329',
    accessToken: token({azp: 'bordro-p329'}),
  }), {ok: false, reason: 'control-unavailable'})

  // Unverified organization with the same clientId cannot borrow kurum-a's persisted grant.
  assert.deepEqual(await second.login({
    organization: 'kurum-c-p329',
    clientId: 'muhasebe-p329',
    accessToken: token({organization: ['kurum-c-p329']}),
  }), {ok: false, reason: 'control-unavailable'})

  // Organization & application mismatches are still denied.
  assert.deepEqual(await second.login({
    organization: 'kurum-a-p329',
    clientId: 'muhasebe-p329',
    accessToken: token({organization: ['kurum-c-p329']}),
  }), {ok: false, reason: 'organization-mismatch'})
  assert.deepEqual(await second.login({
    organization: 'kurum-a-p329',
    clientId: 'muhasebe-p329',
    accessToken: token({azp: 'bordro-p329'}),
  }), {ok: false, reason: 'application-mismatch'})

  // Tenant isolation: kurum-b's removal persists without affecting kurum-a's identical clientId.
  assert.deepEqual(await second.login({
    organization: 'kurum-b-p329',
    clientId: 'ortak-p329',
    accessToken: token({azp: 'ortak-p329', organization: ['kurum-b-p329']}),
  }), {ok: false, reason: 'application-removed'})
  const stillActiveA = await second.login({
    organization: 'kurum-a-p329',
    clientId: 'ortak-p329',
    accessToken: token({azp: 'ortak-p329', realm_access: {roles: ['admin']}}),
  })
  assert.deepEqual(stillActiveA, {
    ok: true,
    subject: 'deneme-kisi-p329',
    organization: 'kurum-a-p329',
    clientId: 'ortak-p329',
    source: 'cache',
  })

  // Removed grant never expires even long after maxAge, and survives a lagging panel answering old version 1.
  clock.now = start + 60 * 60_000
  assert.deepEqual(await second.login({
    organization: 'kurum-a-p329',
    clientId: 'eski-p329',
    accessToken: token({azp: 'eski-p329'}),
  }), {ok: false, reason: 'application-removed'})
  second.close()

  await panel.start()
  panel.set('kurum-a-p329', 'eski-p329', {enabled: true, version: 1})
  const third = startGateway({maxAge: 5 * 60_000})
  assert.deepEqual(await third.login({
    organization: 'kurum-a-p329',
    clientId: 'eski-p329',
    accessToken: token({azp: 'eski-p329'}),
  }), {ok: false, reason: 'application-removed'})
  third.close()
})

test('IP-S06 iki süreç yarışı: iki ayrı Node süreci aynı dosyada yarışırken atomik revizyon ve kaldırma korunur', async t => {
  const {dbPath, panelToken, clientAuth, panel, keycloak, startGateway, openStore, token} = await trial(t)
  const storeModuleUrl = new URL('../cloud/control-outage-store.mjs', import.meta.url).href
  const loginModuleUrl = new URL('../cloud/control-outage.mjs', import.meta.url).href

  // 1. Two separate OS processes open the brand-new file simultaneously and race on initial insert and CAS updates.
  const workerScript = `
    import {PersistentSettingsStore} from ${JSON.stringify(storeModuleUrl)}
    const [dbPath, barrierMs, role] = process.argv.slice(1)
    while (Date.now() < Number(barrierMs)) {}
    const store = new PersistentSettingsStore(dbPath)
    const inserted = await store.compareAndSet('kurum-yaris\\nuygulama', null, {
      removed: false,
      version: 1,
      expiresAt: ${start + 120_000},
    })
    let casWon = false
    for (let i = 0; i < 10 && !casWon; i++) {
      const current = await store.get('kurum-yaris\\nuygulama')
      if (!current) continue
      const next = role === 'remover'
        ? {removed: true, version: 2}
        : {removed: false, version: 1, expiresAt: ${start + 90_000}}
      if (current.removed && role !== 'remover') break
      casWon = await store.compareAndSet('kurum-yaris\\nuygulama', current.revision, next)
    }
    store.close()
    process.stdout.write(JSON.stringify({inserted, casWon}))
  `
  const barrier = String(Date.now() + 80)
  const [procA, procB] = await Promise.all([
    execFileAsync(process.execPath, ['--input-type=module', '-e', workerScript, dbPath, barrier, 'remover']),
    execFileAsync(process.execPath, ['--input-type=module', '-e', workerScript, dbPath, barrier, 'reader']),
  ])
  const outA = JSON.parse(procA.stdout)
  const outB = JSON.parse(procB.stdout)
  assert.equal(Number(outA.inserted) + Number(outB.inserted), 1, 'İlk eklemeyi iki süreçten yalnız biri kazanmalı')
  assert.equal(outA.casWon, true, 'Kaldırma süreci atomik güncellemeyi tamamlamalı')

  const verifier = openStore()
  const afterRace = await verifier.get('kurum-yaris\nuygulama')
  assert.equal(afterRace.removed, true)
  assert.equal(afterRace.version, 2)
  assert.ok(afterRace.revision >= 2)
  verifier.close()

  // 2. End-to-end two-process gateway race: child process signs in while parent process revokes permission on disk.
  panel.set('kurum-a-p329', 'muhasebe-p329', {enabled: true, version: 1})
  const accessToken = token()
  let enteredKeycloak
  const inspectStarted = new Promise(resolve => { enteredKeycloak = resolve })
  let releaseKeycloak
  keycloak.onInspect = () => {
    keycloak.onInspect = null
    enteredKeycloak()
  }
  keycloak.gate = new Promise(resolve => { releaseKeycloak = resolve })

  const childLoginScript = `
    import {ControlOutageLogin, HttpControlPanel, KeycloakIntrospection} from ${JSON.stringify(loginModuleUrl)}
    const [dbPath, panelUrl, pToken, kcUrl, kcRealm, kcAuth, aud, tok] = process.argv.slice(1)
    const login = new ControlOutageLogin({
      audience: aud,
      storePath: dbPath,
      panel: new HttpControlPanel({url: panelUrl, token: async () => pToken}),
      keycloak: new KeycloakIntrospection({url: kcUrl, realm: kcRealm, clientAuth: async () => kcAuth}),
    })
    try {
      const res = await login.login({organization: 'kurum-a-p329', clientId: 'muhasebe-p329', accessToken: tok})
      process.stdout.write(JSON.stringify(res))
    } finally {
      login.close()
    }
  `
  const pendingChild = execFileAsync(process.execPath, [
    '--input-type=module', '-e', childLoginScript,
    dbPath, panel.url, panelToken, keycloak.url, realm, clientAuth, audience, accessToken,
  ])

  await inspectStarted
  // While child process is waiting on Keycloak, a second server records removal (version 2) in the shared SQLite file.
  keycloak.gate = null
  panel.set('kurum-a-p329', 'muhasebe-p329', {enabled: false, version: 2})
  const revoker = startGateway()
  assert.deepEqual(await revoker.login({
    organization: 'kurum-a-p329',
    clientId: 'muhasebe-p329',
    accessToken,
  }), {ok: false, reason: 'application-removed'})
  revoker.close()

  releaseKeycloak()
  const childResult = JSON.parse((await pendingChild).stdout)
  assert.deepEqual(childResult, {ok: false, reason: 'application-removed'})
})

test('IP-S06 güvenlik: kalıcı dosya belirteç veya ham kimlik saklamaz ve güvensiz dosyayı reddeder', async t => {
  const {dir, dbPath, panelToken, clientSecret, panel, startGateway, openStore, token} = await trial(t)
  panel.set('kurum-gizli-p329', 'uygulama-gizli-p329', {enabled: true, version: 1})

  const gateway = startGateway()
  const userToken = token({
    sub: 'kullanici-gizli-p329',
    azp: 'uygulama-gizli-p329',
    organization: ['kurum-gizli-p329'],
  })
  assert.equal((await gateway.login({
    organization: 'kurum-gizli-p329',
    clientId: 'uygulama-gizli-p329',
    accessToken: userToken,
  })).ok, true)

  panel.refused = 403
  assert.deepEqual(await gateway.login({
    organization: 'kurum-gizli-p329',
    clientId: 'reddedilen-p329',
    accessToken: userToken,
  }), {ok: false, reason: 'control-refused'})
  panel.refused = null
  gateway.close()

  // File permissions must be owner-only (0600), and raw bytes on disk must contain no tokens or identifiers.
  assert.equal(statSync(dbPath).mode & 0o077, 0)
  for (const name of readdirSync(dir)) {
    const raw = readFileSync(join(dir, name), 'latin1')
    for (const secret of [
      userToken,
      panelToken,
      clientSecret,
      'at-p329-',
      'panel-gizli-',
      'kc-gizli-',
      'kullanici-gizli-p329',
      'kurum-gizli-p329',
      'uygulama-gizli-p329',
      'reddedilen-p329',
      'Bearer',
      'Basic',
    ]) {
      assert.equal(raw.includes(secret), false, `Diskte gizli veya ham veri bulunmamalı: ${secret}`)
    }
  }

  // Store refuses token/extra fields, invalid entries, invalid keys, and invalid revisions.
  const store = openStore({path: dbPath})
  for (const badValue of [
    null,
    [],
    {removed: false, version: 1, expiresAt: start + 1000, accessToken: userToken},
    {removed: false, version: 1, expiresAt: start + 1000, token: 'gizli'},
    {removed: false, version: 1, expiresAt: start + 1000, sub: 'kullanici'},
    {removed: false, version: 0, expiresAt: start + 1000},
    {removed: false, version: 1, expiresAt: Infinity},
    {removed: true, version: 1, expiresAt: start + 1000},
    {removed: true, refused: true, version: 1},
  ]) {
    await assert.rejects(store.compareAndSet('anahtar', null, badValue), TypeError)
  }
  for (const badKey of ['', 'a\0b', 'x'.repeat(257), null, 42]) {
    await assert.rejects(store.get(badKey), TypeError)
    await assert.rejects(store.compareAndSet(badKey, null, {removed: true, version: 1}), TypeError)
  }
  for (const badRev of [undefined, 0, -1, 1.5, '1']) {
    await assert.rejects(store.compareAndSet('anahtar', badRev, {removed: true, version: 1}), TypeError)
  }
  store.close()
  await assert.rejects(store.get('anahtar'), /kapalı/)

  // Invalid, memory-only, symlinked, or world-readable database paths are refused.
  for (const badPath of ['', '   ', ':memory:', 'file::memory:', 'a\0b', null, {}]) {
    assert.throws(() => new PersistentSettingsStore(badPath), TypeError)
  }
  assert.throws(() => startGateway({store: openStore(), storePath: dbPath}), TypeError)

  const linkPath = join(dir, 'bag.sqlite')
  symlinkSync(dbPath, linkPath)
  assert.throws(() => new PersistentSettingsStore(linkPath), /yalnızca sunucu hesabına/)

  const openFile = join(dir, 'acik.sqlite')
  writeFileSync(openFile, '', {mode: 0o644})
  chmodSync(openFile, 0o644)
  assert.throws(() => new PersistentSettingsStore(openFile), /yalnızca sunucu hesabına/)

  // A closed store under an active gateway fails closed without granting new access.
  const closedStore = new PersistentSettingsStore(dbPath)
  const closedGateway = startGateway({store: closedStore})
  closedStore.close()
  await panel.stop()
  assert.deepEqual(await closedGateway.login({
    organization: 'kurum-gizli-p329',
    clientId: 'uygulama-gizli-p329',
    accessToken: userToken,
  }), {ok: false, reason: 'control-unavailable'})
})
