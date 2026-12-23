// ID-129: Zero-downtime rolling version upgrade verification across isolated trial spaces.
// Docker is not available in CI, so isolated local HTTP Keycloak 26 stand-ins serve real OIDC + PKCE
// endpoints, HTML login forms and /health/ready endpoints, while a Docker stand-in verifies container orchestration.
import assert from 'node:assert/strict'
import {createHash, randomBytes} from 'node:crypto'
import {readFile} from 'node:fs/promises'
import {createServer} from 'node:http'
import test from 'node:test'
import {Idpass, ThemeCatalog} from '@atonota/idpass'
import {NoReadyServer, ReadyServers} from '@atonota/idpass/servers'
import {
  CompatibilityProbe,
  HeadlessUpgradeClient,
  LocalUpgradeCluster,
  RollingUpgradeTrial,
  UpgradeNode,
  imageVersion,
} from '@atonota/idpass/upgrade'
import {localClient} from '@atonota/idpass/failover'

const REALM_FILE = new URL('../keycloak.json', import.meta.url)
const CLIENT = localClient()

// Application-owned company package and registration rules, strictly separated from Keycloak sign-in.
class CompanyPackagePolicy {
  #registrationAllowed
  #grants = new Map()

  constructor({registrationAllowed = true, grants = []} = {}) {
    this.#registrationAllowed = Boolean(registrationAllowed)
    for (const {issuer, subject, packages} of grants) {
      this.#grants.set(`${issuer}\0${subject}`, new Set(packages))
    }
  }

  get registrationAllowed() { return this.#registrationAllowed }

  allows(identity, requiredPackage) {
    if (!identity || typeof identity.issuer !== 'string' || typeof identity.subject !== 'string') {
      return false
    }
    return this.#grants.get(`${identity.issuer}\0${identity.subject}`)?.has(requiredPackage) === true
  }
}

function encodeJwt(claims) {
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${part({alg: 'RS256', typ: 'JWT'})}.${part(claims)}.sig`
}

function parseCookies(req) {
  return Object.fromEntries(
    (req.headers.cookie ?? '')
      .split(';')
      .map(entry => entry.trim())
      .filter(Boolean)
      .map(entry => {
        const at = entry.indexOf('=')
        return at > 0 ? [entry.slice(0, at), entry.slice(at + 1)] : null
      })
      .filter(Boolean),
  )
}

async function readForm(req) {
  let raw = ''
  for await (const chunk of req) raw += chunk
  return new URLSearchParams(raw)
}

async function captureConsole(run) {
  const lines = []
  const methods = ['log', 'info', 'warn', 'error', 'debug']
  const saved = Object.fromEntries(methods.map(name => [name, console[name]]))
  for (const name of methods) {
    console[name] = (...args) => lines.push(args.map(String).join(' '))
  }
  try {
    return await run(lines)
  } finally {
    for (const name of methods) console[name] = saved[name]
  }
}

// Opens one completely isolated "id-129" trial space with two HTTP Keycloak servers, separate management
// readiness servers, its own session cluster store and its own hashed-password account table.
async function openId129Space({
  space,
  initialVersion = '26.8.1',
  versionProfiles = {},
  publicPort,
  companyPolicy = new CompanyPackagePolicy(),
  requiredPackage = 'kurumsal-erisim',
} = {}) {
  const origin = `http://localhost:${publicPort}`
  const issuer = `${origin}/realms/${CLIENT.realm}`
  const users = new Map()
  const sessions = new Map()
  const flows = new Map()
  const codes = new Map()
  const requests = []
  const operations = []

  const digestPassword = (subject, password) =>
    createHash('sha256').update(`${space}:${CLIENT.realm}:${subject}:${password}`).digest('hex')

  const registerUser = ({subject, username, password}) => {
    const normalized = username.trim().toLowerCase()
    users.set(normalized, {
      subject,
      username: normalized,
      passwordDigest: digestPassword(subject, password),
    })
    return Object.freeze({issuer, subject})
  }

  const profileFor = version => ({
    ready: true,
    discoveryIssuer: issuer,
    loginBroken: false,
    tokenAudience: CLIENT.clientId,
    sessionGroup: 'v26-cluster',
    ...(versionProfiles[version] ?? {}),
  })

  async function startHttpNode(name, version, fixedPorts = {}) {
    const profile = profileFor(version)

    const healthServer = createServer((req, res) => {
      requests.push({node: name, version, port: 'health', method: req.method, path: req.url})
      if (req.url === '/health/ready' && profile.ready) {
        return res.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify({status: 'UP', checks: []}))
      }
      return res.writeHead(503, {'content-type': 'application/json'}).end(JSON.stringify({status: 'DOWN', checks: []}))
    })

    const appServer = createServer(async (req, res) => {
      const url = new URL(req.url, origin)
      const cookies = parseCookies(req)
      requests.push({node: name, version, port: 'app', method: req.method, path: url.pathname})

      const json = (status, body) =>
        res.writeHead(status, {'content-type': 'application/json'}).end(JSON.stringify(body))

      if (url.pathname === `/realms/${CLIENT.realm}/.well-known/openid-configuration`) {
        return json(200, {
          issuer: profile.discoveryIssuer,
          authorization_endpoint: `${profile.discoveryIssuer}/protocol/openid-connect/auth`,
          token_endpoint: `${profile.discoveryIssuer}/protocol/openid-connect/token`,
        })
      }

      const redirectWithCode = (pending, sub, sid) => {
        const code = randomBytes(10).toString('hex')
        codes.set(code, {...pending, sub, sid, issuedByVersion: version})
        res.writeHead(302, {location: `${pending.redirectUri}?state=${encodeURIComponent(pending.state)}&code=${code}`}).end()
      }

      if (url.pathname === `/realms/${CLIENT.realm}/protocol/openid-connect/auth`) {
        if (profile.loginBroken) return res.writeHead(500).end('internal_error')
        const redirectUri = url.searchParams.get('redirect_uri')
        const clientId = url.searchParams.get('client_id')
        if (clientId !== CLIENT.clientId || redirectUri !== CLIENT.redirectUri) {
          return res.writeHead(400).end()
        }
        const pending = {
          redirectUri,
          clientId,
          state: url.searchParams.get('state'),
          nonce: url.searchParams.get('nonce'),
          challenge: url.searchParams.get('code_challenge'),
          scope: url.searchParams.get('scope') ?? 'openid',
        }
        const prompt = url.searchParams.get('prompt')
        const existing = prompt === 'login' ? null : sessions.get(cookies.KEYCLOAK_IDENTITY)
        if (existing && existing.sessionGroup === profile.sessionGroup) {
          return redirectWithCode(pending, existing.sub, existing.sid)
        }
        const flowId = randomBytes(8).toString('hex')
        flows.set(flowId, pending)
        res.writeHead(200, {
          'content-type': 'text/html',
          'set-cookie': `AUTH_SESSION_ID=${flowId}.${name}; Path=/realms/${CLIENT.realm}/; HttpOnly`,
        })
        return res.end(
          `<html><form action="${issuer}/login-actions/authenticate?tab_id=${flowId}" method="post">` +
          '<input name="username"><input type="password" name="password"></form></html>',
        )
      }

      if (url.pathname === `/realms/${CLIENT.realm}/login-actions/authenticate` && req.method === 'POST') {
        const form = await readForm(req)
        const pending = flows.get(url.searchParams.get('tab_id'))
        flows.delete(url.searchParams.get('tab_id'))
        const account = users.get(String(form.get('username') ?? '').trim().toLowerCase())
        if (!pending || !account || account.passwordDigest !== digestPassword(account.subject, String(form.get('password') ?? ''))) {
          return res.writeHead(200, {'content-type': 'text/html'}).end(
            `<html><form action="${issuer}/login-actions/authenticate" method="post"><input type="password" name="password"></form></html>`,
          )
        }
        const identityCookie = randomBytes(16).toString('hex')
        const sid = `sid-${randomBytes(8).toString('hex')}`
        sessions.set(identityCookie, {
          sub: account.subject,
          sid,
          createdOn: name,
          version,
          sessionGroup: profile.sessionGroup,
        })
        res.setHeader('set-cookie', `KEYCLOAK_IDENTITY=${identityCookie}; Path=/realms/${CLIENT.realm}/; HttpOnly`)
        return redirectWithCode(pending, account.subject, sid)
      }

      if (url.pathname === `/realms/${CLIENT.realm}/protocol/openid-connect/token` && req.method === 'POST') {
        const form = await readForm(req)
        const pending = codes.get(form.get('code'))
        codes.delete(form.get('code'))
        const verifier = form.get('code_verifier') ?? ''
        const challenge = createHash('sha256').update(verifier).digest('base64url')
        if (!pending || pending.challenge !== challenge || form.get('client_id') !== CLIENT.clientId) {
          return json(400, {error: 'invalid_grant'})
        }
        const now = Math.floor(Date.now() / 1000)
        const exp = now + 300
        const includeEmail = pending.scope.split(/\s+/).includes('email')
        const baseClaims = {
          iss: profile.discoveryIssuer,
          sub: pending.sub,
          sid: pending.sid,
          iat: now,
          exp,
          ...(includeEmail ? {email_verified: true} : {}),
        }
        return json(200, {
          access_token: encodeJwt({...baseClaims, azp: profile.tokenAudience}),
          id_token: encodeJwt({...baseClaims, aud: profile.tokenAudience, azp: profile.tokenAudience, nonce: pending.nonce}),
          refresh_token: encodeJwt({...baseClaims, typ: 'Refresh', azp: profile.tokenAudience}),
        })
      }

      return res.writeHead(404).end()
    })

    await new Promise(resolve => appServer.listen(fixedPorts.appPort ?? 0, '127.0.0.1', resolve))
    await new Promise(resolve => healthServer.listen(fixedPorts.healthPort ?? 0, '127.0.0.1', resolve))
    const appPort = appServer.address().port
    const healthPort = healthServer.address().port

    const close = async () => {
      await Promise.all([appServer, healthServer].map(srv => new Promise(done => {
        srv.closeAllConnections?.()
        srv.close(() => done())
      })))
    }

    return {
      appPort,
      healthPort,
      close,
      node: new UpgradeNode({
        name,
        url: `http://127.0.0.1:${appPort}`,
        health: `http://127.0.0.1:${healthPort}/health/ready`,
        version,
      }),
    }
  }

  const names = [`idpass-${space}-a`, `idpass-${space}-b`]
  const running = new Map()
  for (const name of names) {
    running.set(name, await startHttpNode(name, initialVersion))
  }

  const cluster = {
    origin,
    get nodes() {
      return Object.freeze(names.map(name => running.get(name).node))
    },
    async stop(name) {
      const entry = running.get(name)
      if (!entry) throw new Error('Bilinmeyen sunucu')
      operations.push({op: 'stop', node: name, version: entry.node.version})
      await entry.close()
    },
    async upgrade(name, target) {
      const entry = running.get(name)
      if (!entry) throw new Error('Bilinmeyen sunucu')
      const nextVersion = target.includes(':') ? imageVersion(target) : target
      operations.push({op: 'upgrade', node: name, from: entry.node.version, to: nextVersion})
      await entry.close().catch(() => {})
      const replaced = await startHttpNode(name, nextVersion, {
        appPort: entry.appPort,
        healthPort: entry.healthPort,
      })
      running.set(name, replaced)
      return replaced.node
    },
    async closeAll() {
      for (const entry of running.values()) await entry.close().catch(() => {})
    },
  }

  const servers = new ReadyServers(cluster.nodes)
  const appClient = new HeadlessUpgradeClient({
    origin,
    ...CLIENT,
    servers,
    nodes: cluster.nodes,
    registration: companyPolicy.registrationAllowed,
    authorizeApp: identity => companyPolicy.allows(identity, requiredPackage),
  })

  return {
    space,
    origin,
    issuer,
    cluster,
    servers,
    appClient,
    companyPolicy,
    requests,
    operations,
    sessions,
    users,
    registerUser,
    close: () => cluster.closeAll(),
  }
}

test('id-129.test.mjs#bir: ID-129-A uyumlu sürümlü iki sunucu örneğinde tek tek geçiş yapılır ve yeni girişler kesilmez', async () => {
  assert.equal('frappe' in globalThis, false)
  const realmBefore = await readFile(REALM_FILE, 'utf8')
  const passwordOnlyInKeycloak = 'Kesintisiz-Gecis-129A-Parola!'

  const spaceA = await openId129Space({
    space: 'id-129-uyumlu',
    initialVersion: '26.8.1',
    publicPort: 18290,
    versionProfiles: {
      '26.8.1': {ready: true, sessionGroup: 'v26-compatible'},
      '26.8.2': {ready: true, sessionGroup: 'v26-compatible'},
    },
    companyPolicy: new CompanyPackagePolicy({
      registrationAllowed: true,
      grants: [{
        issuer: 'http://localhost:18290/realms/idpass-local',
        subject: 'u-id129-uyumlu-1',
        packages: ['kurumsal-erisim'],
      }],
    }),
  })

  try {
    const expectedIdentity = spaceA.registerUser({
      subject: 'u-id129-uyumlu-1',
      username: 'uyumlu@id-129.example.test',
      password: passwordOnlyInKeycloak,
    })

    // Headless UI refuses direct passwords on every visual view.
    const guardAdapter = {
      authServerUrl: spaceA.origin,
      realm: CLIENT.realm,
      clientId: CLIENT.clientId,
      authenticated: false,
      init: async () => false,
      login: async () => { throw new Error('çağrılmamalı') },
      register: async () => {},
    }
    const guardAuth = new Idpass(guardAdapter, {returnTo: CLIENT.redirectUri, servers: spaceA.servers, tabs: false})
    const lightGuardView = guardAuth.view(ThemeCatalog.DEFAULT.get('light'))
    const darkGuardView = guardAuth.view(ThemeCatalog.DEFAULT.get('dark'))
    await assert.rejects(guardAuth.login({password: passwordOnlyInKeycloak}), /Doğrudan parola girişi kapalı/)
    await assert.rejects(lightGuardView.login({password: passwordOnlyInKeycloak}), /Arayüz parola veya kimlik bilgisi almaz/)
    assert.deepEqual(lightGuardView.actions, darkGuardView.actions)
    lightGuardView.close()
    darkGuardView.close()
    guardAuth.close()

    const externalLogins = []
    const snapshotsDuringPhase = []

    await captureConsole(async logs => {
      const trial = new RollingUpgradeTrial(spaceA.cluster, {
        servers: spaceA.servers,
        registration: spaceA.companyPolicy.registrationAllowed,
        authorizeApp: identity => spaceA.companyPolicy.allows(identity, 'kurumsal-erisim'),
        onPhase: async ({phase}) => {
          snapshotsDuringPhase.push({
            phase,
            versions: spaceA.cluster.nodes.map(node => `${node.name}:${node.version}`),
            draining: [...spaceA.servers.draining()],
          })
          // External application clients (both light and dark headless views) also sign in during every phase.
          for (const theme of ['light', 'dark']) {
            const login = await spaceA.appClient.signIn(
              {username: 'uyumlu@id-129.example.test', password: passwordOnlyInKeycloak},
              {theme},
            )
            externalLogins.push({phase, theme, ok: login.ok, node: login.node, authorized: login.authorized})
            assert.equal(login.ok, true, `yeni giriş kesilmemeli (${phase} / ${theme})`)
            assert.equal(login.issuer, expectedIdentity.issuer)
            assert.equal(login.subject, expectedIdentity.subject)
            assert.equal(login.authorized, true)
          }
        },
      })

      const result = await trial.run(
        {username: 'uyumlu@id-129.example.test', password: passwordOnlyInKeycloak},
        {target: 'idpass-keycloak:26.8.2', expectedVersion: '26.8.2'},
      )

      assert.equal(result.ok, true)
      assert.equal(result.fromVersion, '26.8.1')
      assert.equal(result.toVersion, '26.8.2')
      assert.equal(result.secondUpgraded, true)
      assert.deepEqual(result.upgraded, ['idpass-id-129-uyumlu-a', 'idpass-id-129-uyumlu-b'])
      assert.deepEqual(result.untouched, [])
      assert.equal(result.newLogins.interrupted, false)
      assert.equal(result.newLogins.attempted, result.newLogins.succeeded)
      assert.ok(result.newLogins.succeeded >= 7)

      // 1. Only the first instance was updated first while the second remained on 26.8.1.
      assert.deepEqual(spaceA.operations, [
        {op: 'stop', node: 'idpass-id-129-uyumlu-a', version: '26.8.1'},
        {op: 'upgrade', node: 'idpass-id-129-uyumlu-a', from: '26.8.1', to: '26.8.2'},
        {op: 'stop', node: 'idpass-id-129-uyumlu-b', version: '26.8.1'},
        {op: 'upgrade', node: 'idpass-id-129-uyumlu-b', from: '26.8.1', to: '26.8.2'},
      ])
      const beforeFirstProbe = snapshotsDuringPhase.find(item => item.phase === 'before-first-probe')
      assert.deepEqual(beforeFirstProbe.versions, [
        'idpass-id-129-uyumlu-a:26.8.2',
        'idpass-id-129-uyumlu-b:26.8.1',
      ])

      // 2. While node A stopped/upgraded/awaited probe, all live logins went to node B;
      //    while node B stopped/upgraded/awaited probe, all live logins went to upgraded node A.
      const phasesByName = Object.fromEntries(result.newLogins.phases.map(p => [p.phase, p]))
      assert.equal(phasesByName['during-first-stop'].node, 'idpass-id-129-uyumlu-b')
      assert.equal(phasesByName['before-first-probe'].node, 'idpass-id-129-uyumlu-b')
      assert.equal(phasesByName['during-node-2-stop'].node, 'idpass-id-129-uyumlu-a')
      assert.equal(phasesByName['before-node-2-probe'].node, 'idpass-id-129-uyumlu-a')
      assert.deepEqual(
        new Set([phasesByName['after-upgrade-1'].node, phasesByName['after-upgrade-2'].node]),
        new Set(['idpass-id-129-uyumlu-a', 'idpass-id-129-uyumlu-b']),
      )
      assert.ok(externalLogins.every(entry => entry.ok && entry.authorized))
      assert.deepEqual(spaceA.servers.draining(), [])

      // 3. No password, auth code, session cookie, token or user number enters logs or trial report.
      const serialized = JSON.stringify({result, logs})
      for (const secret of [
        passwordOnlyInKeycloak,
        expectedIdentity.subject,
        'KEYCLOAK_IDENTITY',
        'AUTH_SESSION_ID',
        'sid-',
      ]) {
        assert.equal(serialized.includes(secret), false, `gizli veri yazılmamalı: ${secret}`)
      }
    })

    // Reference keycloak.json was never altered.
    assert.equal(await readFile(REALM_FILE, 'utf8'), realmBefore)
  } finally {
    await spaceA.close()
  }
})

test('id-129.test.mjs#iki: ID-129-B uyumsuz ilk örnek durumunda geçiş durur ve diğer sunucu yükseltilmez', async () => {
  const passwordOnlyInKeycloak = 'Uyumsuz-Ilk-Ornek-129B-Parola!'

  // Separate trial space isolated from ID-129-A: different network/space name, ports, stores and accounts.
  const spaceB = await openId129Space({
    space: 'id-129-uyumsuz',
    initialVersion: '26.8.2',
    publicPort: 18295,
    versionProfiles: {
      '26.8.2': {ready: true, sessionGroup: 'v26-compatible'},
      // Incompatible new build: management /health/ready even reports UP,
      // but its token audience / OIDC contract is incompatible with the client.
      '27.0.0-incompatible': {
        ready: true,
        tokenAudience: 'broken-legacy-client',
        sessionGroup: 'v27-incompatible',
      },
    },
    companyPolicy: new CompanyPackagePolicy({
      registrationAllowed: false,
      grants: [{
        issuer: 'http://localhost:18295/realms/idpass-local',
        subject: 'u-id129-uyumsuz-1',
        packages: ['temel-paket'],
      }],
    }),
    requiredPackage: 'ust-paket',
  })

  try {
    // Isolation check: accounts from ID-129-A do not exist in ID-129-B.
    assert.equal(spaceB.users.has('uyumlu@id-129.example.test'), false)

    const expectedIdentity = spaceB.registerUser({
      subject: 'u-id129-uyumsuz-1',
      username: 'uyumsuz@id-129.example.test',
      password: passwordOnlyInKeycloak,
    })

    await captureConsole(async logs => {
      const trial = new RollingUpgradeTrial(spaceB.cluster, {
        servers: spaceB.servers,
        registration: spaceB.companyPolicy.registrationAllowed,
        authorizeApp: identity => spaceB.companyPolicy.allows(identity, 'ust-paket'),
      })

      const result = await trial.run(
        {username: 'uyumsuz@id-129.example.test', password: passwordOnlyInKeycloak},
        {target: 'idpass-keycloak:27.0.0-incompatible'},
      )

      // 1. First instance failed compatibility measurement; rollout stopped immediately.
      assert.equal(result.ok, false)
      assert.equal(result.failedNode, 'idpass-id-129-uyumsuz-a')
      assert.equal(result.reason, 'login-incompatible')
      assert.deepEqual(result.probe, {
        ok: false,
        node: 'idpass-id-129-uyumsuz-a',
        version: '27.0.0-incompatible',
        reason: 'login-incompatible',
      })

      // 2. Expected result: The other server is NOT upgraded.
      assert.equal(result.secondUpgraded, false)
      assert.deepEqual(result.upgraded, ['idpass-id-129-uyumsuz-a'])
      assert.deepEqual(result.untouched, ['idpass-id-129-uyumsuz-b'])
      assert.deepEqual(spaceB.operations, [
        {op: 'stop', node: 'idpass-id-129-uyumsuz-a', version: '26.8.2'},
        {op: 'upgrade', node: 'idpass-id-129-uyumsuz-a', from: '26.8.2', to: '27.0.0-incompatible'},
      ])
      assert.equal(spaceB.cluster.nodes[1].name, 'idpass-id-129-uyumsuz-b')
      assert.equal(spaceB.cluster.nodes[1].version, '26.8.2')
      assert.deepEqual(result.nodes, [
        {name: 'idpass-id-129-uyumsuz-a', version: '27.0.0-incompatible', upgraded: true, compatible: false, serving: false},
        {name: 'idpass-id-129-uyumsuz-b', version: '26.8.2', upgraded: false, compatible: true, serving: true},
      ])

      // 3. Incompatible first server stays drained in ReadyServers even though its /health/ready answers UP,
      //    so live Idpass logins continue uninterrupted on the untouched second server.
      assert.equal(spaceB.servers.isDraining('idpass-id-129-uyumsuz-a'), true)
      assert.equal(spaceB.servers.isDraining('idpass-id-129-uyumsuz-b'), false)
      assert.equal(result.newLogins.interrupted, false)
      for (const theme of ['light', 'dark']) {
        const after = await spaceB.appClient.signIn(
          {username: 'uyumsuz@id-129.example.test', password: passwordOnlyInKeycloak},
          {theme},
        )
        assert.equal(after.ok, true)
        assert.equal(after.node, 'idpass-id-129-uyumsuz-b')
        assert.equal(after.issuer, expectedIdentity.issuer)
        assert.equal(after.subject, expectedIdentity.subject)
        // Login succeeded, while application package authorization was evaluated separately.
        assert.equal(after.authorized, false)
      }

      const serialized = JSON.stringify({result, logs})
      for (const secret of [passwordOnlyInKeycloak, expectedIdentity.subject, 'KEYCLOAK_IDENTITY']) {
        assert.equal(serialized.includes(secret), false)
      }
    })
  } finally {
    await spaceB.close()
  }
})

test('Uygunluk deneme isteği sağlık, OIDC keşif, giriş formu ve sürümler arası oturum uyumsuzluklarının tümünü yakalar', async () => {
  const cases = [
    ['not-ready', {ready: false}],
    ['discovery-incompatible', {ready: true, discoveryIssuer: 'http://localhost:19999/realms/yanlis'}],
    ['login-incompatible', {ready: true, loginBroken: true}],
    ['session-incompatible', {ready: true, sessionGroup: 'incompatible-ispn-cache'}],
  ]

  for (let i = 0; i < cases.length; i++) {
    const [expectedReason, brokenProfile] = cases[i]
    const password = `Deneme-129-Mod-${i}!`
    const space = await openId129Space({
      space: `id-129-mod-${i}`,
      initialVersion: '26.8.1',
      publicPort: 18310 + i,
      versionProfiles: {
        '26.8.1': {ready: true, sessionGroup: 'v26-cluster'},
        '26.9.0-broken': brokenProfile,
      },
    })
    try {
      space.registerUser({
        subject: `u-mod-${i}`,
        username: `mod-${i}@id-129.example.test`,
        password,
      })
      const trial = new RollingUpgradeTrial(space.cluster, {servers: space.servers})
      const result = await trial.run(
        {username: `mod-${i}@id-129.example.test`, password},
        {target: 'idpass-keycloak:26.9.0-broken'},
      )
      assert.equal(result.ok, false)
      assert.equal(result.reason, expectedReason)
      assert.equal(result.secondUpgraded, false)
      assert.deepEqual(result.untouched, [`idpass-id-129-mod-${i}-b`])
      assert.equal(space.cluster.nodes[1].version, '26.8.1')
      assert.equal(
        space.operations.some(entry => entry.node === `idpass-id-129-mod-${i}-b`),
        false,
        `diğer sunucuya dokunulmamalı (${expectedReason})`,
      )
    } finally {
      await space.close()
    }
  }
})

test('ReadyServers geçiş sırasında ayrılan sunucuya trafik vermez ve doğrulama sonrası sıraya geri alır', async () => {
  const healthCalls = []
  const servers = new ReadyServers([
    {name: 'kc-1', url: 'https://kc-1.example.com', health: 'https://kc-1.example.com:9000/health/ready'},
    {name: 'kc-2', url: 'https://kc-2.example.com', health: 'https://kc-2.example.com:9000/health/ready'},
  ], {
    fetch: async url => {
      healthCalls.push(url)
      return new Response(JSON.stringify({status: 'UP'}), {status: 200})
    },
  })

  servers.drain('kc-1')
  assert.equal(servers.isDraining('kc-1'), true)
  assert.equal(servers.isDraining('https://kc-1.example.com'), true)
  assert.deepEqual(servers.draining(), ['https://kc-1.example.com'])
  assert.deepEqual(await servers.ready(), ['https://kc-2.example.com'])
  assert.deepEqual(
    [await servers.pick(), await servers.pick()],
    ['https://kc-2.example.com', 'https://kc-2.example.com'],
  )
  // Drained node did not even need health polling while held out of traffic.
  assert.equal(healthCalls.every(url => url.startsWith('https://kc-2.example.com')), true)

  servers.drain('https://kc-2.example.com')
  await assert.rejects(servers.pick(), NoReadyServer)

  servers.release('kc-1')
  servers.release('kc-2')
  assert.deepEqual(servers.draining(), [])
  assert.deepEqual(
    new Set([await servers.pick(), await servers.pick()]),
    new Set(['https://kc-1.example.com', 'https://kc-2.example.com']),
  )

  assert.throws(() => servers.drain('kc-bilinmeyen'), /Bilinmeyen sunucu/)
  assert.throws(() => new ReadyServers([
    {name: 'ayni', url: 'https://kc-1.example.com', health: 'https://kc-1.example.com/health/ready'},
    {name: 'ayni', url: 'https://kc-2.example.com', health: 'https://kc-2.example.com/health/ready'},
  ], {fetch: async () => {}}), /ayrı olmalıdır/)
})

test('LocalUpgradeCluster yalıtılmış iç ağda çalışır, yalnız tek kabı yeniler ve eşzamanlı geçişi engeller', async () => {
  const calls = []
  const envs = []
  const activeIds = new Set()
  let seq = 0

  const docker = {
    async exec(args, options) {
      calls.push(args)
      if (options?.env) envs.push(options.env)
      if ((args[0] === 'network' && args[1] === 'create') || args[0] === 'create') {
        const id = (++seq).toString(16).padStart(64, '0')
        activeIds.add(id)
        return {stdout: `${id}\n`, stderr: ''}
      }
      if (args[0] === 'rm') activeIds.delete(args[3])
      if (args[0] === 'network' && args[1] === 'rm') activeIds.delete(args[2])
      return {stdout: '', stderr: ''}
    },
  }

  const fetch = async url => {
    if (String(url).endsWith('/health/ready')) {
      return new Response(JSON.stringify({status: 'UP'}), {status: 200})
    }
    return new Response(JSON.stringify({issuer: 'http://localhost:18290/realms/idpass-local'}), {status: 200})
  }

  const clusterA = new LocalUpgradeCluster(docker, {
    space: 'id-129-uyumlu',
    image: 'idpass-keycloak:26.8.1',
    fetch,
    sleep: async () => {},
  })
  const clusterB = new LocalUpgradeCluster(docker, {
    space: 'id-129-uyumsuz',
    image: 'idpass-keycloak:26.8.1',
    ports: [18391, 18392],
    healthPorts: [19391, 19392],
    publicPort: 18390,
    fetch,
    sleep: async () => {},
  })

  // The two trial spaces have completely separate internal networks, databases, nodes and cluster names.
  assert.notEqual(clusterA.network, clusterB.network)
  assert.notEqual(clusterA.database, clusterB.database)
  assert.notEqual(clusterA.clusterName, clusterB.clusterName)
  assert.deepEqual(clusterA.plan()[0], ['network', 'create', '--internal', 'idpass-id-129-uyumlu-net'])
  assert.deepEqual(clusterB.plan()[0], ['network', 'create', '--internal', 'idpass-id-129-uyumsuz-net'])

  for (const args of clusterA.plan().slice(1)) {
    assert.ok(args.includes('--pull=never'))
    assert.equal(args.some(arg => /PASSWORD=/.test(arg)), false, 'sırlar komut satırına yazılmamalı')
  }
  for (const nodeArgs of clusterA.plan().slice(2)) {
    assert.ok(nodeArgs.includes('KC_HEALTH_ENABLED=true'))
    assert.ok(nodeArgs.some(arg => arg.startsWith('127.0.0.1:') && arg.endsWith(':8080')))
    assert.ok(nodeArgs.some(arg => arg.startsWith('127.0.0.1:') && arg.endsWith(':9000')))
  }

  await clusterA.start()
  // network(1), db(2), node-a(3), node-b(4)
  assert.equal(activeIds.size, 4)

  await clusterA.stop('idpass-id-129-uyumlu-a')
  const upgradedNode = await clusterA.upgrade('idpass-id-129-uyumlu-a', 'idpass-keycloak:26.8.2')
  assert.equal(upgradedNode.version, '26.8.2')
  assert.equal(clusterA.nodes[0].version, '26.8.2')
  assert.equal(clusterA.nodes[1].version, '26.8.1', 'ikinci sunucu bu adımda değişmemeli')
  // Old node-a container (00..03) was removed and replaced by new container (00..05); db & node-b untouched.
  assert.equal(activeIds.has('3'.padStart(64, '0')), false)
  assert.equal(activeIds.has('4'.padStart(64, '0')), true)
  assert.equal(activeIds.has('5'.padStart(64, '0')), true)

  await clusterA.remove()
  assert.equal(activeIds.size, 0)

  assert.throws(() => new LocalUpgradeCluster(docker, {network: 'bridge'}), /kendi ağını/)
  assert.throws(() => imageVersion('--privileged'), /Geçersiz imaj/)
  await assert.rejects(clusterA.stop('bilinmeyen'), /Bilinmeyen sunucu/)
  await assert.rejects(clusterA.upgrade('bilinmeyen', 'idpass-keycloak:26.8.2'), /Bilinmeyen sunucu/)

  // Concurrent upgrade attempts on the same cluster are rejected safely.
  let releaseGate
  const gate = new Promise(resolve => { releaseGate = resolve })
  const nodes = [
    new UpgradeNode({name: 'n-a', url: 'http://127.0.0.1:18401', health: 'http://127.0.0.1:19401/health/ready', version: '26.8.1'}),
    new UpgradeNode({name: 'n-b', url: 'http://127.0.0.1:18402', health: 'http://127.0.0.1:19402/health/ready', version: '26.8.1'}),
  ]
  const busyCluster = {
    origin: 'http://localhost:18400',
    nodes,
    stop: async () => {},
    upgrade: async () => nodes[0],
  }
  const slowServers = new ReadyServers(nodes, {
    fetch: async () => {
      await gate
      return new Response(JSON.stringify({status: 'DOWN'}), {status: 503})
    },
  })
  const busyTrial = new RollingUpgradeTrial(busyCluster, {
    servers: slowServers,
    probe: new CompatibilityProbe({origin: 'http://localhost:18400', ...CLIENT, fetch}),
  })
  const firstRun = busyTrial.run({username: 'a', password: 'b'}, {target: 'idpass-keycloak:26.8.2'})
  const secondRun = busyTrial.run({username: 'a', password: 'b'}, {target: 'idpass-keycloak:26.8.2'})
  assert.deepEqual(await secondRun, {ok: false, reason: 'upgrade-busy'})
  releaseGate()
  assert.equal((await firstRun).reason, 'cluster-not-ready')

  // If upgrading the first node throws at container startup, rollout stops safely without touching the second node.
  const crashSpace = await openId129Space({
    space: 'id-129-crash',
    initialVersion: '26.8.1',
    publicPort: 18410,
  })
  try {
    crashSpace.registerUser({
      subject: 'u-crash-1',
      username: 'crash@id-129.example.test',
      password: 'Crash-First-Node-129!',
    })
    const failingCluster = {
      origin: crashSpace.origin,
      get nodes() { return crashSpace.cluster.nodes },
      stop: name => crashSpace.cluster.stop(name),
      upgrade: async name => {
        crashSpace.operations.push({op: 'upgrade-error', node: name})
        throw new Error('container exited 1')
      },
    }
    const crashResult = await new RollingUpgradeTrial(failingCluster, {servers: crashSpace.servers}).run(
      {username: 'crash@id-129.example.test', password: 'Crash-First-Node-129!'},
      {target: 'idpass-keycloak:27.0.0-broken'},
    )
    assert.equal(crashResult.ok, false)
    assert.equal(crashResult.reason, 'upgrade-failed')
    assert.equal(crashResult.secondUpgraded, false)
    assert.deepEqual(crashResult.untouched, ['idpass-id-129-crash-b'])
    assert.equal(crashResult.newLogins.interrupted, false)
    assert.equal(crashSpace.operations.some(item => item.node === 'idpass-id-129-crash-b'), false)
  } finally {
    await crashSpace.close()
  }
})
