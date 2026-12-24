// ID-P248 (IP-B36): a failed candidate release is rolled back to the previous version in an isolated
// trial space, and sign-in works again on the previous version. Data loss blocks release approval.
// Docker is not available in CI, so local HTTP Keycloak 26 stand-ins serve OIDC + PKCE login forms and
// /health/ready. A real Keycloak container rollback is not verified by this test.
import assert from 'node:assert/strict'
import {createHash, randomBytes} from 'node:crypto'
import {createServer} from 'node:http'
import test from 'node:test'
import {ReadyServers} from '@atonota/idpass/servers'
import {HeadlessUpgradeClient, RollingUpgradeTrial, UpgradeNode, imageVersion} from '@atonota/idpass/upgrade'
import {localClient} from '@atonota/idpass/failover'

const CLIENT = localClient()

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

async function openP248Space({
  space,
  initialVersion = '26.8.1',
  versionProfiles = {},
  publicPort,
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
      // Simulates a downgrade that cannot read the shared database written by the candidate.
      if (profileFor(nextVersion).wipesAccounts) users.clear()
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
  })

  return {
    space,
    origin,
    issuer,
    cluster,
    servers,
    appClient,
    requests,
    operations,
    sessions,
    users,
    registerUser,
    close: () => cluster.closeAll(),
  }
}

test('id-p248.test.mjs#bir: başarısız aday sürüm önceki sürüme döner ve giriş yeniden çalışır', async () => {
  const password = 'Geri-Donus-P248-Parola!'
  const space = await openP248Space({
    space: 'id-p248-donus',
    initialVersion: '26.8.1',
    publicPort: 18480,
    versionProfiles: {
      // Candidate answers UP on /health/ready, but its login contract is broken.
      '26.9.0-candidate': {ready: true, tokenAudience: 'broken-client', sessionGroup: 'v26-candidate'},
    },
  })
  try {
    const identity = space.registerUser({subject: 'u-p248-1', username: 'donus@id-p248.example.test', password})
    const credentials = {username: 'donus@id-p248.example.test', password}
    const trial = new RollingUpgradeTrial(space.cluster, {servers: space.servers})

    const upgrade = await trial.run(credentials, {target: 'idpass-keycloak:26.9.0-candidate'})
    assert.equal(upgrade.ok, false)
    assert.equal(upgrade.reason, 'login-incompatible')
    assert.equal(space.cluster.nodes[0].version, '26.9.0-candidate')

    const result = await trial.rollback(credentials, {previous: 'idpass-keycloak:26.8.1'})
    assert.equal(result.ok, true)
    assert.equal(result.reason, undefined)
    assert.equal(result.releaseApproved, true)
    assert.equal(result.dataLoss, false)
    assert.equal(result.toVersion, '26.8.1')
    assert.deepEqual(result.rolledBack, [{name: 'idpass-id-p248-donus-a', from: '26.9.0-candidate', to: '26.8.1'}])
    assert.deepEqual(space.cluster.nodes.map(node => node.version), ['26.8.1', '26.8.1'])
    assert.deepEqual(space.operations.slice(2), [
      {op: 'stop', node: 'idpass-id-p248-donus-a', version: '26.9.0-candidate'},
      {op: 'upgrade', node: 'idpass-id-p248-donus-a', from: '26.9.0-candidate', to: '26.8.1'},
    ])
    assert.equal(result.newLogins.interrupted, false)
    assert.equal(space.servers.isDraining('idpass-id-p248-donus-a'), false)

    // Sign-in works again on the previous version, on both nodes, with the same Keycloak identity.
    const seen = new Set()
    for (const theme of ['light', 'dark']) {
      const after = await space.appClient.signIn(credentials, {theme})
      assert.equal(after.ok, true)
      assert.equal(after.subject, identity.subject)
      seen.add(after.node)
    }
    assert.deepEqual([...seen].sort(), ['idpass-id-p248-donus-a', 'idpass-id-p248-donus-b'])

    const serialized = JSON.stringify(result)
    for (const secret of [password, identity.subject, 'KEYCLOAK_IDENTITY']) {
      assert.equal(serialized.includes(secret), false)
    }
  } finally {
    await space.close()
  }
})

test('id-p248.test.mjs#iki: geri dönüşte hesap kaybolursa yayın onayı verilmez ve diğer sunucuya dokunulmaz', async () => {
  const password = 'Veri-Kaybi-P248-Parola!'
  const space = await openP248Space({
    space: 'id-p248-kayip',
    initialVersion: '26.8.1',
    publicPort: 18485,
    versionProfiles: {
      '26.8.1': {wipesAccounts: true},
    },
  })
  try {
    space.registerUser({subject: 'u-p248-2', username: 'kayip@id-p248.example.test', password})
    const credentials = {username: 'kayip@id-p248.example.test', password}
    const trial = new RollingUpgradeTrial(space.cluster, {servers: space.servers})

    const upgrade = await trial.run(credentials, {target: 'idpass-keycloak:26.9.0'})
    assert.equal(upgrade.ok, true)
    assert.deepEqual(space.cluster.nodes.map(node => node.version), ['26.9.0', '26.9.0'])

    const result = await trial.rollback(credentials, {previous: 'idpass-keycloak:26.8.1'})
    assert.equal(result.ok, false)
    assert.equal(result.reason, 'data-loss')
    assert.equal(result.dataLoss, true)
    assert.equal(result.releaseApproved, false)
    assert.equal(result.failedNode, 'idpass-id-p248-kayip-a')
    assert.deepEqual(result.untouched, ['idpass-id-p248-kayip-b'])
    assert.equal(space.cluster.nodes[1].version, '26.9.0')
    assert.equal(space.servers.isDraining('idpass-id-p248-kayip-a'), true)
    assert.equal(JSON.stringify(result).includes(password), false)

    // A rollback to an image that is not a version string is refused before any server is touched.
    const before = space.operations.length
    await assert.rejects(trial.rollback(credentials, {previous: ''}), TypeError)
    assert.equal(space.operations.length, before)
  } finally {
    await space.close()
  }
})
