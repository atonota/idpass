// Local HTTPS OIDC provider used only by the example verification.
// Creates throwaway TLS certificates and signs RS256 tokens. Used by setup-verify.mjs.

import {execFileSync} from 'node:child_process'
import {createHash, createSign, generateKeyPairSync, randomBytes} from 'node:crypto'
import {readFileSync, writeFileSync} from 'node:fs'
import {createServer} from 'node:https'
import {join} from 'node:path'

export function generateTlsCertificates(dir) {
  const ssl = (...args) => execFileSync('openssl', args, {cwd: dir, stdio: 'ignore'})
  ssl(
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-days',
    '1',
    '-subj',
    '/CN=idpass p312 trial CA',
    '-keyout',
    'ca.key',
    '-out',
    'ca.pem',
  )
  ssl(
    'req',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-subj',
    '/CN=127.0.0.1',
    '-keyout',
    'server.key',
    '-out',
    'server.csr',
  )
  writeFileSync(
    join(dir, 'server.ext'),
    'basicConstraints=critical,CA:FALSE\n' +
      'keyUsage=critical,digitalSignature,keyEncipherment\n' +
      'extendedKeyUsage=serverAuth\n' +
      'subjectAltName=IP:127.0.0.1,DNS:localhost\n',
  )
  ssl(
    'x509',
    '-req',
    '-in',
    'server.csr',
    '-CA',
    'ca.pem',
    '-CAkey',
    'ca.key',
    '-CAcreateserial',
    '-days',
    '1',
    '-extfile',
    'server.ext',
    '-out',
    'server.pem',
  )
  return {
    caPemPath: join(dir, 'ca.pem'),
    key: readFileSync(join(dir, 'server.key')),
    cert: readFileSync(join(dir, 'server.pem')),
  }
}

function signRs256Jwt(payload, privateKey, kid) {
  const headerB64 = Buffer.from(JSON.stringify({alg: 'RS256', typ: 'JWT', kid})).toString('base64url')
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url')
  const signingInput = `${headerB64}.${payloadB64}`
  const signer = createSign('RSA-SHA256')
  signer.update(signingInput)
  signer.end()
  const sigB64 = signer.sign(privateKey).toString('base64url')
  return `${signingInput}.${sigB64}`
}

export async function startTrialOidcServer({cert, key, clientId, redirectUrl}) {
  const realmKey = generateKeyPairSync('rsa', {modulusLength: 2048})
  const foreignKey = generateKeyPairSync('rsa', {modulusLength: 2048})
  const kid = 'idpass-p312-rs256'
  const publicJwk = realmKey.publicKey.export({format: 'jwk'})
  const codes = new Map()
  const state = {
    mode: 'normal',
    authRequests: 0,
    tokenExchanges: 0,
    issuer: '',
  }

  const server = createServer({key, cert}, async (req, res) => {
    const url = new URL(req.url, state.issuer || 'https://127.0.0.1')
    const basePrefix = '/realms/idpass-trial/protocol/openid-connect'
    const sendJson = (status, body) => {
      res.writeHead(status, {'content-type': 'application/json'})
      res.end(JSON.stringify(body))
    }

    if (req.method === 'POST' && url.pathname === '/__control') {
      let raw = ''
      for await (const chunk of req) raw += chunk
      const cmd = JSON.parse(raw || '{}')
      if (cmd.reset) {
        state.authRequests = 0
        state.tokenExchanges = 0
        codes.clear()
      }
      if (typeof cmd.mode === 'string') {
        state.mode = cmd.mode
      }
      return sendJson(200, {
        mode: state.mode,
        authRequests: state.authRequests,
        tokenExchanges: state.tokenExchanges,
      })
    }

    if (req.method === 'GET' && url.pathname === `${basePrefix}/certs`) {
      return sendJson(200, {
        keys: [
          {
            kty: 'RSA',
            kid,
            use: 'sig',
            alg: 'RS256',
            n: publicJwk.n,
            e: publicJwk.e,
          },
        ],
      })
    }

    if (req.method === 'GET' && url.pathname === `${basePrefix}/auth`) {
      state.authRequests++
      const p = url.searchParams
      if (
        p.get('client_id') !== clientId ||
        p.get('redirect_uri') !== redirectUrl ||
        p.get('response_type') !== 'code' ||
        !p.get('scope')?.split(' ').includes('openid') ||
        p.get('code_challenge_method') !== 'S256' ||
        !p.get('code_challenge') ||
        !p.get('state') ||
        !p.get('nonce')
      ) {
        return sendJson(400, {error: 'invalid_request'})
      }
      const code = randomBytes(18).toString('base64url')
      codes.set(code, {
        codeChallenge: p.get('code_challenge'),
        nonce: p.get('nonce'),
      })
      const location = `${redirectUrl}?code=${encodeURIComponent(code)}&state=${encodeURIComponent(p.get('state'))}`
      res.writeHead(302, {location})
      return res.end()
    }

    if (req.method === 'POST' && url.pathname === `${basePrefix}/token`) {
      state.tokenExchanges++
      let raw = ''
      for await (const chunk of req) raw += chunk
      const form = new URLSearchParams(raw)
      const code = form.get('code')
      const entry = codes.get(code)
      codes.delete(code)
      const verifier = form.get('code_verifier') ?? ''
      const computedChallenge = createHash('sha256').update(verifier).digest('base64url')
      if (
        !entry ||
        form.get('grant_type') !== 'authorization_code' ||
        form.get('client_id') !== clientId ||
        form.get('redirect_uri') !== redirectUrl ||
        computedChallenge !== entry.codeChallenge
      ) {
        return sendJson(400, {error: 'invalid_grant'})
      }

      const now = Math.floor(Date.now() / 1000)
      const signingKey = state.mode === 'foreign_signature' ? foreignKey.privateKey : realmKey.privateKey
      const nonce = state.mode === 'foreign_nonce' ? 'baska-girisin-nonce-degeri' : entry.nonce
      const idToken = signRs256Jwt(
        {
          iss: state.issuer,
          aud: clientId,
          azp: clientId,
          sub: 'deneme-flutter-kisi',
          email: 'deneme-flutter@idpass.test',
          email_verified: true,
          name: 'Deneme Flutter',
          nonce,
          iat: now,
          exp: now + 180,
        },
        signingKey,
        kid,
      )
      return sendJson(200, {
        access_token: 'deneme-erisim-belirteci',
        token_type: 'Bearer',
        expires_in: 180,
        id_token: idToken,
      })
    }

    return sendJson(404, {error: 'not_found'})
  })

  await new Promise((done, fail) => {
    server.once('error', fail)
    server.listen(0, '127.0.0.1', done)
  })
  const {port} = server.address()
  state.issuer = `https://127.0.0.1:${port}/realms/idpass-trial`
  return {
    issuer: state.issuer,
    close: () => new Promise(done => server.close(done)),
  }
}
