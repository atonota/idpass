import {createHash, randomUUID} from 'node:crypto'
import {createServer} from 'node:http'

export const REALM = 'id-p303'

const b64url = value => Buffer.from(JSON.stringify(value)).toString('base64url')

// Plays Keycloak's authorization and token endpoints. Only registered redirect URIs are accepted.
export function startProvider(clients) {
  const codes = new Map()
  const log = []
  const server = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1')
    const base = `/realms/${REALM}/protocol/openid-connect`
    res.setHeader('cache-control', 'no-store')
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type'}).end()
      return
    }
    if (url.pathname === `${base}/auth`) {
      const p = url.searchParams
      const client = clients[p.get('client_id')]
      log.push({kind: 'auth', client: p.get('client_id'), redirectUri: p.get('redirect_uri')})
      if (!client || client.redirectUri !== p.get('redirect_uri') || p.get('response_type') !== 'code' ||
          p.get('code_challenge_method') !== 'S256' || !p.get('code_challenge') || !p.get('state')) {
        res.writeHead(400, {'content-type': 'text/plain'}).end('Invalid parameter: redirect_uri')
        return
      }
      const code = randomUUID()
      codes.set(code, {client: p.get('client_id'), redirectUri: p.get('redirect_uri'), challenge: p.get('code_challenge')})
      res.writeHead(302, {location: `${p.get('redirect_uri')}#state=${encodeURIComponent(p.get('state'))}&code=${code}`}).end()
      return
    }
    if (url.pathname === `${base}/token` && req.method === 'POST') {
      let body = ''
      try {
        for await (const chunk of req) body += chunk
      } catch (error) {
        if (req.destroyed) return
        res.destroy(error)
        return
      }
      const p = new URLSearchParams(body)
      const entry = codes.get(p.get('code'))
      codes.delete(p.get('code'))
      const verifier = p.get('code_verifier') ?? ''
      const ok = entry && entry.client === p.get('client_id') && entry.redirectUri === p.get('redirect_uri') &&
        createHash('sha256').update(verifier).digest('base64url') === entry.challenge
      log.push({kind: 'token', client: p.get('client_id'), ok: Boolean(ok)})
      const headers = {'content-type': 'application/json', 'access-control-allow-origin': '*'}
      if (!ok) {
        res.writeHead(400, headers).end(JSON.stringify({error: 'invalid_grant'}))
        return
      }
      const issuer = `http://127.0.0.1:${server.address().port}/realms/${REALM}`
      const exp = Math.floor(Date.now() / 1000) + 300
      const subject = clients[entry.client].subject
      const access = {iss: issuer, sub: subject, azp: entry.client, exp, email_verified: true}
      const id = {iss: issuer, sub: subject, aud: entry.client, exp}
      res.writeHead(200, headers).end(JSON.stringify({
        access_token: `x.${b64url(access)}.x`, id_token: `x.${b64url(id)}.x`, refresh_token: 'trial-refresh',
      }))
      return
    }
    res.writeHead(404).end()
  })
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => resolve({server, log, port: server.address().port}))
  })
}
