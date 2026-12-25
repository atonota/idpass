// A small local server for the independent account center.
// It signs the owner in with the account center's own Keycloak client (idpass-account)
// and returns them to their security screen. The flow and the checks live in AccountCenter.
// Another application's return, cookie or token never opens the screen.
// The log line holds only the method, the path and the status. Codes, tokens, cookies and the query are never written.
import {createServer} from 'node:http'
import {fileURLToPath} from 'node:url'
import {ACCOUNT_CLIENT_ID, AccountCenter} from '@atonota/idpass/account/entry'

const DEFAULT_ORIGIN = 'http://localhost:5175'
const KNOWN_PATHS = new Set(['/', '/callback', '/security'])

function originOf(value) {
  let url
  try { url = new URL(value) } catch { return null }
  if (url.username || url.password || url.search || url.hash || url.pathname !== '/') return null
  return url.origin
}

// Reads the settings from environment variables. See README.md.
export function settingsFromEnv(env = process.env) {
  if (!env.IDPASS_ISSUER) throw new TypeError('IDPASS_ISSUER değerini verin')
  const origin = originOf(env.IDPASS_ACCOUNT_ORIGIN || DEFAULT_ORIGIN)
  if (!origin) throw new TypeError('IDPASS_ACCOUNT_ORIGIN yalnız şema, ad ve kapı taşımalı')
  const url = new URL(origin)
  return {
    issuer: env.IDPASS_ISSUER,
    clientId: env.IDPASS_ACCOUNT_CLIENT || ACCOUNT_CLIENT_ID,
    origin,
    port: Number(url.port || (url.protocol === 'https:' ? 443 : 80)),
  }
}

// settings: {issuer, clientId, origin}. The callback is <origin>/callback.
// It must be the only redirect address of the clientId client in Keycloak.
export function createAccountCenterServer({issuer, clientId = ACCOUNT_CLIENT_ID, origin}, {fetch = globalThis.fetch, log = () => {}} = {}) {
  const base = originOf(origin)
  if (!base) throw new TypeError('Geçersiz hesap merkezi adresi')
  const center = new AccountCenter({issuer, clientId, redirectUri: base + '/callback', fetch})

  return createServer(async (incoming, outgoing) => {
    const path = typeof incoming.url === 'string' && incoming.url.startsWith('/') ? incoming.url : null
    const pathname = path && KNOWN_PATHS.has(path.split('?')[0]) ? path.split('?')[0] : '(başka yol)'
    let response
    try {
      if (!path) throw new Error('bad path')
      const controller = new AbortController()
      outgoing.once('close', () => { if (!outgoing.writableFinished) controller.abort() })
      // The address is built from the configured origin, never from the Host header.
      response = await center.respond(new Request(base + path, {
        method: incoming.method,
        headers: Object.entries(incoming.headers).flatMap(([name, value]) => [value].flat().map(item => [name, item])),
        signal: controller.signal,
      }))
    } catch {
      response = new Response('Hesap ekranı açılamadı', {
        status: path ? 500 : 400,
        headers: {'Cache-Control': 'no-store', 'Content-Type': 'text/plain; charset=utf-8'},
      })
    }
    log(`${incoming.method} ${pathname} ${response.status}`)
    const headers = {}
    for (const [name, value] of response.headers) if (name !== 'set-cookie') headers[name] = value
    const cookies = response.headers.getSetCookie()
    if (cookies.length) headers['set-cookie'] = cookies
    outgoing.writeHead(response.status, headers)
    outgoing.end(Buffer.from(await response.arrayBuffer()))
  })
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  let settings
  try {
    settings = settingsFromEnv()
  } catch (error) {
    console.error(error.message)
    process.exit(1)
  }
  const server = createAccountCenterServer(settings, {log: line => console.log(line)})
  server.listen(settings.port, '127.0.0.1', () => console.log(settings.origin + '/'))
}
