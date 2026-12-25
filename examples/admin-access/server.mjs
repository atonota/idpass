// Local HTTP server for the admin second-factor example.
// Uses KeycloakAdmin, IdentityConfigManager and identityConfigHandler so privileged reads and writes
// trust only Keycloak's live session, realm roles and verified second-factor proof (pwd + otp).
import {createServer} from 'node:http'
import {readFile} from 'node:fs/promises'
import {fileURLToPath} from 'node:url'
import {join} from 'node:path'
import {IdentityConfigManager, MemoryConfigChangeLog, identityConfigHandler} from '@atonota/idpass'
import {KeycloakAdmin} from '@atonota/idpass/alerts'

export const ADMIN_CONFIG_BASE = '/admin/identity-config'

const here = fileURLToPath(new URL('.', import.meta.url))
const packageRoot = fileURLToPath(new URL('../..', import.meta.url))
const MAX_BODY_BYTES = 65_536
const pages = new Set(['/', '/admin'])
const files = new Map([['/main.mjs', 'main.mjs'], ['/page.mjs', 'page.mjs']])
const types = {
  '.html': 'text/html; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
}
const BASE_HEADERS = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
}

function resolveStatic(pathname, root) {
  if (pages.has(pathname)) return join(root, 'index.html')
  if (files.has(pathname)) return join(root, files.get(pathname))
  const idpassModule = /^\/idpass\/([a-z0-9-]+\.mjs)$/.exec(pathname)
  if (idpassModule) return join(packageRoot, idpassModule[1])
  if (/^\/node_modules\/keycloak-js\/lib\/[a-zA-Z0-9_-]+\.js$/.test(pathname)) {
    return join(packageRoot, pathname.slice(1))
  }
  return null
}

function publicPage(template, settings) {
  return template.toString().replace(/{{(url|realm|clientId)}}/g, (_, key) =>
    String(settings[key]).replaceAll('&', '&amp;').replaceAll('"', '&quot;').replaceAll('<', '&lt;').replaceAll('>', '&gt;'))
}

function readBody(incoming) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let total = 0
    incoming.on('data', chunk => {
      total += chunk.length
      if (total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('İstek gövdesi çok büyük'), {code: 'PAYLOAD_TOO_LARGE'}))
        incoming.resume()
        return
      }
      chunks.push(chunk)
    })
    incoming.on('end', () => resolve(Buffer.concat(chunks)))
    incoming.on('error', reject)
  })
}

// Builds the Web standard handler backed by IdentityConfigManager + KeycloakAdmin.
// Client headers, cookies, query parameters and body fields cannot supply roles or second-factor proof.
export function createAdminAccessHandler({
  url,
  realm,
  serviceToken,
  fetch = globalThis.fetch,
  store = new MemoryConfigChangeLog(),
  timeZone = 'Europe/Istanbul',
} = {}) {
  const keycloak = new KeycloakAdmin({url, realm, token: serviceToken, fetch})
  const manager = new IdentityConfigManager({keycloak, store, timeZone})
  return identityConfigHandler(manager, {base: ADMIN_CONFIG_BASE})
}

export function createAdminAccessServer({
  url,
  realm,
  serviceToken,
  fetch = globalThis.fetch,
  store,
  timeZone,
  clientId = 'idpass-local',
  root = here,
  readStatic = readFile,
} = {}) {
  const handleConfig = createAdminAccessHandler({url, realm, serviceToken, fetch, store, timeZone})
  const server = createServer(async (incoming, outgoing) => {
    const port = server.address()?.port ?? 5173
    const targetUrl = new URL(incoming.url, `http://127.0.0.1:${port}`)
    const {pathname} = targetUrl

    if (pathname === ADMIN_CONFIG_BASE || pathname.startsWith(ADMIN_CONFIG_BASE + '/')) {
      let body
      if (incoming.method !== 'GET' && incoming.method !== 'HEAD') {
        try {
          body = await readBody(incoming)
        } catch (error) {
          const status = error?.code === 'PAYLOAD_TOO_LARGE' ? 413 : 400
          outgoing.writeHead(status, {...BASE_HEADERS, 'content-type': 'application/json; charset=utf-8'})
          outgoing.end(JSON.stringify({error: status === 413 ? 'İstek gövdesi çok büyük' : 'Geçersiz istek'}))
          return
        }
      }
      const headers = new Headers()
      for (const [name, value] of Object.entries(incoming.headers)) {
        for (const item of [value].flat()) {
          if (item !== undefined) headers.append(name, item)
        }
      }
      const answer = await handleConfig(new Request(targetUrl.href, {
        method: incoming.method,
        headers,
        body,
      }))
      outgoing.writeHead(answer.status, {...BASE_HEADERS, ...Object.fromEntries(answer.headers)})
      outgoing.end(Buffer.from(await answer.arrayBuffer()))
      return
    }

    const file = incoming.method === 'GET' ? resolveStatic(pathname, root) : null
    try {
      if (!file) throw new Error('not found')
      const source = await readStatic(file)
      const content = pages.has(pathname) ? publicPage(source, {url, realm, clientId}) : source
      outgoing.writeHead(200, {
        ...BASE_HEADERS,
        'content-type': types[file.slice(file.lastIndexOf('.'))],
      })
      outgoing.end(content)
    } catch {
      outgoing.writeHead(404, {...BASE_HEADERS, 'content-type': 'text/plain; charset=utf-8'})
      outgoing.end('Bulunamadı')
    }
  })
  return server
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const {
    IDPASS_URL: baseUrl,
    IDPASS_REALM: realm,
    IDPASS_PUBLIC_CLIENT: clientId,
    IDPASS_ADMIN_CLIENT: client,
    IDPASS_ADMIN_SECRET: secret,
    PORT,
  } = process.env
  if (!baseUrl || !realm || !clientId || !client || !secret) {
    console.error('IDPASS_URL, IDPASS_REALM, IDPASS_PUBLIC_CLIENT, IDPASS_ADMIN_CLIENT ve IDPASS_ADMIN_SECRET değerlerini verin.')
    process.exit(1)
  }
  const issuer = baseUrl.replace(/\/+$/, '') + '/realms/' + encodeURIComponent(realm)
  async function serviceToken() {
    const response = await fetch(issuer + '/protocol/openid-connect/token', {
      method: 'POST',
      redirect: 'error',
      cache: 'no-store',
      headers: {'content-type': 'application/x-www-form-urlencoded', accept: 'application/json'},
      body: new URLSearchParams({grant_type: 'client_credentials', client_id: client, client_secret: secret}),
    })
    if (!response.ok) throw new Error('Hizmet anahtarı alınamadı')
    return (await response.json()).access_token
  }
  const server = createAdminAccessServer({url: baseUrl, realm, clientId, serviceToken})
  server.listen(Number(PORT ?? 5173), '127.0.0.1', () => {
    console.log('http://127.0.0.1:' + server.address().port + '/admin')
  })
}
