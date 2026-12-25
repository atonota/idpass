// A small local server for the example. It serves the page, the installed packages and trial plan answers.
// The plan key is made fresh at each start and lives only in memory. No real account or payment is used.
import {createServer} from 'node:http'
import {generateKeyPairSync, sign} from 'node:crypto'
import {readFile} from 'node:fs/promises'
import {fileURLToPath} from 'node:url'
import {join, normalize, sep} from 'node:path'

export const TRIAL_ISSUER = 'https://cloud.idpass.example'

// Trial apps only. tenant is the app the signed answer is made for.
export const TRIAL_APPS = Object.freeze({
  vitrin: {name: 'Vitrin (ücretli deneme)', tenant: 'vitrin', plan: 'pro', features: ['remove-branding']},
  gunluk: {name: 'Günlük (ücretsiz deneme)', tenant: 'gunluk', plan: 'free', features: []},
})

const here = fileURLToPath(new URL('.', import.meta.url))
const files = new Map([
  ['/', 'index.html'], ['/main.mjs', 'main.mjs'], ['/page.mjs', 'page.mjs'], ['/zlib-browser.mjs', 'zlib-browser.mjs'],
])
const packages = ['node_modules/@atonota/idpass/', 'node_modules/keycloak-js/']
const types = {'.html': 'text/html; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.js': 'text/javascript; charset=utf-8'}
const HEADERS = {'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer'}

function resolve(pathname) {
  if (files.has(pathname)) return files.get(pathname)
  let relative
  try { relative = normalize(decodeURIComponent(pathname).slice(1)).split(sep).join('/') } catch { return null }
  if (!/\.(m?js)$/.test(relative)) return null
  return packages.some(prefix => relative.startsWith(prefix)) ? relative : null
}

// beforePlan(app) runs before each plan answer. A test can hold an answer back with it.
export function createBrandingServer({apps = TRIAL_APPS, issuer = TRIAL_ISSUER, beforePlan = async () => {}} = {}) {
  const {publicKey, privateKey} = generateKeyPairSync('ed25519')
  const config = JSON.stringify({
    issuer,
    publicKey: publicKey.export({format: 'jwk'}),
    apps: Object.entries(apps).map(([id, {name}]) => ({id, name})),
  })

  function planToken(app) {
    const {tenant, plan, features} = apps[app]
    const payload = {iss: issuer, tenant, plan, features, exp: Math.floor(Date.now() / 1000) + 300}
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
    return body + '.' + sign(null, Buffer.from(body), privateKey).toString('base64url')
  }

  function send(response, status, type, body) {
    response.writeHead(status, {...HEADERS, 'content-type': type})
    response.end(body)
  }

  return createServer(async (request, response) => {
    const {pathname} = new URL(request.url, 'http://yerel')
    if (request.method !== 'GET') return send(response, 404, 'text/plain; charset=utf-8', 'Bulunamadı')
    if (pathname === '/config.json') return send(response, 200, 'application/json', config)
    const plan = /^\/plan\/([a-z0-9-]{1,64})$/.exec(pathname)?.[1]
    if (plan) {
      if (!Object.hasOwn(apps, plan)) return send(response, 404, 'text/plain; charset=utf-8', 'Bulunamadı')
      await beforePlan(plan)
      return send(response, 200, 'text/plain; charset=utf-8', planToken(plan))
    }
    const file = resolve(pathname)
    try {
      if (!file) throw new Error('not found')
      send(response, 200, types[file.slice(file.lastIndexOf('.'))], await readFile(join(here, file)))
    } catch {
      send(response, 404, 'text/plain; charset=utf-8', 'Bulunamadı')
    }
  })
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const server = createBrandingServer()
  server.listen(Number(process.env.PORT ?? 5175), '127.0.0.1', () => {
    console.log('http://127.0.0.1:' + server.address().port + '/')
  })
}
