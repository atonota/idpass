// Small local server for the login-help example. Serves only the example page and installed packages.
import {createServer} from 'node:http'
import {readFile} from 'node:fs/promises'
import {fileURLToPath} from 'node:url'
import {join, normalize, sep} from 'node:path'

const here = fileURLToPath(new URL('.', import.meta.url))
const pages = new Set(['/', '/help', '/cb'])
const files = new Map([['/main.mjs', 'main.mjs'], ['/page.mjs', 'page.mjs']])
const packages = ['node_modules/@atonota/idpass/', 'node_modules/keycloak-js/']
const types = {
  '.html': 'text/html; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
}

function resolve(pathname) {
  if (pages.has(pathname)) return 'index.html'
  if (files.has(pathname)) return files.get(pathname)
  let relative
  try {
    relative = normalize(decodeURIComponent(pathname).slice(1)).split(sep).join('/')
  } catch {
    return null
  }
  if (!/\.(m?js)$/.test(relative)) return null
  return packages.some(prefix => relative.startsWith(prefix)) ? relative : null
}

const server = createServer(async (request, response) => {
  try {
    const file = request.method === 'GET' ? resolve(new URL(request.url, 'http://local').pathname) : null
    if (!file) throw new Error('not found')
    const body = await readFile(join(here, file))
    response.writeHead(200, {
      'content-type': types[file.slice(file.lastIndexOf('.'))],
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
    })
    response.end(body)
  } catch {
    response.writeHead(404, {'content-type': 'text/plain; charset=utf-8'})
    response.end('Bulunamadı')
  }
})

server.listen(Number(process.env.PORT ?? 5173), '127.0.0.1', () => {
  console.log('http://127.0.0.1:' + server.address().port + '/')
})
