// A small local server for the example. App A listens on 5173 and app B on 5174.
// It serves the page and the installed packages only.
import {createServer} from 'node:http'
import {readFile} from 'node:fs/promises'
import {fileURLToPath} from 'node:url'
import {join, normalize, sep} from 'node:path'

const here = fileURLToPath(new URL('.', import.meta.url))
const files = new Map([['/', 'index.html'], ['/main.mjs', 'main.mjs'], ['/app.mjs', 'app.mjs']])
const packages = ['node_modules/@atonota/idpass/', 'node_modules/keycloak-js/']
const types = {'.html': 'text/html; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.js': 'text/javascript; charset=utf-8'}

function resolve(pathname) {
  if (files.has(pathname)) return files.get(pathname)
  let relative
  try { relative = normalize(decodeURIComponent(pathname).slice(1)).split(sep).join('/') } catch { return null }
  if (!/\.(m?js)$/.test(relative)) return null
  return packages.some(prefix => relative.startsWith(prefix)) ? relative : null
}

async function answer(request, response) {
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
}

for (const [name, port] of [['A', process.env.PORT_A ?? 5173], ['B', process.env.PORT_B ?? 5174]]) {
  const server = createServer(answer)
  server.listen(Number(port), 'localhost', () => {
    console.log(name + ' uygulaması: http://localhost:' + server.address().port + '/')
  })
}
