// A small local server for the account entry example. It serves one page and nothing else.
// The settings come from the environment, so a real trial needs real addresses. See README.md.
import {createServer} from 'node:http'
import {fileURLToPath} from 'node:url'
import {LoginHelp} from '@atonota/idpass/login-help'
import {accountEntryPage} from './page.mjs'

const HEADERS = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
}

export function createAccountEntryServer(settings, {fetch = globalThis.fetch, log = () => {}} = {}) {
  return createServer(async (request, response) => {
    const path = new URL(request.url, 'http://yerel').pathname
    if (request.method !== 'GET' || path !== '/') {
      response.writeHead(404, {...HEADERS, 'content-type': 'text/plain; charset=utf-8'})
      response.end('Bulunamadı')
      return
    }
    const page = await accountEntryPage(settings, {fetch})
    if (page.status !== 200) log('Hesap bağlantısı kurulamadı. Ayarları ve sağlayıcıyı denetleyin.')
    response.writeHead(page.status, {...HEADERS, 'content-type': 'text/html; charset=utf-8'})
    response.end(page.html)
  })
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const env = process.env
  const settings = {
    provider: env.IDPASS_PROVIDER,
    issuer: env.IDPASS_ISSUER,
    accountCenter: env.IDPASS_ACCOUNT_CENTER || undefined,
    help: new LoginHelp({general: env.IDPASS_HELP_URL}),
    locale: env.IDPASS_LOCALE,
  }
  const server = createAccountEntryServer(settings, {log: message => console.error(message)})
  server.listen(Number(env.PORT ?? 5174), '127.0.0.1', () => {
    console.log('http://127.0.0.1:' + server.address().port + '/')
  })
}
