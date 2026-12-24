// Download flow for the organization security report. Runs on a server, never in the browser.
// securityReportHandler checks the admin and filters the report. This file only adds the download.
import {createServer} from 'node:http'
import {securityReportHandler} from '@atonota/idpass/cloud/report'

export const DOWNLOAD_PATH = '/organization/security-report/download'
const SAFE_NAME = /^[A-Za-z0-9._-]{1,64}$/
const MAX_URL = 2048

// Returns a web standard handler. A 200 answer becomes a JSON file attachment.
// Every other answer stays the fixed error of securityReportHandler.
export function securityReportDownload(report, {path = DOWNLOAD_PATH} = {}) {
  const handler = securityReportHandler(report, {path})
  return async request => {
    const response = await handler(request)
    if (response.status !== 200) return response
    const body = await response.text()
    const {organization, from} = JSON.parse(body)
    const day = typeof from === 'string' ? from.slice(0, 10) : ''
    const name = `guvenlik-raporu-${organization}-${day}.json`
    // The organization comes from Keycloak. Check it again before it goes into a header.
    if (!SAFE_NAME.test(organization ?? '') || !/^\d{4}-\d{2}-\d{2}$/.test(day)) {
      return new Response(JSON.stringify({error: 'Güvenlik özeti şu anda hazırlanamıyor'}), {
        status: 502, headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'},
      })
    }
    return new Response(body, {
      status: 200,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'content-disposition': `attachment; filename="${name}"`,
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
      },
    })
  }
}

// A small Node server around the handler. It listens on 127.0.0.1 only.
// The address of the request is built on a fixed origin. The Host header is not trusted.
export function serveSecurityReport(handler, {port = 8787, host = '127.0.0.1'} = {}) {
  const server = createServer(async (incoming, outgoing) => {
    let response
    try {
      if ((incoming.url ?? '').length > MAX_URL) throw new Error('long')
      const headers = new Headers()
      if (typeof incoming.headers.authorization === 'string') headers.set('authorization', incoming.headers.authorization)
      response = await handler(new Request('http://' + host + incoming.url, {method: incoming.method, headers}))
    } catch {
      response = new Response(JSON.stringify({error: 'Sayfa bulunamadı'}), {
        status: 404, headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'},
      })
    }
    outgoing.writeHead(response.status, Object.fromEntries(response.headers))
    outgoing.end(Buffer.from(await response.arrayBuffer()))
  })
  return new Promise((resolve, reject) => {
    server.once('error', reject)
    server.listen(port, host, () => resolve(server))
  })
}
