import {createServer} from 'node:http'

const PAGE = message => '<!doctype html><html lang="tr"><meta charset="utf-8">' +
  '<meta name="viewport" content="width=device-width,initial-scale=1"><title>idpass</title>' +
  '<body style="font-family:Outfit,system-ui,sans-serif;font-size:16px;margin:2rem">' +
  `<p>${message}</p><p>Bu sekmeyi kapatıp uygulamaya dönebilirsiniz.</p></body></html>`

// A desktop app signs in through the system browser (RFC 8252).
// Keycloak returns to a temporary listener on 127.0.0.1 that lives only for one sign-in.
// The callback reaches only the window that started it. Codes never enter logs or the page.
export class DesktopLogin {
  #openBrowser
  #resume
  #timeoutMs
  #flow = null

  constructor({openBrowser, resume, timeoutMs = 5 * 60 * 1000} = {}) {
    if (typeof openBrowser !== 'function' || typeof resume !== 'function' ||
        !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new TypeError('Geçersiz masaüstü girişi')
    }
    this.#openBrowser = openBrowser
    this.#resume = resume
    this.#timeoutMs = timeoutMs
  }

  get active() { return this.#flow !== null }

  // keycloak-js must build the address so it keeps the PKCE verifier for this state.
  static #checkUrl(value, redirectUri) {
    const fail = () => { throw new Error('Geçersiz giriş adresi') }
    if (typeof value !== 'string') fail()
    let url
    try { url = new URL(value) } catch { fail() }
    const params = url.searchParams
    if (url.username || url.password || url.hash ||
        !(url.protocol === 'https:' || (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))) ||
        !/\/realms\/[^/]+\/protocol\/openid-connect\/(auth|registrations)\/?$/.test(url.pathname) ||
        params.get('redirect_uri') !== redirectUri || params.get('response_type') !== 'code' ||
        params.get('response_mode') !== 'query' || params.get('code_challenge_method') !== 'S256' ||
        !params.get('code_challenge') || !params.get('state')) fail()
    return url
  }

  // Resolves true when the window received the callback and false when the sign-in was cancelled.
  async run(createUrl) {
    if (this.#flow) throw new Error('Başka masaüstü girişi sürüyor')
    const flow = {done: false}
    flow.result = new Promise(resolve => { flow.finish = resolve })
    const cancelled = new Promise(resolve => { flow.cancel = resolve })
    flow.server = createServer()
    this.#flow = flow
    try {
      await new Promise((resolve, reject) => {
        flow.server.once('error', reject)
        flow.server.listen(0, '127.0.0.1', resolve)
      })
      if (flow.done) return false
      const redirectUri = `http://127.0.0.1:${flow.server.address().port}/callback`
      const url = DesktopLogin.#checkUrl(await createUrl(redirectUri), redirectUri)
      if (flow.done) return false
      const state = url.searchParams.get('state')
      flow.server.on('request', (request, response) => this.#answer(flow, state, redirectUri, request, response))
      flow.timer = setTimeout(() => this.cancel(), this.#timeoutMs)
      await Promise.race([this.#openBrowser(url.href), cancelled])
      const callback = await flow.result
      if (callback === null || flow.cancelled || this.#flow !== flow) return false
      await this.#resume(callback)
      return true
    } finally {
      clearTimeout(flow.timer)
      if (this.#flow === flow) this.#flow = null
      this.#finish(flow, null)
    }
  }

  #answer(flow, state, redirectUri, request, response) {
    const reply = (status, message) => {
      response.writeHead(status, {'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store',
        'referrer-policy': 'no-referrer', connection: 'close'})
      response.end(PAGE(message))
    }
    let url
    try { url = new URL(request.url, redirectUri) } catch { return reply(400, 'Geçersiz istek.') }
    if (flow.done || request.method !== 'GET' || url.origin + url.pathname !== redirectUri) {
      return reply(404, 'Bu adres bilinmiyor.')
    }
    const params = url.searchParams
    // Another window's or a stale callback must not end this sign-in.
    if (params.get('state') !== state || params.has('code') === params.has('error')) {
      return reply(400, 'Bu giriş yanıtı bu pencereye ait değil.')
    }
    const accepted = params.has('code')
    reply(200, accepted ? 'Giriş tamamlandı.' : 'Giriş iptal edildi.')
    this.#finish(flow, accepted ? url.href : null)
  }

  #finish(flow, value) {
    if (flow.done) return
    flow.done = true
    flow.server.close()
    flow.server.closeIdleConnections?.()
    flow.finish(value)
  }

  // Ends the waiting sign-in and closes the listener.
  cancel() {
    const flow = this.#flow
    if (!flow) return
    this.#flow = null
    clearTimeout(flow.timer)
    flow.cancelled = true
    flow.cancel()
    this.#finish(flow, null)
  }
}
