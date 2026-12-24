// HTTP entry point for the card-free start. It calls FreeStart from free.mjs.
// The owner is the subject of the server-verified session, never a header, a query or the body.
// The body is passed to FreeStart unchanged, so card data, a plan or an owner field is refused there.
// A repeated request is safe: the project store creates the project once and later answers resume it.
// The session token is only passed to the session check. It is never stored or returned.

import {FreeStart} from './free.mjs'

export const MAX_REQUEST_BYTES = 4 * 1024
const BEARER = /^Bearer ([A-Za-z0-9._~+/=-]{1,8192})$/
const SUBJECT = /^[A-Za-z0-9._~-]{1,128}$/
const BAD_INPUT = new Set(['Geçersiz istek', 'Kart bilgisi alınmaz', 'Plan istemciden seçilemez', 'Geçersiz proje adı', 'Geçersiz özellik listesi'])
const SERVICE = new Set(['Proje kaydı doğrulanamadı', 'Proje deposu yanıt vermedi', 'Giriş açılamadı', 'İkinci doğrulama açılamadı',
  'Kimlik sağlayıcı yanıt vermedi', 'Deneme ortamı yanıt vermedi', 'Deneme ortamı açılamadı'])
const UNAVAILABLE = 'Ücretsiz başlangıç şu anda açılamıyor'

const json = (status, body) => new Response(JSON.stringify(body), {
  status,
  headers: {'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store'},
})

class HttpError extends Error {
  constructor(status, message) {
    super(message)
    this.status = status
  }
}

async function readBody(request) {
  const type = request.headers.get('content-type') ?? ''
  if (!/^application\/json(\s*;|$)/i.test(type)) throw new HttpError(415, 'İstek JSON olmalı')
  const declared = Number(request.headers.get('content-length'))
  if (Number.isFinite(declared) && declared > MAX_REQUEST_BYTES) throw new HttpError(413, 'İstek çok büyük')
  const chunks = []
  let size = 0
  if (request.body) {
    for await (const chunk of request.body) {
      size += chunk.byteLength
      if (size > MAX_REQUEST_BYTES) throw new HttpError(413, 'İstek çok büyük')
      chunks.push(chunk)
    }
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    throw new HttpError(400, 'Geçersiz istek')
  }
}

// start is a FreeStart. session.check(accessToken) verifies the token with Keycloak,
// for example KeycloakTokenIntrospection from report.mjs, and returns {subject} or null.
// Returns a web standard handler for POST <path>.
export function freeStartHandler({start, session, path = '/free/start'} = {}) {
  if (!(start instanceof FreeStart)) throw new TypeError('Geçersiz başlangıç')
  if (typeof session?.check !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
  return async request => {
    if (new URL(request.url).pathname.replace(/\/+$/, '') !== path) return json(404, {error: 'Bulunamadı'})
    if (request.method !== 'POST') return json(405, {error: 'Yöntem desteklenmiyor'})
    try {
      const token = BEARER.exec(request.headers.get('authorization') ?? '')?.[1]
      if (!token) throw new HttpError(401, 'Giriş gerekli')
      let verified
      try {
        verified = await session.check(token)
      } catch {
        throw new HttpError(503, 'Oturum doğrulanamadı')
      }
      if (typeof verified?.subject !== 'string' || !SUBJECT.test(verified.subject)) throw new HttpError(401, 'Giriş gerekli')
      const body = await readBody(request)
      const result = await start.start({ownerId: verified.subject, request: body})
      return json(result.status === 'started' ? 201 : 200, result)
    } catch (error) {
      if (request.body && !request.body.locked) void request.body.cancel().catch(() => {})
      if (error instanceof HttpError) return json(error.status, {error: error.message})
      const message = typeof error?.message === 'string' ? error.message : ''
      if (BAD_INPUT.has(message) || message?.startsWith('Beklenmeyen alan: ')) return json(400, {error: message})
      if (message === 'Proje adı kullanımda') return json(409, {error: message})
      if (message === 'Geçersiz kullanıcı') return json(401, {error: 'Giriş gerekli'})
      return json(503, {error: SERVICE.has(message) ? message : UNAVAILABLE})
    }
  }
}
