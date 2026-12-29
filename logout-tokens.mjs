// Shared helpers for OIDC Back-Channel Logout 1.0 tokens: algorithms, endpoint checks,
// base64url and JSON segments, and safe client identifiers. Internal to logout.mjs.
export const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout'
export const NO_STORE_HEADERS = Object.freeze({'cache-control': 'no-store'})

export const ALGORITHMS = Object.freeze({
  RS256: {
    kty: 'RSA',
    importAlgo: {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256'},
    verifyAlgo: {name: 'RSASSA-PKCS1-v1_5'},
  },
  RS384: {
    kty: 'RSA',
    importAlgo: {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-384'},
    verifyAlgo: {name: 'RSASSA-PKCS1-v1_5'},
  },
  RS512: {
    kty: 'RSA',
    importAlgo: {name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-512'},
    verifyAlgo: {name: 'RSASSA-PKCS1-v1_5'},
  },
  PS256: {
    kty: 'RSA',
    importAlgo: {name: 'RSA-PSS', hash: 'SHA-256'},
    verifyAlgo: {name: 'RSA-PSS', saltLength: 32},
  },
  ES256: {
    kty: 'EC',
    crv: 'P-256',
    importAlgo: {name: 'ECDSA', namedCurve: 'P-256'},
    verifyAlgo: {name: 'ECDSA', hash: 'SHA-256'},
  },
  ES384: {
    kty: 'EC',
    crv: 'P-384',
    importAlgo: {name: 'ECDSA', namedCurve: 'P-384'},
    verifyAlgo: {name: 'ECDSA', hash: 'SHA-384'},
  },
  ES512: {
    kty: 'EC',
    crv: 'P-521',
    importAlgo: {name: 'ECDSA', namedCurve: 'P-521'},
    verifyAlgo: {name: 'ECDSA', hash: 'SHA-512'},
  },
})

export function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export function validateEndpoint(rawUrl, errorMessage, requireRealm = false) {
  if (typeof rawUrl !== 'string' || rawUrl.trim() === '') throw new TypeError(errorMessage)
  let url
  try {
    url = new URL(rawUrl)
  } catch {
    throw new TypeError(errorMessage)
  }
  const allowedOrigin = url.protocol === 'https:' ||
    (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))
  if (url.username || url.password || url.hash || url.search || !allowedOrigin) {
    throw new TypeError(errorMessage)
  }
  if (requireRealm) {
    if (!/^\/realms\/[^/]+\/?$/.test(url.pathname)) throw new TypeError(errorMessage)
    return url.origin + url.pathname.replace(/\/+$/, '')
  }
  return url.href
}

export function decodeBase64Url(segment) {
  if (typeof segment !== 'string' || segment === '' || segment.length % 4 === 1 || !/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new Error('Geçersiz çıkış bildirimi')
  }
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((segment.length + 3) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

export function decodeJsonPart(segment) {
  let parsed
  try {
    const text = new TextDecoder('utf-8', {fatal: true}).decode(decodeBase64Url(segment))
    parsed = JSON.parse(text)
  } catch {
    throw new Error('Geçersiz çıkış bildirimi')
  }
  if (!isPlainObject(parsed)) throw new Error('Geçersiz çıkış bildirimi')
  return parsed
}

export function readHeader(headers, name) {
  if (!headers) return undefined
  if (typeof headers.get === 'function') return headers.get(name) ?? undefined
  if (isPlainObject(headers)) {
    const target = name.toLowerCase()
    for (const [key, value] of Object.entries(headers)) {
      if (key.toLowerCase() === target && typeof value === 'string') return value
    }
  }
  return undefined
}

export async function importSigningJwk(jwk) {
  if (!isPlainObject(jwk)) return null
  if (jwk.use !== undefined && jwk.use !== 'sig') return null
  if (jwk.kty === 'RSA') {
    if (typeof jwk.n !== 'string' || typeof jwk.e !== 'string') return null
    const algs = jwk.alg && ALGORITHMS[jwk.alg]?.kty === 'RSA'
      ? [jwk.alg]
      : ['RS256', 'RS384', 'RS512', 'PS256']
    const entries = []
    for (const alg of algs) {
      const spec = ALGORITHMS[alg]
      try {
        const cryptoKey = await globalThis.crypto.subtle.importKey(
          'jwk',
          {kty: 'RSA', n: jwk.n, e: jwk.e},
          spec.importAlgo,
          false,
          ['verify']
        )
        entries.push({kid: typeof jwk.kid === 'string' ? jwk.kid : null, alg, kty: 'RSA', crv: null, cryptoKey})
      } catch {}
    }
    return entries
  }
  if (jwk.kty === 'EC') {
    if (typeof jwk.crv !== 'string' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') return null
    const algs = jwk.alg && ALGORITHMS[jwk.alg]?.kty === 'EC'
      ? [jwk.alg]
      : Object.keys(ALGORITHMS).filter(alg => ALGORITHMS[alg].kty === 'EC' && ALGORITHMS[alg].crv === jwk.crv)
    const entries = []
    for (const alg of algs) {
      const spec = ALGORITHMS[alg]
      if (spec.crv !== jwk.crv) continue
      try {
        const cryptoKey = await globalThis.crypto.subtle.importKey(
          'jwk',
          {kty: 'EC', crv: jwk.crv, x: jwk.x, y: jwk.y},
          spec.importAlgo,
          false,
          ['verify']
        )
        entries.push({kid: typeof jwk.kid === 'string' ? jwk.kid : null, alg, kty: 'EC', crv: jwk.crv, cryptoKey})
      } catch {}
    }
    return entries
  }
  return null
}

export const CONTROL_ONLY = /[\u0000-\u001f\u007f]/

export function encodeBase64Url(bytes) {
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function encodeJsonPart(value) {
  return encodeBase64Url(new TextEncoder().encode(JSON.stringify(value)))
}

export function cleanPathSegment(value, message, ErrorType = TypeError) {
  if (typeof value !== 'string') throw new ErrorType(message)
  const trimmed = value.trim()
  if (!trimmed || trimmed !== value || trimmed === '.' || trimmed === '..' ||
      trimmed.length > 256 || CONTROL_ONLY.test(trimmed) || /[/?#\\]/.test(trimmed)) {
    throw new ErrorType(message)
  }
  return trimmed
}

export function cleanClientId(value, message, ErrorType = TypeError) {
  if (typeof value !== 'string') throw new ErrorType(message)
  const trimmed = value.trim()
  if (!trimmed || trimmed.length > 256 || CONTROL_ONLY.test(trimmed)) {
    throw new ErrorType(message)
  }
  return trimmed
}
