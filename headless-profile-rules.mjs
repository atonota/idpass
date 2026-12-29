// Maps provider failures to known view states. The provider's raw text never leaves this module.
export const GUEST_ERRORS = new Set(['login_required', 'interaction_required', 'consent_required', 'account_selection_required'])

export function isCancelled(error) {
  return (error?.error === 'access_denied' && !(error instanceof Error)) ||
    (error instanceof Error && error.message === 'User closed the login window.')
}

// keycloak-js 26 throws {error, error_description} when the login page returns with an OAuth error.
export function callbackStatus(error) {
  if (!error || typeof error !== 'object' || error instanceof Error || typeof error.error !== 'string') return undefined
  if (isCancelled(error)) return 'cancelled'
  return GUEST_ERRORS.has(error.error) ? 'guest' : 'error'
}

export const ALLOWED_PROFILE_FIELDS = Object.freeze(['firstName', 'lastName', 'displayName', 'email'])
export const EDITABLE_PROFILE_FIELDS = Object.freeze(['firstName', 'lastName', 'displayName'])
export const EDITABLE_PROFILE_SET = new Set(EDITABLE_PROFILE_FIELDS)
export const PROFILE_FIELD_SPECS = Object.freeze({
  firstName: Object.freeze({editable: true, required: true, maxLength: 255}),
  lastName: Object.freeze({editable: true, required: true, maxLength: 255}),
  displayName: Object.freeze({editable: true, required: true, maxLength: 511}),
  email: Object.freeze({editable: false, required: true, maxLength: 255}),
})
export const PROHIBITED_PERSON_NAME = /[<>/\\";#$%&()*+,:=?@[\]^`{|}~\u0000-\u001f\u007f-\u009f]/
export const JWT_LIKE = /^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/

export function normalizeNamePart(value) {
  if (typeof value !== 'string' || PROHIBITED_PERSON_NAME.test(value)) {
    throw new Error('Geçersiz profil adı')
  }
  const normalized = value.trim().replace(/\s+/g, ' ')
  if (!normalized || normalized.length > 255 || JWT_LIKE.test(normalized)) {
    throw new Error('Geçersiz profil adı')
  }
  return normalized
}

export function validateUpdateShape(changes) {
  if (!changes || typeof changes !== 'object' || Array.isArray(changes)) {
    throw new Error('Geçersiz profil adı')
  }
  const proto = Object.getPrototypeOf(changes)
  if (proto !== Object.prototype && proto !== null) {
    throw new Error('Geçersiz profil adı')
  }
  for (const key of Reflect.ownKeys(changes)) {
    if (typeof key !== 'string' || !EDITABLE_PROFILE_SET.has(key)) {
      throw new Error('İzinsiz hesap alanı')
    }
  }
  const hasFirst = Object.hasOwn(changes, 'firstName') && changes.firstName !== undefined
  const hasLast = Object.hasOwn(changes, 'lastName') && changes.lastName !== undefined
  const hasDisplay = Object.hasOwn(changes, 'displayName') && changes.displayName !== undefined
  if (!hasFirst && !hasLast && !hasDisplay) {
    throw new Error('Geçersiz profil adı')
  }
  return {hasFirst, hasLast, hasDisplay}
}

export function resolveUpdatedNames(changes, {hasFirst, hasLast, hasDisplay}, current) {
  let fullDisplay = null
  if (hasDisplay) {
    if (typeof changes.displayName !== 'string' || PROHIBITED_PERSON_NAME.test(changes.displayName)) {
      throw new Error('Geçersiz profil adı')
    }
    fullDisplay = changes.displayName.trim().replace(/\s+/g, ' ')
    if (!fullDisplay || !fullDisplay.includes(' ')) {
      throw new Error('Geçersiz profil adı')
    }
  }
  if (fullDisplay !== null) {
    let firstName, lastName
    if (hasFirst && hasLast) {
      firstName = normalizeNamePart(changes.firstName)
      lastName = normalizeNamePart(changes.lastName)
    } else if (hasFirst) {
      firstName = normalizeNamePart(changes.firstName)
      if (!fullDisplay.startsWith(firstName + ' ')) throw new Error('Geçersiz profil adı')
      lastName = normalizeNamePart(fullDisplay.slice(firstName.length + 1))
    } else if (hasLast) {
      lastName = normalizeNamePart(changes.lastName)
      if (!fullDisplay.endsWith(' ' + lastName)) throw new Error('Geçersiz profil adı')
      firstName = normalizeNamePart(fullDisplay.slice(0, fullDisplay.length - lastName.length - 1))
    } else {
      const splitAt = fullDisplay.lastIndexOf(' ')
      firstName = normalizeNamePart(fullDisplay.slice(0, splitAt))
      lastName = normalizeNamePart(fullDisplay.slice(splitAt + 1))
    }
    if (`${firstName} ${lastName}` !== fullDisplay) {
      throw new Error('Geçersiz profil adı')
    }
    return {firstName, lastName}
  }
  return {
    firstName: hasFirst ? normalizeNamePart(changes.firstName) : normalizeNamePart(current.firstName),
    lastName: hasLast ? normalizeNamePart(changes.lastName) : normalizeNamePart(current.lastName),
  }
}

export function projectAllowedProfile(account) {
  const firstName = normalizeNamePart(account?.firstName)
  const lastName = normalizeNamePart(account?.lastName)
  const email = typeof account?.email === 'string' && !/[\u0000-\u001f\u007f]/.test(account.email)
    ? account.email.trim()
    : ''
  if (!email || email.length > 255 || JWT_LIKE.test(email)) {
    throw new Error('Profil bilgileri alınamadı')
  }
  return Object.freeze({
    firstName,
    lastName,
    displayName: `${firstName} ${lastName}`,
    email,
  })
}

// This module never reads browser globals. Redirects come from the adapter or `navigate`.
export const verifiedProfiles = new WeakMap()

export function parseProfilePermissions(permissions) {
  if (permissions === undefined) return Object.freeze({name: false, picture: false})
  if (permissions === null || typeof permissions !== 'object') {
    throw new TypeError('Geçersiz profil izni')
  }
  if (Array.isArray(permissions)) {
    return Object.freeze({
      name: permissions.includes('name'),
      picture: permissions.includes('picture'),
    })
  }
  const proto = Object.getPrototypeOf(permissions)
  if (proto !== Object.prototype && proto !== null) {
    throw new TypeError('Geçersiz profil izni')
  }
  return Object.freeze({
    name: permissions.name === true,
    picture: permissions.picture === true,
  })
}

export function sanitizeName(value) {
  if (typeof value !== 'string' || /[\u0000-\u001f\u007f]/.test(value)) return undefined
  const trimmed = value.trim().replace(/\s+/g, ' ')
  if (!trimmed || trimmed.length > 512) return undefined
  if (/^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/.test(trimmed)) return undefined
  return trimmed
}

export function sanitizePicture(value) {
  if (typeof value !== 'string' || /[\u0000-\u001f\u007f]/.test(value)) return undefined
  const trimmed = value.trim()
  if (!trimmed || trimmed.length > 2048) return undefined
  let url
  try { url = new URL(trimmed) } catch { return undefined }
  const allowedProtocol = url.protocol === 'https:' ||
    (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1'))
  if (!allowedProtocol || url.username || url.password || url.hash) return undefined
  for (const [key, paramValue] of url.searchParams.entries()) {
    if (/(?:token|secret|key|pass|pwd|code|session|sid|auth|credential|gizli)/i.test(key)) return undefined
    if (/^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/.test(paramValue)) return undefined
  }
  return url.href
}

export function projectProfile(claims, allow) {
  if (!claims) return null
  const view = {}
  if (allow.name && claims.name !== undefined) view.name = claims.name
  if (allow.picture && claims.picture !== undefined) view.picture = claims.picture
  return Object.freeze(view)
}

export function sameProfileView(a, b) {
  if (a === b) return true
  if (a === null || b === null) return false
  return a.name === b.name && a.picture === b.picture &&
    ('name' in a) === ('name' in b) && ('picture' in a) === ('picture' in b)
}
