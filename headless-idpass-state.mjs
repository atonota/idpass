// Keycloak's required action that registers a passkey. The private key stays on the user's device.
export const PASSKEY_TYPE = 'webauthn-passwordless'
export const PASSKEY_ACTION = 'webauthn-register-passwordless'
export const PASSKEY_ID = /^[A-Za-z0-9_-]{1,64}$/

// One-time values that Keycloak adds to the return address.
export const CALLBACK_PARAMS = ['code', 'state', 'session_state', 'iss', 'error', 'error_description', 'error_uri', 'kc_action_status', 'kc_action']

// Live owner of each adapter. Two live applications must never share one adapter's session.
export const owners = new WeakMap()
export const timedOutClients = new WeakSet()
// keycloak-js mutates the adapter before updateToken settles. Never reuse it mid-check.
export const reconnectingClients = new WeakSet()
export const HOOKS = ['onAuthError', 'onAuthLogout', 'onAuthRefreshError', 'onTokenExpired', 'onActionUpdate']
export const ATTACH = Symbol('idpass.extension.attach')
export const CLEAR = Symbol('idpass.extension.clear')
export const RUN_FLOW = Symbol('idpass.extension.flow')
export const START_EXT = Symbol('idpass.extension.start')
export const REOPEN_PAGE = Symbol('idpass.page.reopen')
export const IS_STALE_AUTH = Symbol('idpass.stale.auth')
// keycloak-js exchanges the return code in init and allows init only once per adapter.
// Every application on the same adapter shares that one result, so a processed return is never reopened.
export const inits = new WeakMap()

export function initOnce(client, options) {
  let init = inits.get(client)
  if (!init) {
    init = Promise.resolve().then(() => client.init(options))
    inits.set(client, init)
  }
  return init
}

export class AuthState {
  static IDLE = Object.freeze({status: 'idle', authenticated: false})
  static GUEST = Object.freeze({status: 'guest', authenticated: false})
  static LOGIN = Object.freeze({status: 'login', authenticated: false})
  static REGISTER = Object.freeze({status: 'register', authenticated: false})
  static RESET_PASSWORD = Object.freeze({status: 'resetPassword', authenticated: false})
  static LOGOUT = Object.freeze({status: 'logout', authenticated: false})
  static AUTHENTICATED = Object.freeze({status: 'authenticated', authenticated: true})
  static UNVERIFIED = Object.freeze({status: 'unverified', authenticated: false})
  static REJECTED = Object.freeze({status: 'rejected', authenticated: false})
  static EXPIRED = Object.freeze({status: 'expired', authenticated: false})
  static ERROR = Object.freeze({status: 'error', authenticated: false})
  static CLOSED = Object.freeze({status: 'closed', authenticated: false})

  static #states = new Map([
    AuthState.IDLE,
    AuthState.GUEST,
    AuthState.LOGIN,
    AuthState.REGISTER,
    AuthState.RESET_PASSWORD,
    AuthState.LOGOUT,
    AuthState.AUTHENTICATED,
    AuthState.UNVERIFIED,
    AuthState.REJECTED,
    AuthState.EXPIRED,
    AuthState.ERROR,
    AuthState.CLOSED,
  ].map(state => [state.status, state]))

  constructor(status) {
    return AuthState.of(status)
  }

  static of(status) {
    const state = AuthState.#states.get(status)
    if (!state) throw new RangeError('Geçersiz giriş durumu')
    return state
  }

  static values() {
    return Object.freeze([...AuthState.#states.values()])
  }

  static changed(previous, next) {
    return previous?.status !== next?.status || previous?.authenticated !== next?.authenticated
  }
}
Object.freeze(AuthState)

export const RETURN_TTL = 30 * 60 * 1000

export function defaultStorage() {
  try { return globalThis.sessionStorage ?? null } catch { return null }
}

export const AUTHENTICATED_ACTIONS = Object.freeze(['authorize', 'refresh', 'logout'])
export const UNAVAILABLE_ACTIONS = Object.freeze(['authorize', 'refresh', 'login', 'logout'])
export const UNVERIFIED_ACTIONS = Object.freeze(['login', 'logout'])
export const PENDING_ACTIONS = Object.freeze(['logout'])
export const NO_ACTIONS = Object.freeze([])
export const CHANGE_KEY = 'idpass:authenticator-change'
// A passkey may go only when another credential can still sign the user in on its own.
export const SIGN_IN_TYPES = new Set(['password', 'webauthn-passwordless'])
export const REMOVAL_KEY = 'idpass:passkey-removal'
export const REAUTH_WINDOW = 300

// Former private fields of each Idpass instance. Only the Idpass modules read this record.
export const records = new WeakMap()
export const inner = self => records.get(self)
// Former private methods of Idpass. They run with the instance as `this`.
export const hidden = Object.create(null)
