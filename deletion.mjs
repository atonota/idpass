import {accountOrigin} from './account-origin.mjs'
// Cancels the signed-in person's own account deletion request while Keycloak still allows it.
// Keycloak owns the account, the request and the cancellation deadline. Nothing here keeps a copy.

// Same user profile attributes as the deletion request (ID-88). The person may remove them.
const REQUESTED = 'idpassDeletionRequestedAt'
const VERIFIED = 'idpassDeletionVerifiedAt'
// Last moment for a cancellation. Only an administrator or the deletion job writes it.
const CANCEL_BEFORE = 'idpassDeletionCancelBefore'

const first = (user, name) => Array.isArray(user.attributes?.[name]) ? user.attributes[name][0] : undefined
const time = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) ? value : undefined

export class AccountDeletion {
  #auth
  #client
  #fetch
  #pending

  // auth is the Idpass instance, client the keycloak-js adapter it uses.
  constructor(auth, client, {fetch} = {}) {
    if (!auth || typeof auth.authorize !== 'function' || typeof auth.isCurrent !== 'function') {
      throw new TypeError('Geçersiz kimlik istemcisi')
    }
    if (fetch !== undefined && typeof fetch !== 'function') throw new TypeError('Geçersiz istek işlevi')
    this.#auth = auth
    this.#client = client
    this.#fetch = fetch ?? (typeof globalThis.fetch === 'function' ? globalThis.fetch.bind(globalThis) : undefined)
  }

  // The pending request and its deadline as Keycloak reports them, or null.
  async status() {
    const {user} = await this.#signedIn()
    return this.#request(user)
  }

  // Cancels only a pending request whose deadline has not passed.
  // Resolves after Keycloak confirms the request is gone.
  cancel() {
    this.#pending ??= this.#cancel().finally(() => { this.#pending = undefined })
    return this.#pending
  }

  async #cancel() {
    const {user, subject, ticket} = await this.#signedIn()
    const request = this.#request(user)
    if (!request) throw new Error('Bekleyen silme talebi yok')
    if (!request.cancelBefore) throw new Error('İptal süresi okunamadı')
    if (Date.now() >= Date.parse(request.cancelBefore)) throw new Error('İptal süresi doldu')
    if (!this.#auth.isCurrent(ticket) || this.#auth.identity?.subject !== subject) throw new Error('Oturum değişti')

    const attributes = {...user.attributes}
    delete attributes[REQUESTED]
    delete attributes[VERIFIED]
    await this.#call('POST', {...user, attributes})

    const saved = await this.#read(subject)
    if (first(saved, REQUESTED) !== undefined) throw new Error('İptal doğrulanamadı')
    return Object.freeze({status: 'cancelled', requestedAt: request.requestedAt, cancelledAt: new Date().toISOString()})
  }

  async #signedIn() {
    const identity = this.#auth.identity
    if (!this.#auth.state?.authenticated || !identity) throw new Error('Giriş gerekli')
    const ticket = this.#auth.ticket()
    // A deleted account cannot refresh its session. This fails without signing in again.
    await this.#auth.authorize()
    if (!this.#auth.isCurrent(ticket) || this.#auth.identity?.subject !== identity.subject) throw new Error('Oturum değişti')
    return {user: await this.#read(identity.subject), subject: identity.subject, ticket}
  }

  #request(user) {
    const requestedAt = time(first(user, REQUESTED))
    if (!requestedAt) return null
    return Object.freeze({status: 'pending', requestedAt, cancelBefore: time(first(user, CANCEL_BEFORE)) ?? null})
  }

  async #read(subject) {
    const user = await (await this.#call('GET')).json()
    if (!user || typeof user !== 'object' || user.id !== subject) throw new Error('Geçersiz hesap yanıtı')
    return user
  }

  #url() {
    const client = this.#client
    const base = accountOrigin(client)
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.token !== 'string' || !client.token) throw new Error('Giriş gerekli')
    return base + '/realms/' + encodeURIComponent(client.realm) + '/account'
  }

  // Keycloak Account REST API. It only reads or changes the token owner's account.
  async #call(method, body) {
    if (!this.#fetch) throw new Error('İstek işlevi bulunamadı')
    const url = this.#url()
    const headers = {Authorization: 'Bearer ' + this.#client.token, Accept: 'application/json'}
    if (body !== undefined) headers['Content-Type'] = 'application/json'
    let response
    try {
      response = await this.#fetch(url, {method, headers, credentials: 'omit', redirect: 'error',
        ...(body === undefined ? {} : {body: JSON.stringify(body)})})
    } catch {
      throw new Error('Kimlik sağlayıcı yanıt vermedi')
    }
    if (response?.status === 401 || response?.status === 403 || response?.status === 404) {
      throw new Error('Hesap bulunamadı')
    }
    if (!response?.ok) throw new Error('Kimlik sağlayıcı yanıt vermedi')
    return response
  }
}
