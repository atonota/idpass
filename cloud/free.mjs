// Starts a new customer project on the free plan without any card data.
// The free start opens login, a required second factor and a trial environment.
// The plan is always set by the server. The request can never choose a plan or open a paid feature.
// Card data in the request is refused, so it is never passed on or stored.
// A paid feature needs an administrator acceptance through consent.mjs. Here it is only listed as declined.

import {randomUUID} from 'node:crypto'

const BINDING = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/
const SEGMENT = /^[A-Za-z0-9._~-]+$/
// Also a valid Keycloak realm name after the idpass- prefix.
const PROJECT = /^[a-z][a-z0-9-]{2,39}$/
const FEATURE = /^[a-z][a-z0-9-]{0,39}$/
const CARD_FIELD = /card|kart|cvc|cvv|iban|expiry|^pan$/i
const ALLOWED_FIELDS = new Set(['project', 'features'])
const MAX_FEATURES = 20
const FREE_PLAN = 'free'
const UNCLEAR = 'Proje kaydı doğrulanamadı'
const NO_LOGIN = 'Giriş açılamadı'
const NO_FACTOR = 'İkinci doğrulama açılamadı'
const NO_IDP = 'Kimlik sağlayıcı yanıt vermedi'

export const FREE_FEATURES = Object.freeze(['login', 'second-factor', 'sandbox'])

export const PROJECTS_TABLE_SQL = `CREATE TABLE IF NOT EXISTS idpass_projects (
  project text PRIMARY KEY,
  owner text NOT NULL,
  plan text NOT NULL,
  realm_binding uuid NOT NULL
);
ALTER TABLE idpass_projects ADD COLUMN IF NOT EXISTS realm_binding uuid`
const INSERT_SQL = 'INSERT INTO idpass_projects (project, owner, plan, realm_binding) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING'
const SELECT_SQL = 'SELECT owner, plan, realm_binding FROM idpass_projects WHERE project = $1'

function segment(value, message) {
  if (typeof value !== 'string' || value.length > 128 || !SEGMENT.test(value) || value === '.' || value === '..') throw new Error(message)
  return value
}

function project(value) {
  if (typeof value !== 'string' || !PROJECT.test(value)) throw new Error('Geçersiz proje adı')
  return value
}

function httpsUrl(value) {
  if (typeof value !== 'string') return null
  try {
    const url = new URL(value)
    if (url.protocol !== 'https:' || url.username || url.password) return null
    return url.href
  } catch {
    return null
  }
}

function stored(value) {
  if (!value || typeof value !== 'object' || typeof value.created !== 'boolean') throw new Error(UNCLEAR)
  // Legacy rows without an independently verified binding must never adopt an existing realm.
  if (typeof value.binding !== 'string' || !BINDING.test(value.binding)) throw new Error(UNCLEAR)
  return Object.freeze({created: value.created, binding: value.binding, owner: segment(value.owner, UNCLEAR), plan: segment(value.plan, UNCLEAR)})
}

// PostgreSQL store. query(text, values) is a pg style client call, for example pg Pool.query.
// Run PROJECTS_TABLE_SQL once when the database is prepared.
export class SqlProjects {
  #query

  constructor({query} = {}) {
    if (typeof query !== 'function') throw new TypeError('Geçersiz veritabanı bağlantısı')
    this.#query = query
  }

  // Creates the project once. Returns who owns it and on which plan.
  async createOnce({project: name, owner, plan} = {}) {
    if (plan !== FREE_PLAN) throw new Error('Geçersiz plan')
    const values = [project(name), segment(owner, 'Geçersiz kullanıcı'), plan, randomUUID()]
    const inserted = await this.#query(INSERT_SQL, values)
    if (inserted?.rowCount === 1) return stored({created: true, owner: values[1], plan, binding: values[3]})
    if (inserted?.rowCount !== 0) throw new Error(UNCLEAR)
    const found = await this.#query(SELECT_SQL, [values[0]])
    if (!Array.isArray(found?.rows) || found.rows.length !== 1) throw new Error(UNCLEAR)
    return stored({created: false, owner: found.rows[0]?.owner, plan: found.rows[0]?.plan, binding: found.rows[0]?.realm_binding})
  }
}

// Keycloak admin REST adapter. Each project gets its own realm named idpass-<project>.
// token() returns a short lived admin access token, for example from a service account client.
// fetch is the global fetch in production.
export class KeycloakProjectAccess {
  #base
  #token
  #fetch

  constructor({baseUrl, token, fetch: request = globalThis.fetch} = {}) {
    const base = httpsUrl(baseUrl)
    if (!base || new URL(base).search || new URL(base).hash) throw new TypeError('Geçersiz kimlik sağlayıcı adresi')
    if (typeof token !== 'function') throw new TypeError('Geçersiz yönetici anahtarı kaynağı')
    if (typeof request !== 'function') throw new TypeError('Geçersiz istemci')
    this.#base = base.endsWith('/') ? base : `${base}/`
    this.#token = token
    this.#fetch = request
  }

  async #call(method, path, body) {
    let access
    try {
      access = await this.#token()
    } catch {
      throw new Error(NO_IDP)
    }
    if (typeof access !== 'string' || access.length === 0) throw new Error(NO_IDP)
    const headers = {authorization: `Bearer ${access}`}
    if (body !== undefined) headers['content-type'] = 'application/json'
    try {
      return await this.#fetch(new URL(path, this.#base).href, {method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'error'})
    } catch {
      throw new Error(NO_IDP)
    }
  }

  async #read(path, message) {
    const response = await this.#call('GET', path)
    if (response?.status !== 200) throw new Error(message)
    try {
      return await response.json()
    } catch {
      throw new Error(message)
    }
  }

  async #ownedRealm(path, realm, binding) {
    const found = await this.#read(path, NO_LOGIN)
    if (found?.realm !== realm || found.attributes?.idpassProjectBinding !== binding ||
        typeof found.enabled !== 'boolean') throw new Error(NO_LOGIN)
    return found
  }

  async enableLogin({project: name, binding} = {}) {
    if (typeof binding !== 'string' || !BINDING.test(binding)) throw new Error(NO_LOGIN)
    const realm = `idpass-${project(name)}`
    const path = `admin/realms/${realm}`
    const attributes = {idpassProjectBinding: binding}
    const created = await this.#call('POST', 'admin/realms', {realm, enabled: false, attributes})
    if (created?.status !== 201 && created?.status !== 409) throw new Error(NO_LOGIN)
    // A name collision alone never authorizes a write, including on a retry.
    await this.#ownedRealm(path, realm, binding)
    await this.#requireSecondFactor(path)
    const current = await this.#ownedRealm(path, realm, binding)
    if (!current.enabled) {
      const updated = await this.#call('PUT', path, {enabled: true})
      if (updated?.status !== 204 && updated?.status !== 200) throw new Error(NO_LOGIN)
      if (!(await this.#ownedRealm(path, realm, binding)).enabled) throw new Error(NO_LOGIN)
    }
    return Object.freeze({project: name, enabled: true, required: true})
  }

  async #requireSecondFactor(realmPath) {
    const path = `${realmPath}/authentication/required-actions/CONFIGURE_TOTP`
    const action = {alias: 'CONFIGURE_TOTP', name: 'Configure OTP', providerId: 'CONFIGURE_TOTP', enabled: true, defaultAction: true}
    const updated = await this.#call('PUT', path, action)
    if (updated?.status !== 204 && updated?.status !== 200) throw new Error(NO_FACTOR)
    const found = await this.#read(path, NO_FACTOR)
    if (found?.alias !== 'CONFIGURE_TOTP' || found.providerId !== 'CONFIGURE_TOTP' || found?.enabled !== true || found?.defaultAction !== true) throw new Error(NO_FACTOR)
  }
}

// store is SqlProjects in production: createOnce({project, owner, plan}).
// access is KeycloakProjectAccess in production: enableLogin({project, binding}) requires OTP before activation.
// sandbox.open({project}) opens the trial environment and returns {project, url} with an https address.
export class FreeStart {
  #store
  #access
  #sandbox

  constructor({store, access, sandbox} = {}) {
    if (!store || typeof store.createOnce !== 'function') throw new TypeError('Geçersiz proje deposu')
    if (!access || typeof access.enableLogin !== 'function') throw new TypeError('Geçersiz kimlik sağlayıcı')
    if (!sandbox || typeof sandbox.open !== 'function') throw new TypeError('Geçersiz deneme ortamı')
    this.#store = store
    this.#access = access
    this.#sandbox = sandbox
  }

  // ownerId comes from the verified Keycloak session. request is the untrusted body: {project, features?}.
  async start({ownerId, request} = {}) {
    const owner = segment(ownerId, 'Geçersiz kullanıcı')
    if (!request || typeof request !== 'object' || Array.isArray(request)) throw new Error('Geçersiz istek')
    const fields = Object.keys(request)
    if (fields.some(field => CARD_FIELD.test(field))) throw new Error('Kart bilgisi alınmaz')
    if (fields.includes('plan')) throw new Error('Plan istemciden seçilemez')
    const unknown = fields.find(field => !ALLOWED_FIELDS.has(field))
    if (unknown !== undefined) throw new Error(`Beklenmeyen alan: ${unknown.slice(0, 40)}`)
    const name = project(request.project)
    const requested = request.features ?? []
    if (!Array.isArray(requested) || requested.length > MAX_FEATURES || !requested.every(item => typeof item === 'string' && FEATURE.test(item))) {
      throw new Error('Geçersiz özellik listesi')
    }
    const declined = [...new Set(requested.filter(item => !FREE_FEATURES.includes(item)))]

    let saved
    try {
      saved = stored(await this.#store.createOnce(Object.freeze({project: name, owner, plan: FREE_PLAN})))
    } catch (error) {
      if (error?.message === UNCLEAR) throw error
      throw new Error('Proje deposu yanıt vermedi')
    }
    if (saved.owner !== owner) throw new Error('Proje adı kullanımda')
    if (saved.plan !== FREE_PLAN) throw new Error(UNCLEAR)

    const login = await this.#step(() => this.#access.enableLogin(Object.freeze({project: name, binding: saved.binding})))
    if (login?.project !== name || login?.enabled !== true) throw new Error(NO_LOGIN)
    if (login.required !== true) throw new Error(NO_FACTOR)

    let trial
    try {
      trial = await this.#sandbox.open(Object.freeze({project: name}))
    } catch {
      throw new Error('Deneme ortamı yanıt vermedi')
    }
    const url = httpsUrl(trial?.url)
    if (trial?.project !== name || !url) throw new Error('Deneme ortamı açılamadı')

    return Object.freeze({
      status: saved.created ? 'started' : 'resumed',
      project: name,
      plan: FREE_PLAN,
      login: true,
      secondFactor: true,
      sandbox: Object.freeze({url}),
      features: FREE_FEATURES,
      declined: Object.freeze(declined),
    })
  }

  async #step(action) {
    try {
      return await action()
    } catch (error) {
      if (error?.message === NO_LOGIN || error?.message === NO_FACTOR) throw error
      throw new Error(NO_IDP)
    }
  }
}
