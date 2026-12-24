// Limits how long the records of one organization are kept. Runs on the server, never in the browser.
// The organization approves a period in days. A legal decision may set the longest allowed period.
// The shorter of the two is used. A record under a hold (koruma kararı) is never removed.
// retention.mjs does the removal and rechecks holds at the moment of deletion.

import {createHash, randomUUID} from 'node:crypto'
import {mkdir, open, readFile, rename, rm} from 'node:fs/promises'
import {join} from 'node:path'
import {OrganizationEventRetention} from '../retention.mjs'

const MAX_DAYS = 3650
const ORGANIZATION = /^[\w.:-]{1,255}$/

const validDays = days => Number.isInteger(days) && days >= 1 && days <= MAX_DAYS

// Keycloak puts the organizations of a member in the "organization" claim.
// The claim is a list of aliases, or a map of alias to details when ids are added.
function organizationsOf(claims) {
  const value = claims.organization
  if (Array.isArray(value)) return value
  if (value && typeof value === 'object') return Object.keys(value)
  return []
}

async function readDays(read, organization) {
  let days
  try {
    days = await read(organization)
  } catch {
    throw new Error('Saklama kuralı okunamadı')
  }
  if (days === null || days === undefined) return null
  if (!validDays(days)) throw new TypeError('Geçersiz saklama süresi')
  return days
}

const EVENT_ID = /^[\w.:\-]{1,255}$/
const timeOf = value => Number.isSafeInteger(value) && value >= 0

function receiptError() { return new Error('Teslim kaydı okunamadı') }

// Checks one stored receipt. A receipt of another organization is never accepted.
function checkReceipt(entry, organization) {
  if (!entry || typeof entry !== 'object' || entry.organization !== organization || !timeOf(entry.exportedAt) ||
      !Number.isSafeInteger(entry.count) || entry.count < 0 ||
      !Array.isArray(entry.removed) || !entry.removed.every(id => typeof id === 'string' && EVENT_ID.test(id)) ||
      !Array.isArray(entry.retained) || !entry.retained.every(item => item && typeof item.id === 'string' &&
        EVENT_ID.test(item.id) && (item.retainUntil === null || timeOf(item.retainUntil)))) {
    throw receiptError()
  }
  return entry
}

// Keeps the contract delivery receipts on disk, so they survive a server restart.
// Each organization has its own file. The file name is a hash, so a name can never leave the directory.
// A receipt holds the organization, the time, the count and event ids. It never holds event contents.
// Each retained event keeps its release time (retainUntil). The remaining time is computed when it is read.
// A retainUntil of null means a hold without a deadline.
// The service writes one organization at a time. Writes go to a temporary file and then replace the old file.
export class FileContractDeliveries {
  #directory

  constructor({directory} = {}) {
    if (typeof directory !== 'string' || directory === '') throw new TypeError('Geçersiz teslim kaydı klasörü')
    this.#directory = directory
  }

  #file(organization) {
    return join(this.#directory, `${createHash('sha256').update(organization).digest('hex')}.json`)
  }

  // Returns the stored receipts of one organization. A missing file means no delivery yet.
  async list(organization) {
    let text
    try {
      text = await readFile(this.#file(organization), 'utf8')
    } catch (error) {
      if (error?.code === 'ENOENT') return []
      throw receiptError()
    }
    let data
    try {
      data = JSON.parse(text)
    } catch {
      throw receiptError()
    }
    if (data?.organization !== organization || !Array.isArray(data.deliveries)) throw receiptError()
    return data.deliveries.map(entry => checkReceipt(entry, organization))
  }

  // Adds the receipt that MemoryOrganizationEvents.closeContract returns.
  async add(delivery) {
    const {organization, exportedAt} = delivery ?? {}
    if (typeof organization !== 'string' || !ORGANIZATION.test(organization) || !timeOf(exportedAt) ||
        !Array.isArray(delivery.retained)) throw new TypeError('Geçersiz teslim kaydı')
    const entry = checkReceipt({
      organization, exportedAt, count: delivery.count, removed: [...delivery.removed],
      retained: delivery.retained.map(({id, remainingMs}) => ({
        id, retainUntil: remainingMs === null ? null : exportedAt + remainingMs,
      })),
    }, organization)
    const deliveries = [...await this.list(organization), entry]
    const target = this.#file(organization)
    const temporary = join(this.#directory, `.${randomUUID()}.tmp`)
    try {
      await mkdir(this.#directory, {recursive: true, mode: 0o700})
      const handle = await open(temporary, 'wx', 0o600)
      try {
        await handle.writeFile(JSON.stringify({organization, deliveries}))
        await handle.sync()
      } finally {
        await handle.close()
      }
      await rename(temporary, target)
    } catch {
      await rm(temporary, {force: true}).catch(() => {})
      throw new Error('Teslim kaydı yazılamadı')
    }
  }
}

// verifyAccessToken(token) is the server's trusted check of a Keycloak access token:
// signature, expiry and token type. It resolves to the verified claims.
// approved.days(organization)   the period the organization approved, or null when there is none
// legal.maxDays(organization)   the longest period the legal decision allows, or null when there is no limit
// events, holds                 the record store and hold store, the same ones retention.mjs uses
// deliveries                    optional durable receipt store, for example FileContractDeliveries
export class RecordRetentionLimit {
  #verify
  #authorizeRetention
  #authorizeContractExport
  #issuer
  #audience
  #role
  #approved
  #legal
  #events
  #holds
  #deliveries
  #now
  #running = new Map()

  constructor({authorizeRetention, authorizeContractExport, verifyAccessToken, issuer, audience, role = 'retention-admin', approved, legal, events, holds, deliveries, now = Date.now} = {}) {
    if (typeof verifyAccessToken !== 'function') throw new TypeError('Geçersiz oturum doğrulayıcı')
    if (typeof issuer !== 'string' || issuer === '') throw new TypeError('Geçersiz kimlik kaynağı')
    if (typeof audience !== 'string' || audience === '') throw new TypeError('Geçersiz hedef uygulama')
    if (typeof role !== 'string' || role === '') throw new TypeError('Geçersiz yetki adı')
    if (typeof approved?.days !== 'function') throw new TypeError('Eksik onaylı süre deposu')
    if (typeof legal?.maxDays !== 'function') throw new TypeError('Eksik yasal karar deposu')
    if (typeof events?.older !== 'function' || typeof events?.removeExpired !== 'function') throw new TypeError('Eksik kayıt deposu')
    if (typeof holds?.active !== 'function') throw new TypeError('Eksik koruma kararları')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    if (deliveries !== undefined && (typeof deliveries?.add !== 'function' || typeof deliveries?.list !== 'function')) {
      throw new TypeError('Eksik teslim kayıt deposu')
    }
    if (typeof authorizeRetention !== 'function') throw new TypeError('Kurum yetkisi denetlenemedi')
    this.#authorizeRetention = authorizeRetention
    this.#authorizeContractExport = authorizeContractExport
    this.#verify = verifyAccessToken
    this.#issuer = issuer
    this.#audience = audience
    this.#role = role
    this.#approved = approved
    this.#legal = legal
    this.#events = events
    this.#holds = holds
    this.#deliveries = deliveries
    this.#now = now
  }

  // The organization comes from the request, but it must be in the verified token.
  // The caller also needs the retention role of this application.
  async #authorize({token, organization} = {}) {
    if (typeof token !== 'string' || token === '') throw new TypeError('Geçersiz oturum')
    if (typeof organization !== 'string' || !ORGANIZATION.test(organization)) throw new TypeError('Geçersiz kurum')
    let claims
    try {
      claims = await this.#verify(token)
    } catch {
      throw new Error('Oturum doğrulanamadı')
    }
    if (!claims || typeof claims !== 'object' || claims.iss !== this.#issuer) throw new Error('Oturum doğrulanamadı')
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    if (!audiences.includes(this.#audience)) throw new Error('Oturum doğrulanamadı')
    const roles = claims.resource_access?.[this.#audience]?.roles
    if (!Array.isArray(roles) || !roles.includes(this.#role)) throw new Error('Bu işlem için yetki yok')
    const scope = organizationsOf(claims)
    if (typeof claims.sub !== 'string' || !claims.sub.trim() || scope.length !== 1 || scope[0] !== organization) {
      throw new Error('Bu kurum için yetki yok')
    }
    // The server resolves the admin grant for this exact tenant and subject.
    if (await this.#authorizeRetention({subject: claims.sub, organization}) !== true) {
      throw new Error('Bu kurum için yetki yok')
    }
    return {organization, subject: claims.sub}
  }

  // Runs one organization at a time in this process. A durable store must also delete in one transaction.
  async #exclusive(organization, work) {
    const previous = this.#running.get(organization) ?? Promise.resolve()
    const current = previous.then(work)
    const tail = current.catch(() => {})
    this.#running.set(organization, tail)
    try {
      return await current
    } finally {
      if (this.#running.get(organization) === tail) this.#running.delete(organization)
    }
  }

  // The server checks the closing contract and the recipient's export grant.
  async closeContract(request) {
    const {organization, subject} = await this.#authorize(request)
    return this.#exclusive(organization, async () => {
      if (await this.#authorizeContractExport?.({organization, subject}) !== true) {
        throw new Error('Teslim için yetki yok')
      }
      const days = await this.#days(organization)
      if (days === null) throw new Error('Onaylı saklama süresi yok')
      const result = await this.#events.closeContract({organization, days, holds: this.#holds, now: this.#now()})
      // The events are already removed here. A failed write is reported, so the receipt can be kept by hand.
      if (this.#deliveries) await this.#deliveries.add(result.delivery)
      return result
    })
  }

  // Reads the stored delivery receipts of one organization, for example after a restart.
  // remainingMs is the time left until the release time. It is null for a hold without a deadline.
  async deliveries(request) {
    const {organization} = await this.#authorize(request)
    if (!this.#deliveries) throw new Error('Teslim kayıt deposu yok')
    const now = this.#now()
    const stored = await this.#exclusive(organization, () => this.#deliveries.list(organization))
    return {organization, deliveries: stored.map(entry => ({
      ...entry,
      retained: entry.retained.map(({id, retainUntil}) => ({
        id, retainUntil, remainingMs: retainUntil === null ? null : Math.max(0, retainUntil - now),
      })),
    }))}
  }

  async #days(organization) {
    const approved = await readDays(this.#approved.days.bind(this.#approved), organization)
    const legal = await readDays(this.#legal.maxDays.bind(this.#legal), organization)
    return approved === null || legal === null ? approved : Math.min(approved, legal)
  }

  // Returns {organization, days, cutoff, removed, held}.
  // The rules are read again inside the lock. If one cannot be read, nothing is removed.
  async apply(request) {
    const {organization} = await this.#authorize(request)
    return this.#exclusive(organization, async () => {
      const days = await this.#days(organization)
      if (days === null) return {organization, days: null, cutoff: null, removed: [], held: []}
      const retention = new OrganizationEventRetention({
        events: this.#events, holds: this.#holds, policies: {[organization]: days}, now: this.#now,
      })
      const [entry] = await retention.apply()
      return {organization, days, cutoff: entry.cutoff, removed: entry.removed, held: entry.held}
    })
  }
}
