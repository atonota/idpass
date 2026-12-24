// Completes the monthly usage totals of one organization after an interruption.
// Runs as a server job, never in the browser.
//
// The usage source keeps the events of each organization in one numbered order: 1, 2, 3 and so on.
// The store keeps the totals and the read position of an organization as one record.
// Both are saved in one atomic step, so the position can never move ahead of the totals.
// A resumed run reads on from the saved position. An event at or below that position is
// already counted and is never counted again.
//
// Nothing here estimates a fee or fills a missing period. A gap in the numbers stops the run.
// A summary keeps only month, application and units. It never keeps a user, a token or an address.

const TENANT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const APPLICATION = /^[A-Za-z0-9][\w.:-]{0,254}$/
const MONTH = /^\d{4}-(0[1-9]|1[0-2])$/
// Strict UTC instant. A time without a zone would be read as local time.
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/
const SCOPE = 'idpass:usage-replay'
const MAX_BATCH = 1000
// Two runs at the same time may each lose a few saves. More than this is not a normal race.
const MAX_CONFLICTS = 5

// The largest number of units one event may carry.
export const MAX_UNITS = 1_000_000

const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value)

function positive(value, message, max = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < 1 || value > max) throw new TypeError(message)
  return value
}

function monthOf(at) {
  if (typeof at !== 'string' || !INSTANT.test(at)) return null
  const ms = Date.parse(at)
  // A day that does not exist, such as 30 February, must not roll over to another day.
  if (!Number.isFinite(ms) || new Date(ms).toISOString().slice(0, 19) !== at.slice(0, 19)) return null
  return at.slice(0, 7)
}

// Saved totals: {'2026-12': {'<application>': <units>}}. A broken record is never read as an empty one.
function readTotals(raw, position) {
  if (!isRecord(raw)) throw new Error('Geçersiz kullanım kaydı')
  const totals = new Map()
  // Each numbered event contributes at least one unit to exactly one bucket.
  const events = BigInt(position)
  const limit = BigInt(MAX_UNITS)
  let sum = 0n
  let minimumEvents = 0n
  for (const [month, applications] of Object.entries(raw)) {
    if (!MONTH.test(month) || !isRecord(applications)) throw new Error('Geçersiz kullanım kaydı')
    const row = new Map()
    for (const [application, units] of Object.entries(applications)) {
      if (!APPLICATION.test(application) || !Number.isSafeInteger(units) || units < 1) {
        throw new Error('Geçersiz kullanım kaydı')
      }
      sum += BigInt(units)
      minimumEvents += (BigInt(units) + limit - 1n) / limit
      row.set(application, units)
    }
    if (!row.size) throw new Error('Geçersiz kullanım kaydı')
    totals.set(month, row)
  }
  if (sum < events || sum > events * limit || minimumEvents > events) {
    throw new Error('Geçersiz kullanım kaydı')
  }
  return totals
}

function writeTotals(totals) {
  const months = [...totals.keys()].sort()
  return Object.freeze(Object.fromEntries(months.map(month => {
    const row = totals.get(month)
    const applications = [...row.keys()].sort()
    return [month, Object.freeze(Object.fromEntries(applications.map(application => [application, row.get(application)])))]
  })))
}

function copyTotals(totals) {
  return new Map([...totals].map(([month, row]) => [month, new Map(row)]))
}

// Server side replay of usage events.
//
// verifyServiceToken(token, {issuer, audience}) checks the Keycloak service token's
// signature, issuer, audience, expiry and token type. It returns {iss, aud, azp, scope, idp_tenant}.
// The audience names this API. The authorized client (azp) names its caller.
// The organization comes from these claims only.
//
// applicationsOf(tenant) is the server's trusted registry. It resolves to the application ids of
// that organization.
//
// source.read({tenant, after, limit}) resolves to at most limit events of that organization with
// sequence > after, in order: {tenant, sequence, application, units, at}.
//
// store.load({tenant}) resolves to null or {tenant, position, totals}.
// store.commit({tenant, expected, position, totals}) saves the totals and the position in one atomic
// step, only while the saved position is still expected. It resolves to true when saved and to false
// when another run has moved the position.
export class UsageReplay {
  #verify
  #issuer
  #audience
  #clients
  #applicationsOf
  #source
  #store
  #batchSize
  #maxBatches

  constructor({verifyServiceToken, issuer, audience, clients, applicationsOf, source, store, batchSize = 100, maxBatches = 100} = {}) {
    if (typeof verifyServiceToken !== 'function') throw new TypeError('Geçersiz yetki doğrulayıcı')
    if (typeof issuer !== 'string' || issuer === '') throw new TypeError('Geçersiz kimlik sağlayıcı')
    if (typeof audience !== 'string' || !audience.trim()) throw new TypeError('Geçersiz hizmet hedefi')
    if (!Array.isArray(clients) || clients.length === 0 ||
        !clients.every(client => typeof client === 'string' && client !== '')) {
      throw new TypeError('Geçersiz sunucu uygulaması')
    }
    if (typeof applicationsOf !== 'function') throw new TypeError('Geçersiz uygulama kaydı')
    if (typeof source?.read !== 'function') throw new TypeError('Geçersiz kullanım kaynağı')
    if (typeof store?.load !== 'function' || typeof store?.commit !== 'function') {
      throw new TypeError('Geçersiz kullanım kaydı bağlantısı')
    }
    this.#batchSize = positive(batchSize, 'Geçersiz okuma boyutu', MAX_BATCH)
    this.#maxBatches = positive(maxBatches ?? 100, 'Geçersiz okuma sınırı')
    this.#verify = verifyServiceToken
    this.#issuer = issuer
    this.#audience = audience
    this.#clients = new Set(clients)
    this.#applicationsOf = applicationsOf
    this.#source = source
    this.#store = store
  }

  // The organization comes from the verified token only. An organization the caller names must be the same one.
  async #caller(input) {
    if (!isRecord(input) || typeof input.token !== 'string' || input.token === '') throw new TypeError('Geçersiz yetki')
    let claims
    try {
      claims = await this.#verify(input.token, {issuer: this.#issuer, audience: this.#audience})
    } catch {
      throw new Error('Yetki doğrulanamadı')
    }
    if (!isRecord(claims) || claims.iss !== this.#issuer || !this.#clients.has(claims.azp)) {
      throw new Error('Yetki doğrulanamadı')
    }
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud]
    if (!audiences.includes(this.#audience) || !audiences.every(item => typeof item === 'string' && item !== '')) {
      throw new Error('Yetki doğrulanamadı')
    }
    const scopes = typeof claims.scope === 'string' ? claims.scope.split(' ') : []
    if (!scopes.includes(SCOPE)) throw new Error('Yetki doğrulanamadı')
    const tenant = claims.idp_tenant
    if (typeof tenant !== 'string' || !TENANT.test(tenant)) throw new Error('Yetki doğrulanamadı')
    if (input.tenant !== undefined && input.tenant !== tenant) throw new Error('Başka kurum için işlem yapılamaz')
    return tenant
  }

  async #applications(tenant) {
    let list
    try {
      list = await this.#applicationsOf(tenant)
    } catch {
      throw new Error('Uygulama kaydı okunamadı')
    }
    if (!Array.isArray(list) || !list.every(id => typeof id === 'string' && APPLICATION.test(id))) {
      throw new Error('Uygulama kaydı okunamadı')
    }
    return new Set(list)
  }

  async #load(tenant) {
    let saved
    try {
      saved = await this.#store.load({tenant})
    } catch {
      throw new Error('Kullanım kaydı okunamadı')
    }
    if (saved === null) return {position: 0, totals: new Map()}
    if (!isRecord(saved) || saved.tenant !== tenant || !Number.isSafeInteger(saved.position) || saved.position < 0) {
      throw new Error('Geçersiz kullanım kaydı')
    }
    return {position: saved.position, totals: readTotals(saved.totals, saved.position)}
  }

  // Checks one new event and returns its month, application and units.
  #usage(event, tenant, applications) {
    if (!isRecord(event)) throw new Error('Geçersiz kullanım olayı')
    if (event.tenant !== tenant) throw new Error('Başka kurumun kullanım olayı geldi')
    if (typeof event.application !== 'string' || !applications.has(event.application)) {
      throw new Error('Uygulama bu kuruma kayıtlı değil')
    }
    const month = monthOf(event.at)
    const units = event.units
    if (month === null || !Number.isSafeInteger(units) || units < 1 || units > MAX_UNITS) {
      throw new Error('Geçersiz kullanım olayı')
    }
    return {month, application: event.application, units}
  }

  // input is {token, tenant?}. Returns {tenant, status, position, processed}.
  // status is 'done' when no new event is left, 'gap' when a number is missing,
  // and 'more' when the batch limit of this run was reached.
  async run(input) {
    const tenant = await this.#caller(input)
    const applications = await this.#applications(tenant)
    const report = (status, position, processed) => Object.freeze({tenant, status, position, processed})
    let state = await this.#load(tenant)
    let processed = 0
    let conflicts = 0
    let batches = 0

    while (batches < this.#maxBatches) {
      let events
      try {
        events = await this.#source.read({tenant, after: state.position, limit: this.#batchSize})
      } catch {
        // The error text may name a server or an address. Only a fixed message is reported.
        throw new Error('Kullanım kaynağı yanıt vermedi')
      }
      if (!Array.isArray(events) || events.length > this.#batchSize) throw new Error('Geçersiz kullanım olayı')

      const totals = copyTotals(state.totals)
      let position = state.position
      let gap = false
      for (const event of events) {
        const sequence = event?.sequence
        if (!Number.isSafeInteger(sequence) || sequence < 1) throw new Error('Geçersiz kullanım olayı')
        // Counted already, in this batch or in an earlier run.
        if (sequence <= position) continue
        if (sequence !== position + 1) {
          gap = true
          break
        }
        const {month, application, units} = this.#usage(event, tenant, applications)
        if (!totals.has(month)) totals.set(month, new Map())
        const row = totals.get(month)
        const sum = (row.get(application) ?? 0) + units
        if (!Number.isSafeInteger(sum)) throw new Error('Kullanım toplamı sınırı aştı')
        row.set(application, sum)
        position = sequence
      }

      if (position === state.position) return report(gap ? 'gap' : 'done', position, processed)

      let saved
      try {
        saved = await this.#store.commit({tenant, expected: state.position, position, totals: writeTotals(totals)})
      } catch {
        throw new Error('Kullanım kaydı yazılamadı')
      }
      if (saved === false) {
        // Another run saved first. Read its record again and go on from there.
        if (++conflicts > MAX_CONFLICTS) throw new Error('Kullanım kaydı başka bir işle yarıştı')
        state = await this.#load(tenant)
        continue
      }
      if (saved !== true) throw new Error('Kullanım kaydı yazılamadı')

      processed += position - state.position
      batches++
      state = {position, totals}
      if (gap) return report('gap', position, processed)
    }
    return report('more', state.position, processed)
  }
}
