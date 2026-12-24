// Two organization trial for traffic separation (IP-S04).
// Organization A sends a heavy load. Organization B is measured at the same time.
// Requests go in process to a web standard handler, for example isolatedHandler() from isolation.mjs.
// Nothing is sent over a network. The request address must be a local trial address.
// Tokens are only passed through. They are never stored or reported.

// Upper bound for one trial: all requests of A and B together.
export const PROBE_LIMIT = 1000

const LOCAL_HOST = /^(localhost|127\.0\.0\.1|\[::1\]|[a-z0-9-]+(\.[a-z0-9-]+)*\.(test|localhost))$/i

const checkUrl = url => {
  let parsed
  try {
    parsed = new URL(url)
  } catch {
    throw new RangeError('Geçersiz deneme adresi')
  }
  if (!/^https?:$/.test(parsed.protocol) || !LOCAL_HOST.test(parsed.hostname)) {
    throw new RangeError('Deneme yalnız yerel adreste çalışır')
  }
  return parsed.href
}

const checkTenant = value => {
  if (typeof value?.tenant !== 'string' || value.tenant === '' || typeof value?.token !== 'string' || value.token === '') {
    throw new TypeError('Geçersiz deneme kurumu')
  }
  return value
}

const checkThreshold = threshold => {
  if (threshold === undefined || threshold === null) return null
  const {p95Ms, maxErrors = 0} = threshold
  if (!Number.isFinite(p95Ms) || p95Ms <= 0 || !Number.isInteger(maxErrors) || maxErrors < 0) {
    throw new TypeError('Geçersiz hizmet düzeyi eşiği')
  }
  return Object.freeze({p95Ms, maxErrors})
}

// Nearest rank percentile of sorted numbers.
const rank = (sorted, share) => sorted[Math.max(0, Math.ceil(share * sorted.length) - 1)]

// Reads which organization a successful answer belongs to. The default reads {tenant} from JSON.
const defaultOwner = async response => {
  try {
    const body = await response.clone().json()
    return typeof body?.tenant === 'string' ? body.tenant : null
  } catch {
    return null
  }
}

// Runs A and B at the same time and reports what was observed.
// threshold is the approved service level for B: {p95Ms, maxErrors}. Without it there is no verdict.
export async function probeTenants({
  handler, tenants, aRequests, bRequests, threshold,
  url = 'https://id.example.test/login', ownerOf = defaultOwner,
} = {}) {
  if (typeof handler !== 'function') throw new TypeError('Eksik istek işleyici')
  if (typeof ownerOf !== 'function') throw new TypeError('Eksik kurum okuyucu')
  const a = checkTenant(tenants?.a)
  const b = checkTenant(tenants?.b)
  if (a.tenant === b.tenant || a.token === b.token) throw new TypeError('İki ayrı kurum gerekli')
  for (const count of [aRequests, bRequests]) {
    if (!Number.isInteger(count) || count < 1) throw new RangeError('Geçersiz istek sayısı')
  }
  if (aRequests + bRequests > PROBE_LIMIT) throw new RangeError('İstek sayısı deneme sınırını aşıyor')
  const href = checkUrl(url)
  const limit = checkThreshold(threshold)

  const result = () => ({sent: 0, statuses: {}, errors: 0, durations: []})
  const seen = {a: result(), b: result()}
  let mixed = 0
  let unverified = 0

  const one = async (key, {tenant, token}) => {
    const entry = seen[key]
    entry.sent += 1
    const started = performance.now()
    let response
    try {
      response = await handler(new Request(href, {headers: {authorization: `Bearer ${token}`}}))
    } catch {
      entry.errors += 1
      entry.statuses.thrown = (entry.statuses.thrown ?? 0) + 1
      entry.durations.push(performance.now() - started)
      return
    }
    entry.durations.push(performance.now() - started)
    entry.statuses[response.status] = (entry.statuses[response.status] ?? 0) + 1
    // A is expected to meet its own limit (429). For B every answer other than 200 is an error.
    if (response.status !== 200 && !(key === 'a' && response.status === 429)) entry.errors += 1
    if (response.status === 200) {
      const owner = await ownerOf(response)
      if (owner === null) unverified += 1
      else if (owner !== tenant) mixed += 1
    }
  }

  // A's load and B's requests start together and interleave.
  const work = []
  const longest = Math.max(aRequests, bRequests)
  for (let i = 0; i < longest; i++) {
    if (i < aRequests) work.push(one('a', a))
    if (i < bRequests) work.push(one('b', b))
  }
  await Promise.all(work)

  const summary = ({sent, statuses, errors, durations}) => {
    const sorted = durations.toSorted((x, y) => x - y)
    return {
      sent, statuses, errors,
      latencyMs: {min: sorted[0], p50: rank(sorted, 0.5), p95: rank(sorted, 0.95), max: sorted.at(-1)},
    }
  }
  const report = {a: summary(seen.a), b: summary(seen.b), mixed, unverified, threshold: limit, verdict: null, note: ''}

  if (!limit) {
    report.note = 'Onaylı hizmet düzeyi eşiği yok. Ölçüm gösterildi, karar verilmedi.'
  } else {
    const loaded = report.a.statuses[200] > 0 && report.a.errors === 0
    const ok = loaded && mixed === 0 && unverified === 0 && report.b.errors <= limit.maxErrors && report.b.latencyMs.p95 <= limit.p95Ms
    report.verdict = ok ? 'pass' : 'fail'
    report.note = 'Karar verilen eşikle yerel deneme ortamında ölçüldü.'
  }
  return report
}
