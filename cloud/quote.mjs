// Approved first idpass price quote. All amounts are USD cents.
const FREE_RETAINED_USERS = 10000
const USERS_PER_CENT = 5 // 2 dollars per 1000 accounts = 0.2 cents per account
const BRANDING_CENTS = 1900
const CONNECTION_CENTS = 4900
// Only items in the approved price list may be quoted. Anything else is refused, never dropped silently.
const APPROVED_ITEMS = new Set(['retainedUsers', 'branding', 'connections'])

function count(name, value) {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`${name} must be a non-negative safe integer`)
  }
  return value
}

function safeCents(name, value) {
  if (!Number.isSafeInteger(value)) throw new RangeError(`${name} exceeds the safe integer range`)
  return value
}

export function quoteMonthly(input) {
  if (input === null || typeof input !== 'object') throw new TypeError('quote input must be an object')
  for (const key of Reflect.ownKeys(input)) {
    if (!APPROVED_ITEMS.has(key)) throw new TypeError(`${String(key)} is not an approved quote item`)
  }
  const {retainedUsers, branding, connections} = input
  count('retainedUsers', retainedUsers)
  count('connections', connections)
  if (typeof branding !== 'boolean') throw new TypeError('branding must be a boolean')

  const billable = Math.max(0, retainedUsers - FREE_RETAINED_USERS)
  // billable / 5 rounded to the nearest cent. A fraction of exactly .5 cannot occur.
  const usageCents = Math.floor((billable + 2) / USERS_PER_CENT)
  const brandingCents = branding ? BRANDING_CENTS : 0
  const connectionCents = safeCents('connectionCents', connections * CONNECTION_CENTS)
  const totalCents = safeCents('totalCents', usageCents + brandingCents + connectionCents)
  return {usageCents, brandingCents, connectionCents, totalCents}
}
