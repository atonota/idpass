// Corporate directory accounts that Keycloak imports through LDAP user federation.
// Only the account fields named here may come from the directory: the user name, the first
// and last name and the email. Every other directory attribute stays in the directory, so a
// directory-side admin flag or group never becomes a role or an attribute in Keycloak.
// The stable user key is the directory's own entry id (uuidLDAPAttribute, e.g. entryUUID).
// Keycloak keeps the same user, so the same token subject, while names and user names change.
// Passwords stay with the directory and are checked only by Keycloak, never by this module.
export const DIRECTORY_COMPONENT = 'org.keycloak.storage.UserStorageProvider'
export const DIRECTORY_MAPPER = 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper'
const SOURCES = Object.freeze({username: 'uid', firstName: 'givenname', lastName: 'sn', email: 'mail'})
export const DIRECTORY_FIELDS = Object.freeze(Object.keys(SOURCES))

const FIELD_SET = new Set(DIRECTORY_FIELDS)
const NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/

const first = value => Array.isArray(value) ? value[0] : value

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

function denied() {
  return new TypeError('İzinsiz dizin alanı')
}

// One directory value as plain text. Control characters and over-long values are refused.
function text(value) {
  const raw = first(value)
  if (typeof raw !== 'string' || /[\u0000-\u001f\u007f]/.test(raw)) return undefined
  const trimmed = raw.trim().replace(/\s+/g, ' ')
  return trimmed && trimmed.length <= 255 ? trimmed : undefined
}

export class DirectoryAccounts {
  #name
  #key
  #fields

  // name: the Keycloak user federation name. key: the directory attribute of the stable user key.
  // fields: {accountField: directoryAttribute}, for example {firstName: 'givenName'}.
  constructor({name = 'kurum-dizini', key, fields} = {}) {
    if (typeof name !== 'string' || !NAME.test(name)) throw new TypeError('Geçersiz dizin adı')
    if (typeof key !== 'string' || key.toLowerCase() !== 'entryuuid') throw new TypeError('Geçersiz dizin anahtarı')
    if (!isPlainObject(fields) || Object.keys(fields).length === 0) throw denied()
    const map = {}
    for (const [field, attribute] of Object.entries(fields)) {
      if (!FIELD_SET.has(field) || typeof attribute !== 'string' || attribute.toLowerCase() !== SOURCES[field]) throw denied()
      map[field] = attribute
    }
    if (!map.username) throw new TypeError('Dizin kullanıcı adı eşlenmeli')
    this.#name = name
    this.#key = key
    this.#fields = Object.freeze(map)
  }

  // Reads the federation of a Keycloak realm export, for example keycloak.json.
  // The federation must be read-only, must import users and must keep the stable key.
  // Any mapper other than a read-only attribute mapper for an allowed field is refused,
  // because role, group and hardcoded mappers would carry directory rights into Keycloak.
  static fromRealm(realm, name = 'kurum-dizini') {
    const list = realm?.components?.[DIRECTORY_COMPONENT]
    const component = Array.isArray(list) ? list.find(item => item?.name === name) : undefined
    if (!component || component.providerId !== 'ldap') throw new TypeError('Dizin bağlantısı bulunamadı')
    const config = component.config ?? {}
    const value = key => first(config[key])
    if (value('editMode') !== 'READ_ONLY' || value('importEnabled') !== 'true' ||
        value('syncRegistrations') !== 'false') {
      throw new TypeError('Dizin bağlantısı salt okunur olmalı')
    }
    const fields = {}
    const mappers = component.subComponents?.[DIRECTORY_MAPPER]
    for (const mapper of Array.isArray(mappers) ? mappers : []) {
      const settings = mapper?.config ?? {}
      const field = first(settings['user.model.attribute'])
      if (mapper?.providerId !== 'user-attribute-ldap-mapper' || !FIELD_SET.has(field) ||
          first(settings['read.only']) !== 'true' || Object.hasOwn(fields, field)) {
        throw denied()
      }
      fields[field] = first(settings['ldap.attribute'])
    }
    if (fields.username !== undefined && fields.username !== value('usernameLDAPAttribute')) throw denied()
    return new DirectoryAccounts({name, key: value('uuidLDAPAttribute'), fields})
  }

  get name() { return this.#name }
  get key() { return this.#key }
  get fields() { return this.#fields }

  // The directory owns these profile fields, so the app must not edit them.
  get owned() {
    const owned = Object.keys(this.#fields).filter(field => field !== 'username')
    if (owned.includes('firstName') || owned.includes('lastName')) owned.push('displayName')
    return Object.freeze(owned)
  }

  // Maps one directory entry by attribute name. LDAP attribute names ignore case.
  // Returns the stable key and the allowed account fields only. Every other attribute is dropped.
  map(entry) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw new TypeError('Geçersiz dizin kaydı')
    const byName = new Map(Object.keys(entry).map(attribute => [attribute.toLowerCase(), attribute]))
    const read = attribute => {
      const own = byName.get(attribute.toLowerCase())
      return own === undefined ? undefined : text(entry[own])
    }
    const key = read(this.#key)
    if (!key) throw new Error('Dizin kaydında kalıcı anahtar yok')
    const account = {}
    for (const [field, attribute] of Object.entries(this.#fields)) {
      const found = read(attribute)
      if (found !== undefined) account[field] = found
    }
    if (!account.username) throw new Error('Dizin kaydında kullanıcı adı yok')
    return Object.freeze({key, account: Object.freeze(account)})
  }
}

const ROLE_NAME = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/
const moveFailed = () => new Error('Aktarım kaynakla tutmuyor')
const sameAccount = (a, b) => {
  const keys = Object.keys(a)
  return keys.length === Object.keys(b).length && keys.every(field => a[field] === b[field])
}

// Writes one mapped person as an entry of the given directory, with that directory's own attribute names.
function entryFor(directory, {key, account}) {
  const entry = {[directory.key]: key}
  for (const [field, attribute] of Object.entries(directory.fields)) {
    if (account[field] !== undefined) entry[attribute] = account[field]
  }
  return entry
}

// Rehearses moving an approved sample directory to a separate organization and back.
// Runs on trial data only. It never writes to Keycloak or to a directory.
// People are matched only by the stable key. Two people with the same email stay two people.
// entries: the sample directory entries. from, to: the DirectoryAccounts of the two organizations.
// roles: {stableKey: ['role', ...]} for every person of the sample. Roles travel with the stable key.
// Returns {from, to, copy, people}. copy holds the target entries. Throws when anything differs.
export function rehearseDirectoryMove({entries, from, to, roles} = {}) {
  if (!(from instanceof DirectoryAccounts) || !(to instanceof DirectoryAccounts)) throw new TypeError('Geçersiz dizin bağlantısı')
  if (from === to || from.name === to.name) throw new TypeError('Hedef ayrı bir kurum olmalı')
  if (!Array.isArray(entries) || entries.length === 0) throw new TypeError('Geçersiz dizin kaydı')
  if (!isPlainObject(roles)) throw new TypeError('Geçersiz rol eşlemesi')

  const people = new Map()
  for (const entry of entries) {
    const person = from.map(entry)
    if (people.has(person.key)) throw new Error('Aynı kalıcı anahtar iki kez geçiyor')
    people.set(person.key, person)
  }
  const keys = Object.keys(roles)
  if (keys.length !== people.size || keys.some(key => !people.has(key) || !Array.isArray(roles[key]) ||
      roles[key].some(role => typeof role !== 'string' || !ROLE_NAME.test(role)))) {
    throw new TypeError('Geçersiz rol eşlemesi')
  }

  const copy = [...people.values()].map(person => entryFor(to, person))
  const result = []
  for (const entry of copy) {
    const moved = to.map(entry)
    const back = from.map(entryFor(from, moved))
    const original = people.get(back.key)
    if (!original || moved.key !== back.key || !sameAccount(original.account, moved.account) ||
        !sameAccount(original.account, back.account)) throw moveFailed()
    result.push(Object.freeze({key: back.key, account: back.account, roles: Object.freeze([...new Set(roles[back.key])].sort())}))
  }
  if (result.length !== people.size) throw moveFailed()
  return Object.freeze({from: from.name, to: to.name, copy: Object.freeze(copy.map(entry => Object.freeze(entry))), people: Object.freeze(result)})
}
