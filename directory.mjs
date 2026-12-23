// Corporate directory accounts that Keycloak imports through LDAP user federation.
// Only the account fields named here may come from the directory: the user name, the first
// and last name and the email. Every other directory attribute stays in the directory, so a
// directory-side admin flag or group never becomes a role or an attribute in Keycloak.
// The stable user key is the directory's own entry id (uuidLDAPAttribute, e.g. entryUUID).
// Keycloak keeps the same user, so the same token subject, while names and user names change.
// Passwords stay with the directory and are checked only by Keycloak, never by this module.
export const DIRECTORY_COMPONENT = 'org.keycloak.storage.UserStorageProvider'
export const DIRECTORY_MAPPER = 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper'
export const DIRECTORY_FIELDS = Object.freeze(['username', 'firstName', 'lastName', 'email'])

const FIELD_SET = new Set(DIRECTORY_FIELDS)
const ATTRIBUTE = /^[A-Za-z][A-Za-z0-9-]{0,63}$/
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
    if (typeof key !== 'string' || !ATTRIBUTE.test(key)) throw new TypeError('Geçersiz dizin anahtarı')
    if (!isPlainObject(fields) || Object.keys(fields).length === 0) throw denied()
    const map = {}
    for (const [field, attribute] of Object.entries(fields)) {
      if (!FIELD_SET.has(field) || typeof attribute !== 'string' || !ATTRIBUTE.test(attribute)) throw denied()
      if (attribute.toLowerCase() === key.toLowerCase()) throw denied()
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
