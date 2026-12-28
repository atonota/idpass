// Login record retention rules for a Keycloak realm (realm file or live realm).
import {EVENT_READ_ROLES, LOGIN_EVENTS_EXPIRATION_SECONDS, LOGIN_EVENT_READERS, isPlainObject, roleNames} from './config-audit-rules.mjs'

// Checks a Keycloak realm (the realm file or the live realm) for the login record rules.
// Login events stay 25 months with IP address and time. Admin events never stay longer.
// Event details stay out of admin events, and only the listed service accounts read events.
// Keycloak itself never writes the password, the code or a token into a login event.
export class LoginEventRetentionAudit {
  static problems(realm) {
    if (!isPlainObject(realm)) return ['Geçersiz kimlik alanı yapılandırması']
    const problems = []
    if (realm.eventsEnabled !== true) problems.push('Giriş kayıtları kapalı')
    const expiration = realm.eventsExpiration
    if (!Number.isInteger(expiration) || expiration < LOGIN_EVENTS_EXPIRATION_SECONDS) {
      problems.push('Giriş kayıtları 25 aydan kısa saklanıyor')
    } else if (expiration > LOGIN_EVENTS_EXPIRATION_SECONDS) {
      problems.push('Giriş kayıtları 25 aydan uzun saklanıyor')
    }
    const types = roleNames(realm.enabledEventTypes)
    for (const type of ['LOGIN', 'LOGIN_ERROR']) {
      if (!types.includes(type)) problems.push(`${type} olayı kaydedilmiyor`)
    }
    // Keycloak keeps admin events forever when this realm attribute is missing.
    const admin = Number(realm.attributes?.adminEventsExpiration)
    if (realm.adminEventsEnabled === true &&
        (!Number.isInteger(admin) || admin < 1 || admin > LOGIN_EVENTS_EXPIRATION_SECONDS)) {
      problems.push('Yönetim olaylarının süresi giriş kayıtlarının süresini aşıyor')
    }
    if (realm.adminEventsDetailsEnabled !== false) problems.push('Yönetim olayları ham ayrıntı saklıyor')
    problems.push(...LoginEventRetentionAudit.#readerProblems(realm))
    return problems
  }

  static #readerProblems(realm) {
    const problems = []
    const grants = roles => roleNames(roles).some(role => EVENT_READ_ROLES.has(role))
    for (const user of Array.isArray(realm.users) ? realm.users : []) {
      if (!grants(user?.clientRoles?.['realm-management'])) continue
      if (typeof user.serviceAccountClientId !== 'string' || !LOGIN_EVENT_READERS.includes(user.username)) {
        problems.push(`Yetkisiz hesap giriş kayıtlarını okuyabilir: ${String(user?.username).slice(0, 64)}`)
      }
    }
    for (const role of Array.isArray(realm.roles?.realm) ? realm.roles.realm : []) {
      if (grants(role?.composites?.client?.['realm-management'])) {
        problems.push(`Yetkisiz rol giriş kayıtlarını okuyabilir: ${String(role.name).slice(0, 64)}`)
      }
    }
    for (const group of Array.isArray(realm.groups) ? realm.groups : []) {
      if (grants(group?.clientRoles?.['realm-management'])) {
        problems.push(`Yetkisiz grup giriş kayıtlarını okuyabilir: ${String(group.name).slice(0, 64)}`)
      }
    }
    return problems
  }

  static check(realm) {
    const problems = LoginEventRetentionAudit.problems(realm)
    if (problems.length) throw new TypeError(problems.join('. '))
    return true
  }
}
