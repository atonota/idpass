// Shared fixtures for the id-62 keyboard login tests: realm settings, theme properties and login messages.
import {readFileSync} from 'node:fs'

export const read = name => readFileSync(new URL('../../' + name, import.meta.url), 'utf8')
export const realm = JSON.parse(read('keycloak.json'))
export const returnTo = 'http://localhost:5173/'
export const origin = 'http://localhost:8080'
export const issuer = `${origin}/realms/${realm.realm}`

function parseProperties(path) {
  return Object.fromEntries(
    read(path)
      .split('\n')
      .filter(line => line && !line.startsWith('#') && line.includes('='))
      .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)])
  )
}

export const themeProperties = parseProperties('theme/login/theme.properties')
export const loginMessages = {
  tr: parseProperties('theme/login/messages/messages_tr.properties'),
  en: parseProperties('theme/login/messages/messages_en.properties'),
}
