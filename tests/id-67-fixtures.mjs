// Shared ID-67 fixtures: realm settings and login theme properties read from the repository.
import {readFileSync} from 'node:fs'

export const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8')
export const realm = JSON.parse(read('keycloak.json'))
export const returnTo = 'http://localhost:5173/'
export const origin = 'http://localhost:8080'

export function parseProperties(path) {
  return Object.fromEntries(
    read(path)
      .split('\n')
      .filter(line => line && !line.startsWith('#') && line.includes('='))
      .map(line => [line.slice(0, line.indexOf('=')).trim(), line.slice(line.indexOf('=') + 1).trim()])
  )
}

export const themeProperties = parseProperties('theme/login/theme.properties')
export const loginMessages = {
  tr: parseProperties('theme/login/messages/messages_tr.properties'),
  en: parseProperties('theme/login/messages/messages_en.properties'),
}

