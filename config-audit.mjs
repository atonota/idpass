// Records identity configuration changes safely and links each change to the administrator
// who performed it ({issuer, subject}). Runs next to Keycloak on the server; a separate
// headless client model talks to the server endpoint without ever holding tokens or secrets.
// Non-secret settings such as session durations keep their previous and new values so changes
// can be traced. Secret settings such as provider client secrets or certificates never enter
// the history, responses, UI state, or error messages.
// The parts live in config-audit-*.mjs files. This file is the only public entry.
import {LoginEventRetentionAudit} from './config-audit-retention.mjs'

export {ADMIN_ROLE, LOGIN_EVENTS_EXPIRATION_SECONDS, LOGIN_EVENT_READERS, ORG_AUDITOR_ROLE, REDACTED, realmIssuer} from './config-audit-rules.mjs'
export {LoginEventRetentionAudit} from './config-audit-retention.mjs'
export {ConfigChangeSummary, MemoryConfigChangeLog} from './config-audit-summary.mjs'
export {IdentityConfigManager, identityConfigHandler, recordProviderConfigChange} from './config-audit-manager.mjs'
export {IdentityConfigGateway, IdentityConfigPanel} from './config-audit-panel.mjs'

// Command line check of a realm file, for example before a release:
//   node config-audit.mjs keycloak.json
// The command prints each problem and exits with code 1 when a login record rule is broken.
// Browsers and extension workers have no process object and refuse top-level await,
// so the check uses only synchronous Node built-ins and never runs there.
const nodeProcess = globalThis.process
if (typeof nodeProcess?.argv?.[1] === 'string' && typeof nodeProcess.getBuiltinModule === 'function' &&
    typeof import.meta.filename === 'string' &&
    nodeProcess.getBuiltinModule('node:path').resolve(nodeProcess.argv[1]) === import.meta.filename) {
  const {readFileSync} = nodeProcess.getBuiltinModule('node:fs')
  const file = nodeProcess.argv[2] ?? new URL('./keycloak.json', import.meta.url)
  let problems
  try {
    problems = LoginEventRetentionAudit.problems(JSON.parse(readFileSync(file, 'utf8')))
  } catch {
    problems = ['Realm dosyası okunamadı']
  }
  for (const problem of problems) console.error(problem)
  if (problems.length) nodeProcess.exitCode = 1
  else console.log('Giriş kayıtları 25 ay saklanıyor.')
}
